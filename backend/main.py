"""
main.py
=======
Backend API untuk dashboard sistem NDR.

Menyatukan tiga komponen inti penelitian:
    1. Klasifikasi trafik menggunakan model machine learning terlatih
    2. Penyusunan narasi saran tindakan berbasis template
    3. Eksekusi mitigasi otomatis ke router melalui Netmiko

Alur live (fase 2):
    CSV NetFlow per jendela 60 detik masuk lewat POST /api/ingest (dari
    kirim_flow.sh di host VM GNS3) atau dari mode replay (SUMBER=replay).
    Pekerja latar belakang mengambilnya dari antrean, menjalankan
    pipeline.proses_csv -> keputusan.putuskan, menyimpan insiden ke riwayat,
    lalu memblokir sumber yang lolos gerbang dalam satu sesi Netmiko.

Umpan real-time (fase 3):
    Klien WebSocket /ws menerima satu pesan `snapshot`, lalu pesan
    `trafik`, `insiden`, `mitigasi`, `status`, dan `ping` secara langsung.
    Endpoint REST tetap dipakai untuk pemuatan awal halaman.

Keamanan (security by design, lihat keamanan.py):
    Rute admin (REST dan /ws) ada di router `admin` yang wajib sesi login,
    hanya dari ADMIN_SUMBER dan origin ORIGIN_FRONTEND (deny by default:
    rute baru di router itu otomatis terlindungi). /api/ingest memakai
    token mesin terpisah. Semua IP divalidasi sebelum menyentuh router.

Menjalankan:
    uvicorn main:app --host 127.0.0.1 --port 8000
    (saat lab: --host 192.168.172.1 agar kirim_flow.sh dari VM GNS3 sampai)

Dokumentasi API otomatis tersedia di:
    http://localhost:8000/docs
"""

import asyncio
import itertools
import json
import logging
import os
import sys
import tempfile
from collections import OrderedDict, deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from fastapi import (APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response,
                     WebSocket, WebSocketDisconnect)
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

import keamanan as km
import konfigurasi as cfg
import keputusan as kp
import pipeline
from ws import KoneksiWS

# Menambahkan folder ml ke path agar modul penelitian dapat diimpor
sys.path.insert(0, str(cfg.DIR_REPO / "ml"))

from mitigasi import MAKS_DURASI_MENIT, ModulMitigasi, ip_aman  # noqa: E402
from saran_tindakan import susun_saran, terapkan_status  # noqa: E402

log = logging.getLogger("ndr")

FITUR = [
    "duration", "packet_count", "byte_count", "dst_port_count", "dst_ip_count",
    "avg_packet_size", "flow_rate", "syn_flag_count",
    "protocol", "mean_packet_interval",
]

MAKS_RIWAYAT = 500
MAKS_TRAFIK = 240          # 4 jam jendela 60 detik
MAKS_PERSETUJUAN = 200
INTERVAL_PING_DETIK = 20
SNAPSHOT_INSIDEN = 50
SNAPSHOT_TRAFIK = 60

# Penyimpanan sementara di memori. Untuk penggunaan jangka panjang,
# sebaiknya diganti dengan basis data.
riwayat_deteksi: List[dict] = []
trafik: deque = deque(maxlen=MAKS_TRAFIK)
antrean_persetujuan: dict = {}      # {id: entri insiden menunggu persetujuan}
model = None
label_kelas = None
mitigator: Optional[ModulMitigasi] = None
koneksi_ws: Optional[KoneksiWS] = None

# Jendela yang sudah diproses, untuk menggabungkan flow terlambat (butir 41).
# Flow panjang dapat diekspor nfcapd pada file menit berikutnya dengan stempel
# waktu jendela asalnya. Tanpa penggabungan, jendela itu diproses dua kali:
# insiden ganda muncul dan grafik ditimpa potongan kedua. Dengan cache ini,
# flow terlambat digabung dengan flow jendela asalnya, fitur dihitung ulang
# atas jendela utuh, dan insiden yang sama diperbarui (id tetap).
# {window_idx: {"header", "baris", "entri": {(kelas, kunci, bagian): entri},
#               "trafik": entri_trafik, "t_window_end"}}
MAKS_JENDELA_CACHE = 15
jendela_terproses: "OrderedDict[int, dict]" = OrderedDict()

# Penghitung id monoton: id tidak berulang meski riwayat dipangkas
_penghitung_id = itertools.count(1)

# Antrean CSV per jendela dan kunci akses router. Semua pemanggilan
# mitigator lewat _mitigasi() agar Netmiko berjalan di thread terpisah
# dan dict `terblokir` tidak pernah diubah dari dua tempat sekaligus.
antrean: asyncio.Queue = asyncio.Queue()
kunci_mitigasi = asyncio.Lock()

status_replay = {"aktif": False, "total_window": 0, "terkirim": 0, "selesai": False}

sesi = km.PenyimpanSesi(cfg.SESI_IDLE_MENIT * 60, cfg.SESI_MAKS_JAM * 3600)
pembatas_masuk = km.PembatasMasuk()


# ---------------------------------------------------------------- akses


def _host(koneksi):
    return koneksi.client.host if koneksi.client else None


def _origin_asing(koneksi):
    """Browser selalu mengirim Origin pada POST dan handshake WebSocket;
    origin selain frontend berarti permintaan dari situs lain (CSRF)."""
    origin = koneksi.headers.get("origin")
    return origin is not None and origin != cfg.ORIGIN_FRONTEND


def _audit(aksi, oleh, **detail):
    km.catat_audit(cfg.BERKAS_AUDIT, aksi, oleh, **detail)


def _cek_akses_admin(koneksi):
    """Mengembalikan (kode, pesan) bila ditolak, None bila boleh."""
    tolak = None
    if not km.sumber_diizinkan(_host(koneksi), cfg.ADMIN_SUMBER):
        tolak = 403, "Akses admin hanya dari mesin ini"
    elif _origin_asing(koneksi):
        tolak = 403, "Origin tidak diizinkan"
    elif not cfg.ADMIN_PASSWORD_HASH:
        return 503, "Login admin belum dikonfigurasi (ADMIN_PASSWORD_HASH)"
    if tolak:
        _audit("akses_ditolak", "tidak dikenal", sumber=_host(koneksi),
               origin=koneksi.headers.get("origin"), path=koneksi.url.path, alasan=tolak[1])
    return tolak


async def wajib_admin(request: Request):
    tolak = _cek_akses_admin(request)
    if tolak:
        raise HTTPException(*tolak)
    if not sesi.valid(request.cookies.get(km.NAMA_COOKIE)):
        raise HTTPException(401, "Sesi tidak valid; silakan masuk")


async def wajib_ingest(request: Request):
    if not km.sumber_diizinkan(_host(request), cfg.INGEST_SUMBER):
        _audit("ingest_ditolak", "tidak dikenal", sumber=_host(request), alasan="sumber")
        raise HTTPException(403, "Sumber tidak diizinkan mengirim flow")
    if not cfg.INGEST_TOKEN:
        raise HTTPException(503, "Ingest belum dikonfigurasi (INGEST_TOKEN)")
    otorisasi = request.headers.get("authorization", "")
    token = otorisasi[7:] if otorisasi.lower().startswith("bearer ") else ""
    if not km.cocok_token(token, cfg.INGEST_TOKEN):
        _audit("ingest_ditolak", "tidak dikenal", sumber=_host(request), alasan="token")
        raise HTTPException(401, "Token ingest tidak valid")


# Semua rute di router ini wajib sesi admin (deny by default)
admin = APIRouter(dependencies=[Depends(wajib_admin)])


# ---------------------------------------------------------------- utilitas


def _sekarang():
    return datetime.now()


def _iso(waktu):
    return waktu.isoformat(timespec="milliseconds") if waktu else None


def _selisih_detik(akhir, awal):
    if akhir is None or awal is None:
        return None
    return round((akhir - awal).total_seconds(), 3)


def _arsipkan(berkas, entri):
    """
    Menambah satu baris JSON ke arsip riwayat di DIR_STATUS (tambah-saja).
    Riwayat di memori hilang saat backend restart; arsip ini menyimpan
    insiden final dan ringkasan jendela agar latensi dan hitungan per
    skenario tetap bisa diekspor (ml/ekspor_riwayat.py). Satu insiden bisa
    muncul lebih dari sekali (mis. menunggu lalu disetujui): baris terakhir
    per id adalah keadaan finalnya. Kegagalan menulis tidak pernah
    menggagalkan deteksi.
    """
    try:
        os.makedirs(os.path.dirname(os.path.abspath(berkas)), exist_ok=True)
        with open(berkas, "a", encoding="utf-8") as f:
            f.write(json.dumps({k: v for k, v in entri.items() if not k.startswith("_")},
                               ensure_ascii=False, default=str) + "\n")
    except OSError as e:
        log.error(f"Arsip {berkas} gagal ditulis: {e}")


def _status_router(ip_blokir):
    """
    Status penerapan blokir di router untuk satu insiden, dipisahkan dari
    keputusan backend. `mitigator.terblokir` hanya berisi IP yang sudah
    terbaca aktif di BLOKIR_NDR setelah commit (butir 27), sehingga status
    ini berasal dari hasil verifikasi router, bukan dari keputusan model.
    """
    if not ip_blokir or not mitigator:
        return None
    if not set(ip_blokir) <= set(mitigator.terblokir):
        return "belum_terverifikasi"
    return "dry_run" if cfg.DRY_RUN else "terverifikasi"


def _tandai_mitigasi(e, t, t_window_end):
    """
    Menetapkan `dimitigasi` dari status router. Waktu mitigasi (t_mitigasi
    dan latensi_detik.mitigasi) adalah saat pertama seluruh IP insiden
    terverifikasi aktif di router, dihitung sejak akhir jendela NetFlow.
    Mengembalikan True bila insiden baru saja berubah menjadi dimitigasi.
    """
    if e.get("dimitigasi") and e.get("t_mitigasi"):
        # Blokir yang sudah pernah terverifikasi tidak dibatalkan oleh
        # kedaluwarsa atau pemrosesan ulang flow terlambat
        return False
    e["status_router"] = _status_router(e.get("ip_blokir"))
    e["dimitigasi"] = e["status_router"] in ("terverifikasi", "dry_run")
    if e["dimitigasi"] and not e.get("t_mitigasi"):
        e["t_mitigasi"] = _iso(t)
        e["latensi_detik"]["mitigasi"] = _selisih_detik(t, t_window_end)
        e["jenis_latensi_mitigasi"] = "otomatis"
        return True
    return False


async def _rekonsiliasi_mitigasi():
    """
    Insiden blokir otomatis yang percobaan blokirnya gagal verifikasi
    diperiksa ulang setiap kali daftar blokir router berubah. Bila seluruh
    IP-nya kini aktif (mis. terblokir lewat pengiriman ulang pada jendela
    berikutnya), insiden ditandai dimitigasi dengan waktu verifikasi itu.
    """
    if not mitigator:
        return
    t = _sekarang()
    for e in list(riwayat_deteksi):
        if (e.get("status") == kp.BLOKIR_OTOMATIS and not e.get("dimitigasi")
                and e.get("t_percobaan_mitigasi") and e.get("t_window_end")):
            if _tandai_mitigasi(e, t, datetime.fromisoformat(e["t_window_end"])):
                _audit("mitigasi_terverifikasi_ulang", "otomatis", insiden=e["id"],
                       ip=e["ip_blokir"], latensi_detik=e["latensi_detik"]["mitigasi"])
                _arsipkan(cfg.BERKAS_ARSIP_RIWAYAT, e)
                await _siarkan_insiden(e)


def _id_awal_dari_arsip(berkas):
    """
    Id insiden dilanjutkan dari id terbesar di arsip riwayat, sehingga id
    tidak dimulai lagi dari 1 setelah backend dijalankan ulang dan dua
    insiden berbeda di arsip tidak pernah berbagi id.
    """
    maks = 0
    try:
        with open(berkas, encoding="utf-8") as f:
            for baris in f:
                try:
                    maks = max(maks, int(json.loads(baris).get("id") or 0))
                except (ValueError, TypeError, AttributeError):
                    continue
    except OSError:
        pass
    return maks + 1


def _catat(entri):
    """Menyimpan entri ke riwayat (terbaru di depan) dengan id monoton."""
    entri.setdefault("id", next(_penghitung_id))
    riwayat_deteksi.insert(0, entri)
    del riwayat_deteksi[MAKS_RIWAYAT:]
    return entri


async def _mitigasi(fungsi, *args, **kwargs):
    """Menjalankan aksi mitigator di thread terpisah, satu per satu."""
    async with kunci_mitigasi:
        return await asyncio.to_thread(fungsi, *args, **kwargs)


# Siaran WebSocket selalu dipanggil di luar kunci_mitigasi dan di luar
# asyncio.to_thread, langsung dari event loop


async def _siarkan(pesan):
    if koneksi_ws:
        await koneksi_ws.broadcast(pesan)


async def _siarkan_mitigasi(aksi, ips, oleh):
    await _siarkan({
        "tipe": "mitigasi",
        "aksi": aksi,
        "ip": list(ips),
        "oleh": oleh,
        "dry_run": cfg.DRY_RUN,
    })
    await _siarkan_status()


async def _siarkan_status():
    await _siarkan({
        "tipe": "status",
        "model_dimuat": model is not None,
        "dry_run": cfg.DRY_RUN,
        "ip_terblokir": len(mitigator.terblokir) if mitigator else 0,
    })


async def _siarkan_insiden(entri):
    await _siarkan({"tipe": "insiden", **entri})


# --------------------------------------------------------- pekerja antrean


async def pekerja_antrean():
    """Memproses CSV dari antrean satu per satu, berurutan."""
    while True:
        item = await antrean.get()
        try:
            await _proses_item(item)
        except Exception as e:
            log.exception(f"Gagal memproses {item.get('nama')}: {e}")
            _catat({
                "waktu": _iso(_sekarang()),
                "jenis": "galat_ingest",
                "keterangan": f"Gagal memproses {item.get('nama')}: {e}",
            })
        finally:
            antrean.task_done()


def _klasifikasi_isi(isi):
    """Menjalankan pipeline atas isi CSV (bytes) lewat file sementara."""
    fd, path = tempfile.mkstemp(suffix=".csv", prefix="ndr_")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(isi)
        return pipeline.proses_csv(path, model)
    finally:
        os.remove(path)


async def _proses_item(item):
    if model is None:
        raise RuntimeError("model belum dimuat")

    # Isi CSV dipotong per jendela. Jendela yang sudah pernah diproses
    # digabung dengan flow lamanya lalu diproses ulang sebagai satu jendela
    # utuh (butir 41); jendela baru diproses seperti biasa.
    header, potongan = pipeline.potong_isi(item["isi"])
    for w in sorted(potongan):
        lama = jendela_terproses.get(w)
        if lama is None and jendela_terproses and w < min(jendela_terproses):
            log.warning(f"Flow terlambat untuk jendela {pipeline.label_window(w)} "
                        "di luar cache; diproses sebagai jendela tersendiri")
        if lama is not None:
            # Baris identik (mis. file yang dikirim ulang) tidak dihitung dua kali
            sudah = set(lama["baris"])
            baru = [b for b in potongan[w] if b not in sudah]
            if not baru:
                log.info(f"{item.get('nama')}: tidak ada flow baru untuk jendela "
                         f"{pipeline.label_window(w)}")
                continue
            log.info(f"{item.get('nama')}: {len(baru)} flow terlambat digabung ke jendela "
                     f"{pipeline.label_window(w)}")
        else:
            baru = potongan[w]
        baris = (lama["baris"] if lama else []) + baru
        isi = ((lama["header"] if lama else header) + "".join(baris)).encode()
        hasil_list = await asyncio.to_thread(_klasifikasi_isi, isi)
        t_klasifikasi = _sekarang()
        for hw in hasil_list:
            await _proses_window(hw, item, t_klasifikasi, w=w, baris=baris,
                                 header=lama["header"] if lama else header)


def _simpan_cache(w, data):
    jendela_terproses[w] = data
    jendela_terproses.move_to_end(w)
    while len(jendela_terproses) > MAKS_JENDELA_CACHE:
        jendela_terproses.popitem(last=False)


# Bidang insiden yang diperbarui saat jendela digabung dengan flow terlambat
_BIDANG_INSIDEN = ("jumlah_flow", "sumber", "tujuan", "confidence", "packet_total",
                   "byte_total", "dst_port_maks")


async def _proses_window(hw, item, t_klasifikasi, w=None, baris=None, header=None):
    lama = jendela_terproses.get(w) if w is not None else None
    kep = kp.putuskan(hw)
    n_baru = kp.pemutus_darurat(
        kep, set(mitigator.terblokir) if mitigator else set(), cfg.MAKS_BLOKIR_BARU_PER_JENDELA
    )
    if n_baru:
        log.warning(
            f"Pemutus darurat jendela {hw.window}: {n_baru} IP baru > "
            f"{cfg.MAKS_BLOKIR_BARU_PER_JENDELA}; dialihkan ke antrean persetujuan"
        )
        _audit("pemutus_darurat", "otomatis", window=hw.window, jumlah_ip_baru=n_baru,
               batas=cfg.MAKS_BLOKIR_BARU_PER_JENDELA)

    # Mode ingest: akhir jendela diambil dari stempel waktu flow (jam
    # Collector). Mode replay: saat potongan jendela dikirim pemutar,
    # yang mensimulasikan nfcapd menutup file.
    if lama is not None:
        # Waktu akhir jendela tetap milik potongan pertama, sehingga latensi
        # deteksi insiden yang sudah ada tidak berubah oleh flow terlambat
        t_window_end = lama["t_window_end"]
    else:
        t_window_end = (item.get("t_window_end")
                        or pipeline.akhir_window(hw.window_epoch).to_pydatetime())
    t_diterima = item["t_diterima"]

    ringkas_trafik = {
        "window": hw.window,
        "per_kelas": hw.per_kelas,
        "byte_total": hw.byte_total,
        "jumlah_backscatter": hw.jumlah_backscatter,
        "jumlah_insiden": len({(k.insiden.kelas, k.insiden.kunci) for k in kep.keputusan}),
        "jumlah_diabaikan": kep.jumlah_diabaikan,
    }
    if lama is not None:
        # Jendela digabung: ringkasan jendela diganti hitungan jendela utuh,
        # bukan ditimpa potongan kedua saja
        entri_trafik = lama["trafik"]
        entri_trafik.update(ringkas_trafik)
        entri_trafik["jumlah_pembaruan"] = entri_trafik.get("jumlah_pembaruan", 0) + 1
        entri_trafik["t_diperbarui"] = _iso(t_klasifikasi)
    else:
        entri_trafik = {
            **ringkas_trafik,
            "sumber_data": item["sumber"],
            "t_window_end": _iso(t_window_end),
            "t_diterima": _iso(t_diterima),
            "t_klasifikasi": _iso(t_klasifikasi),
            "jumlah_pembaruan": 0,
        }
        trafik.append(entri_trafik)
    _arsipkan(cfg.BERKAS_ARSIP_TRAFIK, entri_trafik)
    await _siarkan({"tipe": "trafik", **entri_trafik})

    entri_cache = dict(lama["entri"]) if lama is not None else {}
    entri_list = []
    for k in kep.keputusan:
        d = k.ke_dict()
        ins = d.pop("insiden")
        kunci = (ins["kelas"], ins["kunci"], d["bagian"])
        ada = entri_cache.get(kunci)
        if ada is not None:
            _perbarui_entri(ada, ins, d, item, t_klasifikasi)
            ada["_t_window_end"] = t_window_end
            entri_list.append(ada)
            continue
        entri = _catat({
            "waktu": _iso(_sekarang()),
            "jenis": "insiden",
            **ins,
            "jumlah_sumber": len(ins["sumber"]),
            **d,
            "dimitigasi": False,
            "sumber_data": item["sumber"],
            "nama_file": item.get("nama"),
            "t_window_end": _iso(t_window_end),
            "t_diterima": _iso(t_diterima),
            "t_klasifikasi": _iso(t_klasifikasi),
            "t_percobaan_mitigasi": None,
            "t_mitigasi": None,
            "status_router": None,
            "jenis_latensi_mitigasi": None,
            # Semua latensi dihitung sejak akhir jendela NetFlow 60 detik,
            # bukan sejak paket serangan pertama
            "latensi_detik": {
                "deteksi": _selisih_detik(t_klasifikasi, t_window_end),
                "percobaan_mitigasi": None,
                "mitigasi": None,
            },
        })
        entri["_t_window_end"] = t_window_end
        entri["jumlah_pembaruan"] = 0
        entri_list.append(entri)
        entri_cache[kunci] = entri

        if k.status == kp.MENUNGGU_PERSETUJUAN:
            antrean_persetujuan[entri["id"]] = entri
            while len(antrean_persetujuan) > MAKS_PERSETUJUAN:
                antrean_persetujuan.pop(next(iter(antrean_persetujuan)))

    if w is not None:
        _simpan_cache(w, {
            "header": header,
            "baris": baris,
            "entri": entri_cache,
            "trafik": entri_trafik,
            "t_window_end": t_window_end,
        })

    # Seluruh IP blokir otomatis dari jendela ini dikirim dalam satu sesi
    ips = kep.ip_blokir
    diblokir = set()
    if ips and mitigator:
        alasan = ", ".join(sorted({
            f"{e['kelas']} {e['kunci']}" for e in entri_list
            if e["status"] == kp.BLOKIR_OTOMATIS
        }))
        diblokir = set(await _mitigasi(
            mitigator.blokir_banyak, ips, cfg.DURASI_BLOKIR_MENIT, alasan
        ))
        _audit("blokir", "otomatis", window=hw.window, ip=sorted(diblokir),
               gagal=sorted(set(ips) - diblokir), durasi_menit=cfg.DURASI_BLOKIR_MENIT,
               tahap_router=(mitigator.hasil_terakhir or {}).get("tahap"),
               insiden=[e["id"] for e in entri_list if e["status"] == kp.BLOKIR_OTOMATIS],
               dry_run=cfg.DRY_RUN)
        t_mitigasi = _sekarang()
        for e in entri_list:
            if e["status"] == kp.BLOKIR_OTOMATIS:
                # Waktu percobaan pertama dicatat terpisah dari waktu blokir
                # terverifikasi: commit yang gagal verifikasi tidak boleh
                # dihitung sebagai waktu pemblokiran
                if not e.get("t_percobaan_mitigasi"):
                    e["t_percobaan_mitigasi"] = _iso(t_mitigasi)
                    e["latensi_detik"]["percobaan_mitigasi"] = _selisih_detik(
                        t_mitigasi, e["_t_window_end"])
                _tandai_mitigasi(e, t_mitigasi, e["_t_window_end"])

    for e in entri_list:
        del e["_t_window_end"]
        _arsipkan(cfg.BERKAS_ARSIP_RIWAYAT, e)

    # Insiden disiarkan setelah mitigasi agar dimitigasi/t_mitigasi sudah final
    for e in entri_list:
        await _siarkan_insiden(e)
    if diblokir:
        await _siarkan_mitigasi("blokir", sorted(diblokir), "otomatis")
        await _rekonsiliasi_mitigasi()
    else:
        await _siarkan_status()

    log.info(
        f"Jendela {hw.window}: {hw.per_kelas}, {len(kep.keputusan)} insiden "
        f"({kep.jumlah_diabaikan} diabaikan < MIN_FLOW_INSIDEN), "
        f"{len(ips)} IP diblokir otomatis, {len(kep.menunggu)} menunggu persetujuan"
    )


def _perbarui_entri(entri, ins, d, item, t_klasifikasi):
    """
    Memperbarui insiden yang sudah ada dengan hasil jendela gabungan (flow
    terlambat, butir 41). Id, waktu deteksi pertama, dan latensi deteksi
    tidak berubah. Keputusan admin (disetujui/ditolak) tidak ditimpa.
    """
    for b in _BIDANG_INSIDEN:
        entri[b] = ins[b]
    entri["jumlah_sumber"] = len(ins["sumber"])
    entri["evaluasi_sumber"] = d["evaluasi_sumber"]
    entri["jumlah_pembaruan"] = entri.get("jumlah_pembaruan", 0) + 1
    entri["t_diperbarui"] = _iso(t_klasifikasi)
    entri["nama_file_pembaruan"] = item.get("nama")
    if entri["status"] in ("disetujui", "ditolak"):
        return
    entri.update({
        "status": d["status"],
        "alasan": d["alasan"],
        "ip_blokir": sorted(set(entri.get("ip_blokir", [])) | set(d["ip_blokir"])),
        "ip_kandidat": d["ip_kandidat"],
        "saran": d["saran"],
    })
    if d["status"] == kp.MENUNGGU_PERSETUJUAN:
        antrean_persetujuan[entri["id"]] = entri
    else:
        antrean_persetujuan.pop(entri["id"], None)


# ------------------------------------------------------------- mode replay


async def pemutar_replay():
    """Memotong REPLAY_CSV per jendela 60 detik dan memasukkannya ke antrean."""
    status_replay["aktif"] = True
    potongan = await asyncio.to_thread(pipeline.potong_per_window, cfg.REPLAY_CSV)
    status_replay["total_window"] = len(potongan)
    log.info(
        f"Replay {cfg.REPLAY_CSV.name}: {len(potongan)} jendela, "
        f"1 jendela per {cfg.REPLAY_INTERVAL_DETIK} detik"
    )

    for window_idx, isi in potongan:
        t = _sekarang()
        await antrean.put({
            "isi": isi,
            "sumber": "replay",
            "nama": f"replay {pipeline.label_window(window_idx)}",
            "t_diterima": t,
            "t_window_end": t,
        })
        status_replay["terkirim"] += 1
        await asyncio.sleep(cfg.REPLAY_INTERVAL_DETIK)

    status_replay["selesai"] = True
    log.info("Replay selesai dikirim ke antrean")


# ------------------------------------------------------------- siklus hidup


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Memuat model dan menyiapkan modul mitigasi saat server dinyalakan."""
    global model, label_kelas, mitigator, koneksi_ws, _penghitung_id

    try:
        import joblib
        dimuat = joblib.load(cfg.MODEL_PATH)
        # Model harus dilatih dengan fitur yang sama persis (nama dan urutan)
        # dengan ekstraktor sekarang; model lama ditolak, bukan dipaksa jalan
        fitur_model = list(getattr(dimuat, "feature_names_in_", []))
        if fitur_model != FITUR:
            raise ValueError(
                f"fitur model {fitur_model} tidak sama dengan ekstraktor {FITUR}; "
                "latih ulang model (ml/latih_model.py)"
            )
        model = dimuat
        # Daftar kelas diambil langsung dari model agar selalu konsisten
        label_kelas = [str(k) for k in model.classes_]
        print(f"Model dimuat: {cfg.MODEL_PATH.name}")
        print(f"Kelas: {label_kelas}")
    except Exception as e:
        print(f"PERINGATAN: model gagal dimuat ({e})")
        print("Endpoint /api/deteksi tidak akan berfungsi sampai model tersedia.")

    mitigator = ModulMitigasi(
        host=cfg.ROUTER_HOST,
        username=cfg.ROUTER_USER,
        password=cfg.ROUTER_PASS,
        key_file=cfg.ROUTER_KEY_FILE,
        dry_run=cfg.DRY_RUN,
        # Berkas terpisah per mode: blokir dry run tidak pernah dianggap ada di router
        berkas_status=cfg.DIR_STATUS / f"terblokir-{'dryrun' if cfg.DRY_RUN else 'router'}.json",
    )
    print(f"Modul mitigasi siap (router={cfg.ROUTER_HOST}, dry_run={cfg.DRY_RUN})")
    id_awal = _id_awal_dari_arsip(cfg.BERKAS_ARSIP_RIWAYAT)
    _penghitung_id = itertools.count(id_awal)
    print(f"Id insiden berikutnya: {id_awal} (dilanjutkan dari arsip riwayat)")
    print(f"Sumber data: {cfg.SUMBER}, estimasi_paket_paksa={cfg.ESTIMASI_PAKET_PAKSA}")

    # Gagal tertutup: tanpa rahasia, sistem tidak boleh menyentuh router
    rahasia_kurang = [n for n in ("ADMIN_PASSWORD_HASH", "INGEST_TOKEN") if not getattr(cfg, n)]
    if rahasia_kurang and not cfg.DRY_RUN:
        raise RuntimeError(
            f"DRY_RUN=false butuh {', '.join(rahasia_kurang)} di backend/.env "
            "(buat dengan: python keamanan.py)"
        )
    for n in rahasia_kurang:
        print(f"PERINGATAN: {n} kosong; fiturnya terkunci sampai diisi (python keamanan.py)")
    if not cfg.DRY_RUN and not cfg.ROUTER_KEY_FILE and cfg.ROUTER_PASS == "vyos":
        print("PERINGATAN: router memakai password bawaan 'vyos'; disarankan ROUTER_KEY_FILE")

    # Butir 28: backend bisa dijalankan ulang tanpa me-restart VyOS. Daftar
    # blokir backend disamakan dulu dengan isi BLOKIR_NDR di router.
    if not cfg.DRY_RUN:
        sinkron = await asyncio.to_thread(mitigator.sinkronkan_router, cfg.DURASI_BLOKIR_MENIT)
        _audit("sinkron_router", "otomatis", hasil=sinkron)
        if sinkron is not None:
            print(f"Sinkronisasi router: {sinkron}")
        if sinkron is None:
            print("PERINGATAN: router tidak terbaca saat startup; daftar blokir belum disinkronkan")

    koneksi_ws = KoneksiWS()

    tugas = [
        asyncio.create_task(pengirim_ping()),
        # Tugas latar belakang untuk mencabut blokir yang sudah kedaluwarsa
        asyncio.create_task(pencabut_berkala()),
        asyncio.create_task(pekerja_antrean()),
    ]
    if cfg.SUMBER == "replay":
        tugas.append(asyncio.create_task(pemutar_replay()))

    yield

    for t in tugas:
        t.cancel()


async def pencabut_berkala():
    """Memeriksa dan mencabut pemblokiran kedaluwarsa setiap satu menit."""
    while True:
        await asyncio.sleep(60)
        if mitigator:
            dicabut = await _mitigasi(mitigator.cabut_kedaluwarsa)
            if dicabut:
                _audit("cabut", "otomatis", ip=dicabut, alasan="durasi habis", dry_run=cfg.DRY_RUN)
                await _siarkan_mitigasi("cabut", dicabut, "otomatis")
            for ip in dicabut:
                _catat({
                    "waktu": _iso(_sekarang()),
                    "jenis": "pencabutan_otomatis",
                    "src_ip": ip,
                    "keterangan": "Blokir dicabut karena durasi berakhir",
                })


async def pengirim_ping():
    """Pesan ping berkala agar koneksi WebSocket diam tidak diputus proksi."""
    while True:
        await asyncio.sleep(INTERVAL_PING_DETIK)
        await _siarkan({"tipe": "ping", "waktu": _iso(_sekarang())})


# --------------------------------------------------------------- aplikasi

app = FastAPI(
    title="Sistem Dashboard Keamanan Jaringan NDR",
    description="API deteksi dan mitigasi serangan siber pada jaringan kampus",
    version="1.1.0",
    lifespan=lifespan,
)

# CORS diperlukan agar frontend Next.js pada port berbeda dapat mengakses API.
# CORS hanya mengatur siapa yang boleh MEMBACA jawaban; pencegahan CSRF ada
# di wajib_admin (sesi SameSite=Strict + cek Origin).
app.add_middleware(
    CORSMiddleware,
    allow_origins=[cfg.ORIGIN_FRONTEND],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def header_keamanan(request: Request, call_next):
    respons = await call_next(request)
    respons.headers.setdefault("X-Content-Type-Options", "nosniff")
    respons.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api/"):
        respons.headers.setdefault("Cache-Control", "no-store")
    return respons


# ----------------------------------------------------------------- skema


class FlowInput(BaseModel):
    """Satu flow record yang akan diklasifikasikan."""
    src_ip: str
    dst_ip: str
    duration: float = 0.0
    packet_count: int = 0
    byte_count: int = 0
    dst_port_count: int = 0
    dst_ip_count: int = 1
    avg_packet_size: float = 0.0
    flow_rate: float = 0.0
    syn_flag_count: int = 0
    protocol: int = 6
    mean_packet_interval: float = 0.0


class MitigasiRequest(BaseModel):
    ip: str
    durasi_menit: int = Field(15, ge=1, le=MAKS_DURASI_MENIT)
    alasan: str = Field("", max_length=200)

    @field_validator("ip")
    @classmethod
    def _ip_valid(cls, v):
        # satu alamat IPv4 host; tolak rentang, CIDR, teks berisi baris baru
        return ip_aman(v)

    @field_validator("alasan")
    @classmethod
    def _tanpa_karakter_kontrol(cls, v):
        return "".join(c for c in v if c.isprintable())


class MasukRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


# ------------------------------------------------------------------ sesi


def _pasang_cookie(response, token):
    response.set_cookie(
        km.NAMA_COOKIE, token, max_age=cfg.SESI_MAKS_JAM * 3600, path="/",
        httponly=True, samesite="strict",
    )


@app.get("/api/sesi")
async def cek_sesi(request: Request):
    """Apakah browser ini sedang masuk (dipakai frontend untuk memilih layar)."""
    return {
        "masuk": sesi.valid(request.cookies.get(km.NAMA_COOKIE)),
        "dikonfigurasi": bool(cfg.ADMIN_PASSWORD_HASH),
    }


@app.post("/api/masuk")
async def masuk(req: MasukRequest, request: Request, response: Response):
    tolak = _cek_akses_admin(request)
    if tolak:
        raise HTTPException(*tolak)
    sisa = pembatas_masuk.sisa_kunci()
    if sisa:
        raise HTTPException(429, f"Terlalu banyak percobaan; coba lagi dalam {sisa} detik")

    # scrypt sengaja lambat (~0,1 detik): jalankan di luar event loop
    benar = await asyncio.to_thread(km.cocok_password, req.password, cfg.ADMIN_PASSWORD_HASH)
    pembatas_masuk.catat(benar)
    if not benar:
        log.warning(f"Login admin gagal dari {_host(request)}")
        _audit("masuk_gagal", "tidak dikenal", sumber=_host(request))
        raise HTTPException(401, "Password salah")

    _pasang_cookie(response, sesi.buat())
    log.info(f"Admin masuk dari {_host(request)}")
    _audit("masuk", "admin", sumber=_host(request))
    return {"masuk": True}


@app.post("/api/keluar")
async def keluar(request: Request, response: Response):
    if _origin_asing(request):
        raise HTTPException(403, "Origin tidak diizinkan")
    token = request.cookies.get(km.NAMA_COOKIE)
    if sesi.valid(token):
        _audit("keluar", "admin", sumber=_host(request))
    sesi.hapus(token)
    response.delete_cookie(km.NAMA_COOKIE, path="/", httponly=True, samesite="strict")
    return {"masuk": False}


# --------------------------------------------------------------- endpoint


@admin.get("/api/status")
async def status():
    """Status kesiapan sistem."""
    return {
        "model_dimuat": model is not None,
        "kelas": label_kelas,
        "router": cfg.ROUTER_HOST,
        "dry_run": cfg.DRY_RUN,
        "ambang_tinggi": cfg.AMBANG_TINGGI,
        "ambang_sedang": cfg.AMBANG_SEDANG,
        "min_flow_insiden": cfg.MIN_FLOW_INSIDEN,
        "ambang_rasio_serangan": cfg.AMBANG_RASIO_SERANGAN,
        "ambang_conf_blokir": cfg.AMBANG_CONF_BLOKIR,
        "allowlist": sorted(cfg.ALLOWLIST),
        "sumber_data": cfg.SUMBER,
        "estimasi_paket_paksa": cfg.ESTIMASI_PAKET_PAKSA,
        "replay": status_replay if cfg.SUMBER == "replay" else None,
        "antrean": antrean.qsize(),
        "menunggu_persetujuan": len(antrean_persetujuan),
        "total_deteksi": len(riwayat_deteksi),
        "ip_terblokir": len(mitigator.terblokir) if mitigator else 0,
    }


async def _baca_terbatas(request):
    """Membaca badan permintaan, menolak (413) bila melebihi INGEST_MAKS_MB."""
    batas = cfg.INGEST_MAKS_MB * 1024 * 1024
    panjang = request.headers.get("content-length", "")
    if panjang.isdigit() and int(panjang) > batas:
        raise HTTPException(413, f"CSV melebihi {cfg.INGEST_MAKS_MB} MB")
    isi = bytearray()
    async for potong in request.stream():
        isi += potong
        if len(isi) > batas:
            raise HTTPException(413, f"CSV melebihi {cfg.INGEST_MAKS_MB} MB")
    return bytes(isi)


@app.post("/api/ingest", status_code=202, dependencies=[Depends(wajib_ingest)])
async def ingest(request: Request):
    """
    Menerima satu CSV NetFlow (output nfdump) untuk diproses pekerja.
    Kanal mesin: wajib `Authorization: Bearer <INGEST_TOKEN>` dari INGEST_SUMBER.

    Tiga bentuk masukan:
        - multipart/form-data dengan field `file`
        - application/json {"path": "..."}; path harus berada di INGEST_DIR
        - badan mentah `Content-Type: text/csv` (dipakai kirim_flow.sh:
          curl --data-binary @-), nama file opsional di header X-Nama-File
    """
    t_diterima = _sekarang()
    jenis = request.headers.get("content-type", "")
    panjang = request.headers.get("content-length", "")
    if panjang.isdigit() and int(panjang) > cfg.INGEST_MAKS_MB * 1024 * 1024:
        raise HTTPException(413, f"CSV melebihi {cfg.INGEST_MAKS_MB} MB")

    if jenis.startswith("multipart/form-data"):
        form = await request.form()
        berkas = form.get("file")
        if berkas is None or not hasattr(berkas, "read"):
            raise HTTPException(400, "Field 'file' tidak ditemukan")
        isi = await berkas.read()
        nama = berkas.filename
    elif jenis.startswith("application/json"):
        data = await request.json()
        if not isinstance(data, dict) or not data.get("path"):
            raise HTTPException(400, "JSON harus berisi 'path'")
        p = Path(data["path"])
        p = (p if p.is_absolute() else cfg.DIR_REPO / p).resolve()
        if not p.is_relative_to(cfg.INGEST_DIR.resolve()):
            raise HTTPException(403, f"Path harus berada di {cfg.INGEST_DIR}")
        if not p.is_file():
            raise HTTPException(404, f"File tidak ditemukan: {p}")
        isi = p.read_bytes()
        nama = p.name
    elif jenis.startswith("text/csv"):
        isi = await _baca_terbatas(request)
        nama = request.headers.get("x-nama-file", "body")[:200]
    else:
        raise HTTPException(415, "Content-Type harus text/csv, multipart/form-data, atau application/json")

    if not isi.strip():
        raise HTTPException(400, "CSV kosong")

    await antrean.put({
        "isi": isi,
        "sumber": "ingest",
        "nama": nama,
        "t_diterima": t_diterima,
    })
    return {"diterima": True, "nama": nama, "ukuran_byte": len(isi), "antrean": antrean.qsize()}


@admin.post("/api/deteksi")
async def deteksi(flow: FlowInput):
    """
    Mengklasifikasikan satu flow record dan menyusun saran tindakan, untuk
    uji/demonstrasi. Endpoint ini TIDAK PERNAH memblokir: fitur flow yang
    dikirim klien bisa direkayasa, jadi mitigasi hanya lewat pipeline +
    gerbang D3 atau keputusan admin.
    """
    if model is None:
        raise HTTPException(503, "Model belum dimuat")

    import pandas as pd

    X = pd.DataFrame([[getattr(flow, f) for f in FITUR]], columns=FITUR)

    kelas = model.predict(X)[0]

    # Tingkat kepercayaan diambil dari probabilitas kelas terpilih
    confidence = 1.0
    if hasattr(model, "predict_proba"):
        try:
            proba = model.predict_proba(X)[0]
            confidence = float(max(proba))
        except Exception:
            pass

    saran = susun_saran(
        kelas=kelas,
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        confidence=confidence,
        packet_count=flow.packet_count,
        byte_count=flow.byte_count,
        flow_rate=flow.flow_rate,
        dst_port_count=flow.dst_port_count,
        ambang_tinggi=cfg.AMBANG_TINGGI,
        ambang_sedang=cfg.AMBANG_SEDANG,
    )

    entri = {
        "id": next(_penghitung_id),
        "waktu": datetime.now().isoformat(),
        "jenis": "deteksi",
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "kelas": kelas,
        "confidence": confidence,
        "saran": {**saran, "mitigasi_otomatis": False},
        "dimitigasi": False,
    }
    return _catat(entri)


@admin.get("/api/riwayat")
async def riwayat(limit: int = 50, jenis: Optional[str] = None):
    """Riwayat deteksi terbaru. `jenis` opsional, misalnya `insiden`."""
    data = riwayat_deteksi
    if jenis:
        data = [d for d in data if d.get("jenis") == jenis]
    return {"total": len(data), "data": data[:limit]}


@admin.get("/api/trafik")
async def daftar_trafik(limit: int = 60):
    """Jumlah flow per kelas untuk tiap jendela 60 detik (terbaru di akhir)."""
    data = list(trafik)[-limit:]
    return {"total": len(trafik), "data": data}


@admin.get("/api/persetujuan")
async def daftar_persetujuan():
    """Insiden yang menunggu persetujuan administrator (terlama di depan)."""
    return {"data": list(antrean_persetujuan.values())}


@admin.get("/api/ringkasan")
async def ringkasan():
    """Ringkasan statistik untuk ditampilkan pada dashboard."""
    deteksi_saja = [d for d in riwayat_deteksi if d.get("jenis") == "deteksi"]
    insiden = [d for d in riwayat_deteksi if d.get("jenis") == "insiden"]

    per_kelas = {}
    for d in deteksi_saja:
        k = d.get("kelas", "tidak diketahui")
        per_kelas[k] = per_kelas.get(k, 0) + 1

    trafik_per_kelas = {}
    for t in trafik:
        for k, n in t["per_kelas"].items():
            trafik_per_kelas[k] = trafik_per_kelas.get(k, 0) + n

    insiden_per_status = {}
    insiden_per_kelas = {}
    for d in insiden:
        insiden_per_status[d["status"]] = insiden_per_status.get(d["status"], 0) + 1
        insiden_per_kelas[d["kelas"]] = insiden_per_kelas.get(d["kelas"], 0) + 1

    return {
        "total_deteksi": len(deteksi_saja),
        "per_kelas": per_kelas,
        "total_mitigasi": sum(1 for d in deteksi_saja + insiden if d.get("dimitigasi")),
        "ip_terblokir": mitigator.daftar_terblokir() if mitigator else [],
        "trafik_per_kelas": trafik_per_kelas,
        "total_insiden": len(insiden),
        "insiden_per_status": insiden_per_status,
        "insiden_per_kelas": insiden_per_kelas,
    }


@admin.get("/api/terblokir")
async def terblokir():
    """Daftar alamat IP yang sedang diblokir."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")
    return {"data": mitigator.daftar_terblokir()}


@admin.post("/api/mitigasi/blokir")
async def blokir_manual(req: MitigasiRequest):
    """Memblokir alamat IP secara manual atas persetujuan administrator."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")

    # --- guard: IP di allowlist tidak boleh diblokir (gateway/collector/host) ---
    if req.ip in cfg.ALLOWLIST:
        raise HTTPException(400, f"{req.ip} ada di allowlist dan tidak boleh diblokir")

    berhasil = await _mitigasi(mitigator.blokir, req.ip, req.durasi_menit, req.alasan)
    _audit("blokir", "admin", ip=[req.ip], durasi_menit=req.durasi_menit, alasan=req.alasan,
           berhasil=berhasil, dry_run=cfg.DRY_RUN,
           tahap_router=(mitigator.hasil_terakhir or {}).get("tahap"))
    if not berhasil:
        raise HTTPException(500, f"Gagal memblokir {req.ip}")

    _catat({
        "waktu": datetime.now().isoformat(),
        "jenis": "mitigasi_manual",
        "src_ip": req.ip,
        "keterangan": f"Diblokir manual selama {req.durasi_menit} menit",
    })
    await _siarkan_mitigasi("blokir", [req.ip], "manual")
    await _rekonsiliasi_mitigasi()

    return {"status": "berhasil", "ip": req.ip}


@admin.post("/api/mitigasi/cabut")
async def cabut_manual(req: MitigasiRequest):
    """Mencabut pemblokiran alamat IP."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")

    berhasil = await _mitigasi(mitigator.cabut, req.ip)
    _audit("cabut", "admin", ip=[req.ip], berhasil=berhasil, dry_run=cfg.DRY_RUN)
    if not berhasil:
        raise HTTPException(500, f"Gagal mencabut blokir {req.ip}")

    _catat({
        "waktu": datetime.now().isoformat(),
        "jenis": "pencabutan_manual",
        "src_ip": req.ip,
        "keterangan": "Blokir dicabut manual",
    })
    await _siarkan_mitigasi("cabut", [req.ip], "manual")

    return {"status": "berhasil", "ip": req.ip}


def _ambil_menunggu(id_insiden):
    entri = antrean_persetujuan.get(id_insiden)
    if entri is None:
        ada = next((d for d in riwayat_deteksi if d.get("id") == id_insiden), None)
        if ada is None:
            raise HTTPException(404, f"Insiden {id_insiden} tidak ditemukan")
        raise HTTPException(409, f"Insiden {id_insiden} berstatus '{ada.get('status')}'")
    return entri


@admin.post("/api/mitigasi/setujui/{id_insiden}")
async def setujui(id_insiden: int,
                  durasi_menit: Optional[int] = Query(None, ge=1, le=MAKS_DURASI_MENIT)):
    """Menyetujui pemblokiran kandidat IP pada insiden yang menunggu persetujuan."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")
    entri = _ambil_menunggu(id_insiden)

    durasi = durasi_menit or cfg.DURASI_BLOKIR_MENIT
    diblokir = await _mitigasi(
        mitigator.blokir_banyak,
        entri["ip_kandidat"],
        durasi,
        f"disetujui admin: {entri['kelas']} {entri['kunci']}",
    )
    _audit("setujui", "admin", insiden=id_insiden, ip=diblokir,
           gagal=sorted(set(entri["ip_kandidat"]) - set(diblokir)), durasi_menit=durasi,
           berhasil=bool(diblokir), dry_run=cfg.DRY_RUN)
    if not diblokir:
        raise HTTPException(500, f"Gagal memblokir {entri['ip_kandidat']}")

    t = _sekarang()
    entri.update({
        "status": "disetujui",
        "dimitigasi": True,
        "status_router": "dry_run" if cfg.DRY_RUN else "terverifikasi",
        "ip_blokir": diblokir,
        "t_mitigasi": _iso(t),
        # Mencakup waktu menunggu keputusan admin; tidak disamakan dengan
        # waktu pemblokiran otomatis (Tabel 4.18)
        "jenis_latensi_mitigasi": "persetujuan_dan_penerapan",
    })
    terapkan_status(entri.get("saran"), "disetujui", durasi)
    # Latensi mitigasi di sini mencakup waktu tunggu keputusan admin
    entri["latensi_detik"]["mitigasi"] = _selisih_detik(
        t, datetime.fromisoformat(entri["t_window_end"])
    )
    antrean_persetujuan.pop(id_insiden, None)
    _arsipkan(cfg.BERKAS_ARSIP_RIWAYAT, entri)
    await _siarkan_mitigasi("blokir", diblokir, "manual")
    await _siarkan_insiden(entri)
    return entri


@admin.post("/api/mitigasi/tolak/{id_insiden}")
async def tolak(id_insiden: int):
    """Menolak pemblokiran; insiden tetap tercatat dengan status ditolak."""
    entri = _ambil_menunggu(id_insiden)
    entri["status"] = "ditolak"
    terapkan_status(entri.get("saran"), "ditolak")
    antrean_persetujuan.pop(id_insiden, None)
    _audit("tolak", "admin", insiden=id_insiden, ip_kandidat=entri["ip_kandidat"])
    _arsipkan(cfg.BERKAS_ARSIP_RIWAYAT, entri)
    # Penolakan tidak mengubah firewall, jadi cukup pembaruan insiden
    await _siarkan_insiden(entri)
    return entri


async def _snapshot():
    insiden = [d for d in riwayat_deteksi if d.get("jenis") == "insiden"]
    return {
        "tipe": "snapshot",
        "status": await status(),
        "insiden": insiden[:SNAPSHOT_INSIDEN],
        "terblokir": mitigator.daftar_terblokir() if mitigator else [],
        "trafik": list(trafik)[-SNAPSHOT_TRAFIK:],
    }


@app.websocket("/ws")
async def umpan_ws(ws: WebSocket):
    """
    Umpan real-time: satu pesan `snapshot` saat tersambung, lalu pesan
    `trafik` / `insiden` / `mitigasi` / `status` / `ping` dari siaran.
    Pesan dari klien diabaikan; loop baca hanya untuk mendeteksi putus.

    Browser tidak menerapkan CORS pada WebSocket, jadi handshake dicek
    sendiri: sumber, Origin, dan sesi admin. Tanpa ini situs lain yang
    dibuka admin dapat membaca seluruh umpan insiden.
    """
    if _cek_akses_admin(ws) or not sesi.valid(ws.cookies.get(km.NAMA_COOKIE)):
        await ws.close(code=1008)  # policy violation
        return
    await koneksi_ws.connect(ws, pesan_awal=_snapshot)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        koneksi_ws.disconnect(ws)


@admin.post("/api/sinkron-router")
async def sinkron_router():
    """Menyamakan daftar blokir backend dengan BLOKIR_NDR di router (butir 28)."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")
    hasil = await _mitigasi(mitigator.sinkronkan_router, cfg.DURASI_BLOKIR_MENIT)
    _audit("sinkron_router", "admin", hasil=hasil)
    if hasil is None:
        raise HTTPException(502, "Router tidak dapat dibaca")
    await _siarkan_status()
    return hasil


@admin.post("/api/setup-firewall")
async def setup_firewall():
    """Menyiapkan struktur firewall di router. Dijalankan sekali di awal."""
    if not mitigator:
        raise HTTPException(503, "Modul mitigasi belum siap")

    berhasil = await _mitigasi(mitigator.siapkan_firewall)
    _audit("setup_firewall", "admin", berhasil=berhasil, dry_run=cfg.DRY_RUN)
    return {"status": "berhasil" if berhasil else "gagal"}


app.include_router(admin)


if __name__ == "__main__":
    import uvicorn
    # Hanya dari mesin ini; saat lab jalankan dengan --host 192.168.172.1
    uvicorn.run(app, host="127.0.0.1", port=8000)

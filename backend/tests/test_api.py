"""Uji ujung ke ujung: POST /api/ingest -> pekerja -> riwayat insiden."""

import time

import pytest

from conftest import ALASAN_MODEL, FIXTURE_CSV, model_cocok

# Hanya untuk tes yang memproses CSV lewat model; tes lain tetap berjalan
butuh_model = pytest.mark.skipif(not model_cocok(), reason=ALASAN_MODEL)

STEMPEL = ("t_window_end", "t_diterima", "t_klasifikasi", "t_mitigasi")


def tunggu_antrean(klien, batas=60):
    import main
    akhir = time.time() + batas
    while time.time() < akhir:
        # qsize() sudah 0 begitu pekerja MENGAMBIL item, padahal insiden dan
        # blokirnya belum selesai; _unfinished_tasks baru 0 setelah task_done()
        if main.antrean._unfinished_tasks == 0 and klien.get("/api/trafik").json()["total"] > 0:
            return
        time.sleep(0.2)
    raise AssertionError("antrean tidak selesai diproses")


@pytest.fixture(scope="module")
def insiden(klien):
    r = klien.post(
        "/api/ingest",
        content=FIXTURE_CSV.read_bytes(),
        headers={"Content-Type": "text/csv", "X-Nama-File": "nfcapd.202610160942"},
    )
    assert r.status_code == 202
    tunggu_antrean(klien)
    return klien.get("/api/riwayat", params={"jenis": "insiden", "limit": 500}).json()["data"]


@butuh_model
def test_status_dry_run(klien):
    s = klien.get("/api/status").json()
    assert s["model_dimuat"] and s["dry_run"] is True


@butuh_model
def test_ingest_menghasilkan_insiden_terkelompok(klien, insiden):
    assert insiden
    trafik = klien.get("/api/trafik").json()["data"][-1]
    serangan = trafik["per_kelas"]["ddos_flood"] + trafik["per_kelas"]["port_scanning"]
    assert len(insiden) < serangan
    for e in insiden:
        assert e["jenis"] == "insiden"
        assert e["nama_file"] == "nfcapd.202610160942"
        for k in STEMPEL:
            assert k in e
        assert e["t_window_end"] and e["t_diterima"] and e["t_klasifikasi"]
        if e["status"] == "blokir_otomatis":
            assert e["t_mitigasi"] and e["dimitigasi"]
            assert e["status_router"] == "dry_run"
            assert e["jenis_latensi_mitigasi"] == "otomatis"
            assert e["t_percobaan_mitigasi"]


@butuh_model
def test_allowlist_tidak_diblokir(klien, insiden):
    import konfigurasi as cfg
    terblokir = {d["ip"] for d in klien.get("/api/terblokir").json()["data"]}
    assert not (terblokir & cfg.ALLOWLIST)
    assert not any(ip.startswith("192.168.10.") for ip in terblokir)


@butuh_model
def test_id_unik(insiden):
    ids = [e["id"] for e in insiden]
    assert len(ids) == len(set(ids))


def test_ingest_kosong_ditolak(klien):
    r = klien.post("/api/ingest", content=b"  \n", headers={"Content-Type": "text/csv"})
    assert r.status_code == 400


@butuh_model
def test_ingest_multipart(klien):
    r = klien.post("/api/ingest", files={"file": ("x.csv", FIXTURE_CSV.read_bytes(), "text/csv")})
    assert r.status_code == 202
    assert r.json()["nama"] == "x.csv"
    tunggu_antrean(klien)


def test_ingest_path_di_luar_folder_ditolak(klien):
    r = klien.post("/api/ingest", json={"path": str(FIXTURE_CSV)})
    assert r.status_code == 403


def catatan_manual(klien, ip):
    data = klien.get("/api/riwayat", params={"jenis": "mitigasi_manual", "limit": 500}).json()["data"]
    return [d for d in data if d["src_ip"] == ip]


def test_blokir_manual_gagal_di_router_dilaporkan_gagal(klien, monkeypatch):
    import main
    # Router menolak (mis. SSH gagal saat DRY_RUN=false): API tidak boleh
    # mengaku berhasil, mencatat, atau menyiarkan pemblokiran
    monkeypatch.setattr(main.mitigator, "blokir", lambda ip, durasi, alasan: False)
    ip = "203.0.113.201"  # TEST-NET-3: di luar rentang IP fixture
    r = klien.post("/api/mitigasi/blokir", json={"ip": ip, "durasi_menit": 5})
    assert r.status_code == 500
    assert catatan_manual(klien, ip) == []
    terblokir = {d["ip"] for d in klien.get("/api/terblokir").json()["data"]}
    assert ip not in terblokir


def test_blokir_manual_berhasil(klien):
    ip = "203.0.113.202"
    r = klien.post("/api/mitigasi/blokir", json={"ip": ip, "durasi_menit": 5})
    assert r.status_code == 200 and r.json() == {"status": "berhasil", "ip": ip}
    assert len(catatan_manual(klien, ip)) == 1
    assert ip in {d["ip"] for d in klien.get("/api/terblokir").json()["data"]}


def tunggu_persetujuan(klien, minimal, batas=60):
    akhir = time.time() + batas
    while time.time() < akhir:
        menunggu = klien.get("/api/persetujuan").json()["data"]
        if len(menunggu) >= minimal:
            return menunggu
        time.sleep(0.2)
    raise AssertionError(f"kurang dari {minimal} insiden menunggu persetujuan")


@butuh_model
def test_setujui_dan_tolak(klien, insiden, monkeypatch):
    import konfigurasi as cfg
    # Dengan ambang default seluruh insiden fixture diblokir otomatis;
    # ambang > 1 memaksa sumbernya masuk antrean persetujuan
    monkeypatch.setattr(cfg, "AMBANG_CONF_BLOKIR", 1.01)
    r = klien.post("/api/ingest", content=FIXTURE_CSV.read_bytes(),
                   headers={"Content-Type": "text/csv"})
    assert r.status_code == 202
    a, b = tunggu_persetujuan(klien, 2)[:2]

    r = klien.post(f"/api/mitigasi/setujui/{a['id']}")
    assert r.status_code == 200
    hasil = r.json()
    assert hasil["status"] == "disetujui" and hasil["dimitigasi"]
    assert hasil["t_mitigasi"] and hasil["latensi_detik"]["mitigasi"] is not None
    assert hasil["jenis_latensi_mitigasi"] == "persetujuan_dan_penerapan"
    terblokir = {d["ip"] for d in klien.get("/api/terblokir").json()["data"]}
    assert set(a["ip_kandidat"]) <= terblokir

    r = klien.post(f"/api/mitigasi/tolak/{b['id']}")
    assert r.status_code == 200 and r.json()["status"] == "ditolak"

    assert klien.post(f"/api/mitigasi/setujui/{a['id']}").status_code == 409
    assert klien.post(f"/api/mitigasi/tolak/{b['id']}").status_code == 409
    assert klien.post("/api/mitigasi/setujui/999999").status_code == 404


def _baca_arsip(berkas):
    import json
    if not berkas.exists():
        return []
    return [json.loads(b) for b in berkas.read_text(encoding="utf-8").splitlines() if b.strip()]


@butuh_model
def test_arsip_riwayat_bertahan_di_disk(klien, insiden):
    """Insiden final dan ringkasan jendela ikut ditulis ke DIR_STATUS."""
    import konfigurasi as cfg
    arsip = {}
    for e in _baca_arsip(cfg.BERKAS_ARSIP_RIWAYAT):
        arsip[e["id"]] = e          # baris terakhir per id = keadaan final
    for e in insiden:
        assert e["id"] in arsip
        assert arsip[e["id"]]["latensi_detik"]["deteksi"] is not None
        assert not any(k.startswith("_") for k in arsip[e["id"]])
    assert _baca_arsip(cfg.BERKAS_ARSIP_TRAFIK)


@butuh_model
def test_arsip_mencatat_keputusan_admin(klien):
    """Setelah test_setujui_dan_tolak, status final di arsip ikut berubah."""
    import konfigurasi as cfg
    status = {e["status"] for e in _baca_arsip(cfg.BERKAS_ARSIP_RIWAYAT)}
    assert {"disetujui", "ditolak"} <= status


@butuh_model
def test_flow_terlambat_digabung_ke_jendela_asal(klien):
    """
    Butir 41: flow jendela 09:42 yang tiba pada file berikutnya digabung ke
    jendela asalnya. Hasil akhirnya sama dengan memproses jendela utuh
    sekaligus: tidak ada insiden ganda, ringkasan trafik tidak ditimpa
    potongan kedua, dan id insiden pertama tetap.
    """
    import main

    def ingest(isi, nama):
        r = klien.post("/api/ingest", content=isi,
                       headers={"Content-Type": "text/csv", "X-Nama-File": nama})
        assert r.status_code == 202
        tunggu_antrean(klien)

    def insiden_jendela(window, nama):
        data = klien.get("/api/riwayat", params={"jenis": "insiden", "limit": 500}).json()["data"]
        hasil = {}
        for e in data:
            if e["window"] == window and e["nama_file"] == nama:
                kunci = (e["kelas"], e["kunci"], e["bagian"])
                assert kunci not in hasil, f"insiden ganda {kunci}"
                hasil[kunci] = e
        return hasil

    baris = FIXTURE_CSV.read_bytes().decode().splitlines(keepends=True)
    header, data = baris[0], baris[1:]
    potong = len(data) - 400

    # Acuan: jendela utuh diproses sekaligus
    ingest((header + "".join(data)).encode(), "utuh")
    acuan_trafik = klien.get("/api/trafik").json()["data"][-1]
    window = acuan_trafik["window"]
    acuan = insiden_jendela(window, "utuh")
    n_riwayat_acuan = len(main.riwayat_deteksi)

    # Jendela yang sama dikirim dalam dua potongan
    main.jendela_terproses.clear()
    ingest((header + "".join(data[:potong])).encode(), "potongan1")
    pertama = insiden_jendela(window, "potongan1")
    n_trafik = klien.get("/api/trafik").json()["total"]
    ingest((header + "".join(data[potong:])).encode(), "potongan2")

    trafik = klien.get("/api/trafik").json()
    assert trafik["total"] == n_trafik            # tidak ada entri jendela baru
    akhir = trafik["data"][-1]
    assert akhir["window"] == window and akhir["jumlah_pembaruan"] == 1
    assert akhir["per_kelas"] == acuan_trafik["per_kelas"]   # sama dengan jendela utuh

    kedua = insiden_jendela(window, "potongan1")
    # insiden dari potongan pertama tetap dengan id yang sama
    for kunci, e in pertama.items():
        assert kedua[kunci]["id"] == e["id"]
    # tiap insiden hanya sekali, dan isinya sama dengan pemrosesan jendela utuh
    assert set(kedua) == set(acuan)
    for kunci, e in kedua.items():
        assert e["jumlah_flow"] == acuan[kunci]["jumlah_flow"]
        assert e["status"] == acuan[kunci]["status"]
    assert any(e["jumlah_pembaruan"] == 1 and e["nama_file_pembaruan"] == "potongan2"
               for e in kedua.values())

    # potongan kedua yang dikirim ulang tidak mengubah apa pun
    n_riwayat = len(main.riwayat_deteksi)
    ingest((header + "".join(data[potong:])).encode(), "potongan2-ulang")
    assert len(main.riwayat_deteksi) == n_riwayat
    assert klien.get("/api/trafik").json()["data"][-1]["jumlah_pembaruan"] == 1
    assert n_riwayat_acuan <= n_riwayat

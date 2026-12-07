"""
Koreksi Pak Deni 7 Des 2026 (butir 30, 36, 37, 39, 58, 60):
status dimitigasi berasal dari verifikasi router, waktu pemblokiran dihitung
dari verifikasi pertama (bukan percobaan yang gagal), id insiden persisten.
"""

import asyncio
import json
from datetime import datetime, timedelta

import pytest

import main

T0 = datetime(2026, 11, 27, 18, 15, 0)  # akhir jendela


class MitigatorPalsu:
    def __init__(self, terblokir=()):
        self.terblokir = {ip: T0 + timedelta(minutes=15) for ip in terblokir}


@pytest.fixture
def mitigator_palsu(monkeypatch):
    m = MitigatorPalsu()
    monkeypatch.setattr(main, "mitigator", m)
    monkeypatch.setattr(main.cfg, "DRY_RUN", False)
    return m


def _entri(ip):
    return {
        "id": 9001, "status": main.kp.BLOKIR_OTOMATIS, "ip_blokir": list(ip),
        "dimitigasi": False, "t_mitigasi": None, "t_percobaan_mitigasi": None,
        "t_window_end": T0.isoformat(),
        "latensi_detik": {"deteksi": 15.0, "percobaan_mitigasi": None, "mitigasi": None},
    }


def test_percobaan_gagal_verifikasi_tidak_dihitung_sebagai_mitigasi(mitigator_palsu):
    e = _entri(["192.168.20.101", "192.168.20.102"])
    # Commit pertama 38,7 detik setelah akhir jendela, IP tidak terbaca di router
    assert not main._tandai_mitigasi(e, T0 + timedelta(seconds=38.7), T0)
    assert e["dimitigasi"] is False
    assert e["status_router"] == "belum_terverifikasi"
    assert e["t_mitigasi"] is None and e["latensi_detik"]["mitigasi"] is None


def test_rekonsiliasi_memakai_waktu_verifikasi_pertama(mitigator_palsu, monkeypatch):
    e = _entri(["192.168.20.101", "192.168.20.102"])
    e["t_percobaan_mitigasi"] = (T0 + timedelta(seconds=38.7)).isoformat()
    main._tandai_mitigasi(e, T0 + timedelta(seconds=38.7), T0)
    monkeypatch.setattr(main, "riwayat_deteksi", [e])
    monkeypatch.setattr(main, "_arsipkan", lambda *a, **k: None)
    monkeypatch.setattr(main, "_audit", lambda *a, **k: None)

    async def diam(_):
        return None
    monkeypatch.setattr(main, "_siarkan_insiden", diam)

    # Pengiriman ulang berhasil terverifikasi 94 detik setelah akhir jendela
    mitigator_palsu.terblokir.update(
        {ip: T0 + timedelta(minutes=15) for ip in e["ip_blokir"]})
    monkeypatch.setattr(main, "_sekarang", lambda: T0 + timedelta(seconds=94))
    asyncio.run(main._rekonsiliasi_mitigasi())

    assert e["dimitigasi"] is True and e["status_router"] == "terverifikasi"
    assert e["latensi_detik"]["mitigasi"] == pytest.approx(94, abs=0.1)
    assert e["jenis_latensi_mitigasi"] == "otomatis"


def test_mitigasi_terverifikasi_tidak_dibatalkan_kedaluwarsa(mitigator_palsu):
    e = _entri(["192.168.20.101"])
    mitigator_palsu.terblokir["192.168.20.101"] = T0
    assert main._tandai_mitigasi(e, T0 + timedelta(seconds=20), T0)
    mitigator_palsu.terblokir.clear()          # kedaluwarsa lalu dicabut
    main._tandai_mitigasi(e, T0 + timedelta(seconds=200), T0)
    assert e["dimitigasi"] is True
    assert e["latensi_detik"]["mitigasi"] == pytest.approx(20, abs=0.1)


def test_id_insiden_dilanjutkan_dari_arsip(tmp_path):
    berkas = tmp_path / "riwayat.jsonl"
    assert main._id_awal_dari_arsip(berkas) == 1          # arsip belum ada
    berkas.write_text("\n".join(json.dumps(d) for d in (
        {"id": 7}, {"id": 41}, {"id": 12}, {"tanpa_id": True})) + "\nrusak\n",
        encoding="utf-8")
    assert main._id_awal_dari_arsip(berkas) == 42

"""Final demo betiği testleri (lab erişimi olmadan): demo DB hazırlığı canlı DB'yi bir kez
yedekler, alarmları temizler ve cihaz IP'lerini canlı duruma göre günceller."""
import time

from experiments import demo
from rogueguard import db

CAM = "00:40:8c:3a:51:b2"


def _alerts(path) -> list[str]:
    conn = db.connect(str(path))
    rows = [r[0] for r in conn.execute("SELECT reason FROM alerts ORDER BY id")]
    conn.close()
    return rows


def _add_alert(path, reason: str) -> None:
    conn = db.connect(str(path))
    conn.execute("INSERT INTO alerts (ts, mac, type, severity, reason) VALUES (?, ?, ?, ?, ?)",
                 (time.time(), CAM, "impersonation", "high", reason))
    conn.close()


def _make_dbs(tmp_path):
    baseline, live = tmp_path / "baseline.db", tmp_path / "data" / "rogueguard.db"
    conn = db.connect(str(baseline))
    conn.execute("INSERT INTO devices (mac, ip, status) VALUES (?, ?, 'approved')",
                 (CAM, "10.20.0.111"))
    conn.close()
    db.connect(str(live)).close()
    return baseline, live, live.with_name("rogueguard.pre-demo.db")


def test_demo_db_keeps_first_backup(tmp_path):
    baseline, live, backup = _make_dbs(tmp_path)
    _add_alert(live, "eski canlı test")

    assert demo.prepare_demo_db(baseline, live, backup, {}) is True
    assert _alerts(backup) == ["eski canlı test"]
    assert _alerts(live) == []

    _add_alert(live, "prova alarmı")
    assert demo.prepare_demo_db(baseline, live, backup, {}) is False
    assert _alerts(backup) == ["eski canlı test"]
    assert _alerts(live) == []


def test_demo_db_updates_ips(tmp_path):
    baseline, live, backup = _make_dbs(tmp_path)
    demo.prepare_demo_db(baseline, live, backup, {CAM: "10.20.0.190"})
    conn = db.connect(str(live))
    assert conn.execute("SELECT ip FROM devices WHERE mac=?", (CAM,)).fetchone()[0] == "10.20.0.190"
    conn.close()


def test_clear_llm_cache_removes_file_once(tmp_path):
    cache = tmp_path / "llm_cache.json"
    cache.write_text('{"abc": {"label": "camera"}}')

    assert demo.clear_llm_cache(cache) is True
    assert not cache.exists()
    assert demo.clear_llm_cache(cache) is False   # dosya yokken sessizce geçer

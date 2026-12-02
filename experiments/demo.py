"""Final demo (≤ 5 dk) betiği. VM'de `rogue` kullanıcısıyla çalışır, lab'ı hazırlar ve iki canlı
adımı tek komutla tetikler: attack (R3: cam-01 taklidi → impersonation/T1036 → br-quar) ve
newdevice (yeni cihaz → unknown_device/T1200 → onay dashboard'dan). Daemon tmux `rg-demo`
oturumunda canlı DB'yle `protect --profile full` olarak çalışır; dashboard da aynı DB'yi okur.

Kullanım (~/rogueguard):
  .venv/bin/python -m experiments.demo prep        # demodan ~10 dk önce (Wazuh'u da açar)
  .venv/bin/python -m experiments.demo attack
  .venv/bin/python -m experiments.demo newdevice
  .venv/bin/python -m experiments.demo reset       # prova arası / demo sonrası"""
import argparse
import shlex
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from experiments import lab_ops, scenarios
from experiments.run_scenarios import BASELINE_DB, copy_db
from rogueguard import config

ROOT = config.ROOT
DEMO_SESSION = "rg-demo"
DASH_SESSION = "rg-dash"
WAZUH = "wazuh"
BACKUP_NAME = "rogueguard.pre-demo.db"
WAZUH_TIMEOUT = 240       # sn: Wazuh dashboard'unun (8443) açılması
SETTLE_S = 10             # sn: daemon açıldıktan sonra dengelenme
STEP_TIMEOUT = 30         # sn: canlı adımda alarm/karantina için en uzun bekleme
APPROVE_TIMEOUT = 120     # sn: sunucunun dashboard'dan onay vermesi
PING_TARGET = "1.1.1.1"


# --- Demo veritabanı -------------------------------------------------------------------

def prepare_demo_db(baseline: Path, live: Path, backup: Path, mac_ips: dict[str, str]) -> bool:
    """Canlı DB'yi (yoksa) bir kez yedekler, yerine öğrenilmiş envanterin temiz kopyasını koyar.
    Yedek bu çağrıda alındıysa True döner; var olan yedeğe asla yazılmaz."""
    made = False
    if not backup.exists() and live.exists():
        conn = sqlite3.connect(live)
        conn.execute("VACUUM INTO ?", (str(backup),))
        conn.close()
        made = True
    copy_db(baseline, live, mac_ips)
    return made


def clear_llm_cache(path: Path) -> bool:
    """LLM tahmin önbelleğini siler; demoda "LLM ile Tahmin Et" canlı çağrı olarak görünsün.
    Dosya yoksa bir şey yapmaz. Silindiyse True döner."""
    if not path.exists():
        return False
    path.unlink()
    return True


def _live_db(cfg: dict[str, Any]) -> sqlite3.Connection:
    conn = sqlite3.connect(cfg["database"]["path"], timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _wait_alert(cfg: dict[str, Any], mac: str, atype: str, since: float,
                need_contained: bool = False) -> sqlite3.Row | None:
    end = time.time() + STEP_TIMEOUT
    while time.time() < end:
        conn = _live_db(cfg)
        row = conn.execute("SELECT * FROM alerts WHERE mac=? AND type=? AND ts>=? ORDER BY id "
                           "LIMIT 1", (mac, atype, since - 1)).fetchone()
        conn.close()
        if row and (row["contained_at"] or not need_contained):
            return row
        time.sleep(0.3)
    return None


def _device_status(cfg: dict[str, Any], mac: str) -> str | None:
    conn = _live_db(cfg)
    row = conn.execute("SELECT status FROM devices WHERE mac=?", (mac,)).fetchone()
    conn.close()
    return row["status"] if row else None


# --- Lab hazırlığı ---------------------------------------------------------------------

def _fix_incusbr0(router: str) -> list[str]:
    """VM askıdan dönünce incusbr0 IPv4'ünü kaybeder (CLAUDE.md §0)."""
    if "inet " in lab_ops.run(["ip", "-4", "addr", "show", "incusbr0"], check=False):
        return []
    print("incusbr0 IPv4 yok → incus yeniden başlatılıyor")
    lab_ops.run(["sudo", "-n", "systemctl", "restart", "incus"], timeout=180)
    time.sleep(5)
    lab_ops.incus_exec(router, "networkctl reconfigure eth0", check=False)
    time.sleep(3)
    ok = "inet " in lab_ops.run(["ip", "-4", "addr", "show", "incusbr0"], check=False)
    return [] if ok else ["incusbr0 IPv4 geri gelmedi"]


def _http_code(url: str) -> str:
    return lab_ops.run(["curl", "-sk", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", url],
                       check=False).strip()


def _start_wazuh() -> list[str]:
    if lab_ops.containers()[WAZUH]["status"] != "Running":
        print("Wazuh başlatılıyor (birkaç dakika sürebilir)")
        lab_ops.run(["incus", "start", WAZUH])
    end = time.time() + WAZUH_TIMEOUT
    while time.time() < end:
        if _http_code("https://127.0.0.1:8443") in ("200", "302"):
            return []
        time.sleep(5)
    return [f"Wazuh dashboard {WAZUH_TIMEOUT} sn'de açılmadı (https://<VM_IP>:8443)"]


def _stop_daemon() -> None:
    lab_ops.kill_stray()   # SIGINT ile temiz kapanış, sonra kalanı öldürür
    lab_ops.run(["tmux", "kill-session", "-t", DEMO_SESSION], check=False)


def _start_daemon() -> list[str]:
    cmd = (f"cd {shlex.quote(str(ROOT))} && sudo -n .venv/bin/python -m rogueguard protect "
           f"--profile full 2>&1 | tee -a data/demo-daemon.log")
    lab_ops.run(["tmux", "new", "-d", "-s", DEMO_SESSION, cmd])
    time.sleep(SETTLE_S)
    alive = lab_ops.run(["pgrep", "-f", "rogueguard protect --profile full"], check=False)
    return [] if alive.strip() else ["protect daemon açılmadı (data/demo-daemon.log)"]


def _check_dashboard() -> list[str]:
    url = "http://127.0.0.1:8501/_stcore/health"
    if lab_ops.run(["curl", "-s", "-m", "3", url], check=False).strip() == "ok":
        return []
    cmd = (f"cd {shlex.quote(str(ROOT))} && .venv/bin/python -m streamlit run dashboard/app.py "
           f"--server.address 0.0.0.0 --server.port 8501 --server.headless true")
    lab_ops.run(["tmux", "kill-session", "-t", DASH_SESSION], check=False)
    lab_ops.run(["tmux", "new", "-d", "-s", DASH_SESSION, cmd])
    for _ in range(20):
        time.sleep(1)
        if lab_ops.run(["curl", "-s", "-m", "3", url], check=False).strip() == "ok":
            return []
    return ["Streamlit dashboard açılmadı (tmux rg-dash)"]


def prep(cfg: dict[str, Any], devices: dict[str, dict[str, Any]], wazuh: bool) -> None:
    rcfg = cfg["router"]
    problems = _fix_incusbr0(rcfg["container"])
    if wazuh:
        problems += _start_wazuh()
    _stop_daemon()
    lab_ops.rogue_reset()
    if lab_ops.has_reservation(rcfg["container"]):
        lab_ops.dnsmasq_clear(rcfg["container"], [])
    ips = lab_ops.ensure_legit(list(devices))   # karantinadaki cam-01'i de geri getirir
    lab_ops.flush_block(rcfg["container"], rcfg["table"], rcfg["block_set"])
    live = Path(cfg["database"]["path"])
    if prepare_demo_db(BASELINE_DB, live, live.with_name(BACKUP_NAME),
                       {devices[n]["mac"].lower(): ip for n, ip in ips.items()}):
        print(f"canlı DB yedeklendi: data/{BACKUP_NAME}")
    if clear_llm_cache(ROOT / cfg["classify"]["cache_path"]):
        print("LLM önbelleği silindi (dashboard'da LLM sütunu boş başlar)")
    problems += _start_daemon()
    problems += _check_dashboard()
    for name, ip in sorted(ips.items()):
        print(f"  {name:<11} {ip}")
    print("HAZIR" if not problems else "EKSİK:\n  - " + "\n  - ".join(problems))


# --- Canlı adımlar ---------------------------------------------------------------------

def _ctx(cfg: dict[str, Any], devices: dict[str, dict[str, Any]], tmp: Path) -> scenarios.Ctx:
    ips = {n: lab_ops.state(c)["ipv4"] for n, c in lab_ops.containers().items() if n in devices}
    return scenarios.Ctx(0, devices, ips, cfg, tmp, lambda mac: None, lambda mac: None,
                         lambda mac: set())   # rep=0 → kurban cam-01


def attack(cfg: dict[str, Any], devices: dict[str, dict[str, Any]]) -> None:
    print("R3: rogue cam-01'in MAC, hostname, port/banner, mDNS ve MQTT profilini kopyalıyor…")
    with tempfile.TemporaryDirectory() as t:
        started = scenarios.r3(_ctx(cfg, devices, Path(t)))
    mac = started.expectation.target_mac
    alert = _wait_alert(cfg, mac, "impersonation", started.t0, need_contained=True)
    if alert is None:
        print(f"ALARM YOK ({STEP_TIMEOUT} sn) → yedek kayda geç")
        return
    bridge = lab_ops.state(lab_ops.containers()[lab_ops.ROGUE])["parent"]
    print(f"ALARM      {alert['type']}  {alert['attack_id']}  önem={alert['severity']}  "
          f"TTD {alert['ts'] - started.t0:.2f} sn")
    print(f"KARANTİNA  {lab_ops.ROGUE} eth0 → {bridge}  TTC {alert['contained_at'] - started.t0:.2f} sn")
    print(f"neden: {alert['reason']}")


def _internet(name: str, tries: int = 1) -> bool:
    for _ in range(tries):
        out = lab_ops.incus_exec(name, f"ping -c1 -W2 {PING_TARGET} 2>&1; true", check=False)
        if " 0% packet loss" in out:
            return True
        time.sleep(1)
    return False


def newdevice(cfg: dict[str, Any], devices: dict[str, dict[str, Any]]) -> None:
    lab_ops.rogue_reset()
    mac = lab_ops.random_rogue_mac()
    hostname = "newcam-" + mac[-5:].replace(":", "")
    print(f"Yeni cihaz: {hostname} ({mac})")
    with tempfile.TemporaryDirectory() as t:
        t0 = scenarios._rogue(_ctx(cfg, devices, Path(t)), mac, hostname)
    alert = _wait_alert(cfg, mac, "unknown_device", t0)
    if alert is None:
        print(f"ALARM YOK ({STEP_TIMEOUT} sn) → yedek kayda geç")
        return
    print(f"ALARM      {alert['type']}  {alert['attack_id']}  aksiyon={alert['action']}  "
          f"TTD {alert['ts'] - t0:.2f} sn")
    print(f"internet:  {'VAR' if _internet(lab_ops.ROGUE) else 'yok (sadece DHCP/DNS)'}")
    print("→ Dashboard → Onay Bekleyenler → Onayla")
    end = time.time() + APPROVE_TIMEOUT
    while time.time() < end and _device_status(cfg, mac) != "approved":
        time.sleep(0.5)
    if _device_status(cfg, mac) != "approved":
        print(f"onay gelmedi ({APPROVE_TIMEOUT} sn)")
        return
    print(f"ONAYLANDI  internet: {'VAR' if _internet(lab_ops.ROGUE, tries=5) else 'yok'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("prep", "attack", "newdevice", "reset"))
    args = ap.parse_args()
    cfg = config.load()
    devices = yaml.safe_load((ROOT / "lab/devices.yaml").read_text())["devices"]
    if args.cmd in ("prep", "reset"):
        prep(cfg, devices, wazuh=args.cmd == "prep")
    elif args.cmd == "attack":
        attack(cfg, devices)
    else:
        newdevice(cfg, devices)


if __name__ == "__main__":
    main()

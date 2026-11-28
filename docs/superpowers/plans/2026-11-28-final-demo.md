# Final Demo Betiği Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `experiments/demo.py`: final demosunun lab hazırlığını ve iki canlı adımını (R3 saldırısı, yeni cihaz) tek komutla çalıştırmak.

**Architecture:** VM'de, `rogue` kullanıcısıyla çalışan bir CLI (`prep | attack | newdevice | reset`). `experiments/lab_ops.py` ile `experiments/scenarios.py` (`r3`, `_rogue`) kullanılır. Daemon `tmux` oturumu `rg-demo` içinde `protect --profile full` olarak çalışır ve canlı DB'yi (`config.yaml` → `data/rogueguard.db`) kullanır; dashboard da aynı DB'yi okur.

**Tech Stack:** Python 3.14, sqlite3, incus, tmux, pytest.

**Spec:** `docs/superpowers/specs/2026-11-28-final-demo-design.md`

## Global Constraints
- Sadece br-iot lab'ına dokun. Host'ta `nft flush ruleset` ve `systemctl restart nftables` kullanılmaz.
- `data/rogueguard.db`'nin demo öncesi hâli `data/rogueguard.pre-demo.db` olarak **bir kez** yedeklenir ve sonraki `prep`/`reset` çağrıları bu yedeğin üzerine yazmaz.
- Kurban sabit: cam-01 (`Ctx.rep = 0` → `VICTIMS[0]`).
- `newdevice` otomatik onay yazmaz, onayı dashboard verir.
- Testler VM'de: `.venv/bin/python -m pytest -q`.

## Review Focus
1. **Peş peşe iki `prep`:** Yedek, ilk demo DB'siyle ezilmemeli. Bunu `test_demo_db_keeps_first_backup` test eder.
2. **`attack` sonrası cam-01:** Durumu `quarantined` olur. `newdevice` cam-01'i yeniden başlatmaz, çünkü canlı DB'de karantinalı MAC'le geri dönmesi gerekir. Geri getirme işi `reset`'indir.
3. **Askıdan dönüş:** `incusbr0` IPv4'ü yoksa `prep` bunu düzeltir. Düzeltemezse "HAZIR" yazmaz.
4. **Wazuh yavaş açılır:** `prep` 8443'ü en fazla 240 sn bekler, süre dolarsa açıkça uyarır.
5. **Yarım kalan `rg-demo` oturumu:** `prep` ve `reset` eski daemon'u (`kill_stray` + `tmux kill-session`) kapatıp temiz başlar.

---

### Task 1: Demo DB kopyalama (ortak yardımcı)

**Files:**
- Modify: `experiments/run_scenarios.py` (`fresh_run_db` → `copy_db` kullanır)
- Create: `experiments/demo.py` (`prepare_demo_db`)
- Test: `tests/test_demo.py`

**Interfaces:**
- Produces: `run_scenarios.copy_db(src: Path, dst: Path, mac_ips: dict[str, str]) -> None`: dst ile -wal/-shm silinir, src kopyalanır ve IP'ler güncellenir (bugünkü `fresh_run_db` gövdesi).
- Produces: `demo.prepare_demo_db(baseline: Path, live: Path, backup: Path, mac_ips: dict[str, str]) -> bool`: backup yoksa live'ı `VACUUM INTO` ile backup'a alır ve True döner, varsa dokunmaz. Sonra `copy_db(baseline, live, mac_ips)`.

- [ ] Test `test_demo_db_keeps_first_backup`: live'da alarm satırı var. İlk çağrı → backup'ta o alarm var, live'da alarm yok. live'a yeni alarm eklenir, ikinci çağrı yapılır → backup'ta hâlâ yalnız ilk alarm var. Dönüş değerleri sırayla `True`, `False`.
- [ ] Test `test_demo_db_updates_ips`: baseline'da cam-01 `10.20.0.111` → mac_ips `{mac: "10.20.0.190"}` → live'da `10.20.0.190`.
- [ ] VM'de testler fail eder → kodu yaz → `.venv/bin/python -m pytest -q` (tümü geçer) → commit.

### Task 2: CLI komutları

**Files:** `experiments/demo.py`

- `prep`:
  - Askı kontrolü: `ip -4 addr show incusbr0` içinde `inet` yoksa `sudo -n systemctl restart incus` ve router'da `networkctl reconfigure eth0` çalışır.
  - `incus start wazuh` (zaten çalışıyorsa sorun değil); `https://127.0.0.1:8443` 302 ya da 200 dönene kadar en fazla 240 sn beklenir.
  - Daemon durdurulur, `rogue_reset`, rezervasyon varsa `dnsmasq_clear`, `ensure_legit(6 cihaz)`, `flush_block` çalışır.
  - `prepare_demo_db(BASELINE_DB, live, live.with_name("rogueguard.pre-demo.db"), ips)` çağrılır.
  - Daemon tmux'ta başlatılır: `tmux new -d -s rg-demo 'sudo -n .venv/bin/python -m rogueguard protect --profile full 2>&1 | tee data/demo-daemon.log'`. 10 sn dengelenme beklenir.
  - Streamlit `http://127.0.0.1:8501/_stcore/health` kontrol edilir. Kapalıysa `tmux new -d -s rg-dash` ile başlatılır.
  - Sonuç: `HAZIR` ya da eksiklerin listesi.
- `attack`: `scenarios.r3(Ctx(rep=0, …))`. Alarm (`impersonation`) ve `contained_at` en fazla 30 sn yoklanır. `TTD`, `TTC`, `attack_id` ve rogue'un eth0 köprüsü (`br-quar`) yazdırılır.
- `newdevice`: `rogue_reset()`, `random_rogue_mac()`, hostname `newcam-<son 4 hex>`, `scenarios._rogue`. `unknown_device` beklenir; rogue'dan `ping -c1 -W2 1.1.1.1` "erişim yok" olarak yazdırılır. Sonra "Dashboard → Onay Bekleyenler → Onayla" yazılır. `devices.status='approved'` en fazla 120 sn beklenir, ardından ping tekrarlanır ("internete çıktı").
- `reset`: daemon durdurulur, ardından `prep`'in Wazuh dışındaki adımları çalışır.
- [ ] `--help` VM'de çalışır → commit.

### Task 3: Prova
- [ ] VM'de `prep` → `attack` → `newdevice` (onayı dashboard'dan ver) → `reset` → tekrar `attack`. Her adım 30 sn içinde sonuç vermeli, meşru cihaz karantinaya düşmemeli (`incus list`). Wazuh'ta rule 100202 görünmeli.
- [ ] Runbook: `notes/Final Demo.md` (konuşma metni + komutlar + yedek planı), `PROGRESS.md`. Commit.

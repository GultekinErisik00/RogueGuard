# RogueGuard — İlerleme

## Oturum 1 — 15 Kasım 2026

### Durum
- [x] VM ayakta: `rogueguard-lab`, Ubuntu 26.10, 4 çekirdek, 9.2 GiB RAM, `enp2s0` = 192.168.23.136/24 (Fusion NAT 192.168.23.0/24)
- [x] `ssh rogue` çalışıyor
- [ ] Şifresiz sudo **yok** → kullanıcıdan `/etc/sudoers.d/rogue` istendi
- [ ] Kök bölüm 28 GB (LVM'de boş alan var, `lvextend` bekliyor, sudo gerekli)
- [x] Swap: kurulumdan gelen 4 GB `/swap.img` var → ayrı `/swapfile` gerekmiyor
- [x] `vm.max_map_count` zaten 1048576 (≥ 262144) → `90-wazuh.conf` gerekmiyor
- Kurulu: tcpdump, tmux, rsync, git, python3. Eksik: incus (apt aday 7.0.1), nmap, arpwatch, python3-venv
- Snap paketi yok (iyi; LXD/snap kurulmayacak)

### Seçilen değerler (§3)
| Yer tutucu | Değer |
| --- | --- |
| `<VM_IP>` | 192.168.23.136 (DHCP; değişirse `~/.ssh/config` güncellenir) |
| `<IOT_SUBNET>` | 10.20.0.0/24 |
| `<IOT_GW_IP>` | 10.20.0.1 |
| `<SENSOR_IOT_IP>` | 10.20.0.2 |
| `<IOT_DHCP_START>`–`<IOT_DHCP_END>` | 10.20.0.100–10.20.0.199 |
| `<QUAR_SUBNET>` / GW / DHCP | 10.20.1.0/24, 10.20.1.1, .100–.199 |
| `<SVC_SUBNET>` / GW / DHCP | 10.20.2.0/24, 10.20.2.1, .100–.199 |
| `<BROKER_MAC>` / `<BROKER_IP>` | 00:16:3e:20:02:10 / 10.20.2.10 |
| `<WAZUH_IP>` | Adım 4'te (incusbr0 subnet'i belli olunca) |

### Adım 1 ilerlemesi
- [x] Şifresiz sudo (`/etc/sudoers.d/rogue`, kullanıcı ekledi)
- [x] `lvextend -r` → `/` 56 GB
- [x] apt upgrade; incus 7.0.1, nmap, arpwatch, python3-venv, dsniff kuruldu
- [x] `rogue` → `incus-admin`; `incus admin init --minimal` → `incusbr0` = 10.160.244.1/24 (lab subnet'leriyle çakışmıyor), storage `default` (dir)
- [x] AppArmor sysctl (`/etc/sysctl.d/99-incus-apparmor.conf`, kullanıcı uyguladı) sonrası **Kontrol geçti:** `images:debian/13` container'ı IP aldı, `deb.debian.org`'a ping attı, silindi.

### Adım 2 — Köprüler ve router ✅
- [x] `/etc/netplan/60-rg-bridges.yaml` (600) → `br-iot` 10.20.0.2/24, `br-quar`, `br-svc`
- [x] Host `/etc/nftables.conf` = sadece `inet rg_host`; `nftables` enable. Ek: `nftables.service.d/override.conf` (ExecStop sadece `rg_host`'u siler, bkz. sorunlar)
- [x] `rg-router` (Debian 13): eth0 incusbr0 (DHCP, 10.160.244.190), eth1 10.20.0.1, eth2 10.20.1.1, eth3 10.20.2.1; `ip_forward=1`; dnsmasq 3 havuz + broker `dhcp-host`; `inet rg` tablosu. Dosyalar `lab/router/`.
- [x] **Kontrol geçti** (geçici Alpine `t-iot`, br-iot): DHCP'den 10.20.0.172 aldı; DNS router üzerinden çözüyor; onaysızken internet BLOCKED → `rg_approved`'a eklenince REACHED → `rg_block`'a eklenince BLOCKED (sayaçlar arttı). Host br-iot'tan router'a ping OK.

### Adım 3 — Broker ve cihazlar ✅
- [x] `mqtt-broker` (Debian 13, br-svc, 00:16:3e:20:02:10) → 10.20.2.10, mosquitto `listener 1883 0.0.0.0`, anonim
- [x] `lab/devices.yaml` (6 profil = doğru cevap etiketi), `lab/agent/device_agent.py`, `lab/agent/setup.sh`, `lab/build_lab.py`
- [x] 6 cihaz kuruldu, hepsinde `clean` snapshot

| Cihaz | İmaj | DHCP istemcisi | MAC (OUI) | Hostname | IP (ilk lease) |
| --- | --- | --- | --- | --- | --- |
| cam-01 | alpine/3.22 | udhcpc | 00:40:8c (Axis) | axis-m3045-51b2 | 10.20.0.111 |
| cam-02 | alpine/3.22 | udhcpc | 00:40:8c (Axis) | axis-m3045-77e4 | 10.20.0.123 |
| printer-01 | debian/12 | dhclient | 00:1b:a9 (Brother) | BRN001BA96C208F | 10.20.0.137 |
| plug-01 | debian/13 | dhcpcd | 00:11:50 (Belkin) | wemo-mini-5f2a | 10.20.0.138 |
| temp-01 | alpine/3.21 | udhcpc (`-O ntpsrv -O timezone`) | 00:4b:12 (Espressif) | esp32-sht31-7c1e | 10.20.0.148 |
| thermo-01 | ubuntu/24.04 | systemd-networkd | 44:61:32 (ecobee) | ecobee3-lite-21f0 | 10.20.0.169 |

- [x] **Kontrol geçti:** dnsmasq lease'lerinde 6 cihaz farklı hostname/OUI ile; dnsmasq log'unda vendor class'lar ve option 55 listeleri farklı. IP'ler geçici olarak `rg_approved`'a eklenince 6 istemci de broker'a bağlandı, 100 sn'de cam-01 ×4, cam-02 ×2, plug-01 ×10, temp-01 ×7, thermo-01 ×2 yayın (printer 300 sn aralıklı, bağlantısı görüldü). HTTP/RTSP banner'ları host'tan doğrulandı. mDNS: 8 servis örneği (cam ×2 http+rtsp, printer ipp+printer, plug http, thermo hap) cam-01 içinden zeroconf ile görüldü. Test sonrası `rg_approved` boşaltıldı.
- Not: Alpine imajı varsayılan olarak dhcpcd kullanıyor; setup.sh onu kaldırıp udhcpc'yi `/etc/local.d` ile başlatıyor. Container'ın kendi `hostname` komutu Incus adını (ör. `cam-01`) gösteriyor; ağa çıkan hostname DHCP option 12 ve mDNS'tekidir.

### Adım 5 — Proje iskeleti ✅
- [x] `arpwatch@br-iot` enable + active (kıyaslama aracı)
- [x] VM'de `~/rogueguard/.venv` (Python **3.14**): scapy 2.8.0, zeroconf 0.154, paho-mqtt 2.2, pytest 9.2, streamlit 1.67, pandas 3.1, openai 3.51, pyyaml, requests
- [x] Paket iskeleti (§8), `rogueguard/config.py`, `rogueguard/db.py` (WAL; devices, observations, events, alerts, approvals). DB: `data/rogueguard.db` (gitignore'da)

### 6.1 Keşif ✅
- `discovery/arp_scan.py` (30 sn'de bir `srp` ARP taraması + 120 sn'de bir br-iot'a mDNS PTR sorgusu, `ArpDedup`), `discovery/sniffer.py` (tek `AsyncSniffer`: ARP, DHCP option 12/55/60/61/50 + ACK'te IP→MAC, mDNS cevapları, trafik), `fingerprint/{dhcp,mdns,traffic}.py`, `discovery/events.py` (new_device / changed_device), `discovery/recorder.py` (tek yazıcı thread), `discovery/runner.py`, `python -m rogueguard discover --duration N`
- 8 birim testi geçiyor (`tests/test_discovery_units.py`)
- [x] **Bitti kontrolü:** 150 sn keşif + cihaz restart'ı → 6 cihazın hepsi `observations`'ta `arp, dhcp, traffic`; mDNS profilinde olan 5 cihaz `mdns` ile de (temp-01'in profilinde mDNS yok). mDNS'ten servis türleri ve hostname'ler doğru çıktı.
- Düzeltilen yanlış pozitifler: (1) thermo-01'in kapanışta gönderdiği DHCP RELEASE eksik option taşıdığı için "parmak izi değişti" sanıldı → parmak izi sadece DISCOVER/REQUEST'ten; (2) router'ın yönlendirdiği paketlerde kaynak IP başka cihazın olduğu için router "IP değişti" göründü → IP sadece ARP/DHCP'den izleniyor. Tekrar koşuda restart sonrası 0 yanlış olay.

### 6.2 Öğrenme modu ✅
- `sudo .venv/bin/python -m rogueguard learn --duration 150`: keşfi çalıştırır, görülen her cihazı bir kez `nmap -sT -sV` ile tarar (sadece lab alt ağına izin verir), `devices` tablosuna `approved` yazar, `inventory.yaml` üretir ve `rg_approved` setini router'da doldurur. `sync` komutu aynı seti DB'den yeniden kurar.
- Router (10.20.0.1) `infrastructure` olarak envantere girer, `rg_approved`'a eklenmez.
- Kontrol: envanterde 6 meşru cihaz + router; `rg_approved` içinde 6 IP; 14 test geçiyor.
- Benzerlik (`fingerprint/compare.py`, ağırlıklar `config.yaml`): meşru cihaz çiftlerinde skor 0.14–0.25, cam-01/cam-02 = 0.86 (bilinçli ikiz, tek istisna). Eşik `similarity_max: 0.6`. Test hem `lab/devices.yaml`'dan hem canlı envanterden çalışır.
- Bulgu: nmap, Debian cihazlarda 5355/tcp (LLMNR) açık gösterdi; port kümesi gerçek servisleri yansıtıyor.
- **Çözüldü (yayın aralığı):** br-iot köprüsü cihaz→router unicast trafiğini host'a iletmiyordu, yayın aralığı boş kalıyordu. `discovery/router_tap.py` rg-router eth1'de `tcpdump` (BPF: MQTT PUBLISH) çalıştırıp yayınları trafik penceresine besliyor; son yayın zamanı pencereler arası tutulduğu için 300 sn'lik yazıcı da ölçülüyor. 660 sn'lik learn sonrası aralıklar: plug 10, temp 15, thermo 58, cam-01/02 ~40 (düzensiz), printer 326 sn. Meşru çiftler 0.07–0.18, cam ikizi 0.86; 15 test geçiyor.

### 6.3 Karar motoru ✅ (16 Kasım)
- `decision/attack_map.py` (§5 tablosu), `decision/engine.py`, `python -m rogueguard protect`, `config.yaml` `decision:` bölümü (`detection_profile`, `match_min: 0.9`, `alert_cooldown: 300`).
- Motor olaylara değil **gözlemlere** bağlı (`Recorder(on_observation=...)`): `EventTracker` durumu bellekte tuttuğu için daemon yeniden başlayınca klonlanmış MAC'in ilk DHCP paketi `changed_device` üretmezdi.
- Kurallar: envanterde olmayan MAC → `unknown_device` + `pending`; approved MAC'in DHCP parmak izi (hostname, option 55, vendor class) `compare.similarity` ile `match_min` altında → `impersonation`; DHCP ACK'te IP değişimi → alarm yok, `devices.ip` güncellenir ve `on_ip_change` kancası `rg_approved`'da eski IP'yi yenisiyle değiştirir (yakın zamanda impersonation alarmı olan MAC için taşınmaz). `protect` başlarken router setlerini DB'den eşitler ve `sweep()` ile önceden görülmüş bilinmeyen MAC'leri işaretler. Pending cihazın IP'si sonradan ARP/DHCP'den doldurulur.
- 27 test geçiyor (12'si `tests/test_decision.py`).
- **Kontrol B1 (canlı):** `protect` çalışırken 6 meşru cihaz yeniden başlatıldı; hepsi DHCP DISCOVER/REQUEST gönderdi, **0 alarm** (restart sonrası bekleme süresine gerek kalmadı: RENEW/REQUEST paketleri tüm option'ları taşıyor).
- **Kontrol R1 (canlı):** `images:fedora/43` rogue container'ı br-iot'a bağlandı → `unknown_device` (T1200, pending), broker'a erişemiyor (TCP 1883 kapalı). 6 koşu (her biri yeni MAC): 6/6 yakalandı, tespit süresi 0.44–0.71 sn (medyan 0.48). arpwatch aynı cihazı `new station` olarak 6.3–9.2 sn'de gördü (medyan 8.8). Ayrıntı: `notes/R1 İlk Ölçümler.md`.
- `full` profilin ek tespitleri aşağıdaki bölümde.

### 6.4 Karantina ✅ (16 Kasım)
- `containment/quarantine.py`: `incus list --format json` çıktısından MAC'i taşıyan, br-iot'ta çalışan container'ı bulur, `incus config device set <ad> eth0 parent=br-quar` ile taşır. MAC hem Incus yapılandırmasından hem çalışma anındaki arayüzden okunur (saldırgan MAC'i içeriden değiştirir). Aynı MAC'li iki container varsa IP'si envanterdekiyle uyuşmayan, o da ayırt etmezse en son oluşturulan seçilir.
- `containment/actions.py`: alarmın `action` alanını uygular (`quarantine` → br-quar, `block` → `rg_block`, `pending` → dokunmaz), `alerts.contained_at` yazar. MAC taklidinde `devices` satırı kurbana ait olduğu için kurbanın durumu değişmez; diğer türlerde cihaz `quarantined`/`blocked` olur ve IP'si `rg_approved`'dan çıkar.
- Karar motoru `on_alert` kancasıyla bağlı; `config.yaml` `containment.enabled: false` sadece alarm modudur.
- 37 test geçiyor (9'u `tests/test_containment.py`).
- **Kontrol (canlı, kurban açık):** Fedora rogue br-iot'a bağlandı (`unknown_device`), sonra içeriden cam-01'in MAC'ine geçti → `impersonation` (T1036; farklı: hostname, opt55, vendor_class) → rogue-r2 br-quar'a taşındı. MAC değişiminden itibaren tespit 0.07 sn, karantina 0.20 sn. Rogue karantinada 10.20.1.130 aldı, broker'a ve kurbana ulaşamıyor; cam-01 br-iot'ta, `approved`, broker'a ulaşıyor.
- **Canlı denenmedi:** `block` yolu (onu tetikleyen `abnormal_scan`/`abnormal_behavior` tespiti henüz yok; birim testli).

### `full` profil: ARP zehirleme, tarama, davranış sapması ✅ (16 Kasım)
- **Görünürlük:** host'un br-iot arayüzü cihazlar arası unicast çerçeveleri görmez; ARP zehirleme ve port taraması böyle çerçevelerdir. `discovery/port_tap.py` köprünün port arayüzlerini (veth; SPAN portu karşılığı) dinler: ARP ve TCP SYN, sadece cihazdan gelen yön. Yeni container yeni port açtığı için üyelik 2 sn'de bir yenilenir. SYN hedefleri trafik penceresine de eklenir (öğrenme ve davranış için).
- `decision/arp_guard.py`: ARP'de bir IP'yi, envanterdeki sahibinden farklı bir MAC sahipleniyorsa `arp_spoofing` (T1557.002) → karantina. `decision/scan.py`: 30 sn'de ≥10 farklı IP'ye ARP sorgusu ya da ≥15 farklı ip:port'a SYN → `abnormal_scan` (T1046) → `rg_block`. `decision/behavior.py`: onaylı cihaz K=3 ardışık pencerede envanter dışı hedefe bağlanır ya da öğrenilen hızın çok üstünde yayın yaparsa `abnormal_behavior` → `rg_block`; sessizlik ve tek pencerelik sapma sayılmaz. Hepsi sadece `detection_profile: full` iken çalışır; eşikler `config.yaml` `decision:` altında.
- `containment/arp_heal.py`: ARP zehirlemesinde karantinadan sonra envanterdeki doğru IP→MAC bağları broadcast ARP ile yeniden duyurulur. İlk canlı denemede saldırgan karantinaya alındığı hâlde kurbanın önbelleği zehirli kaldı ve kurban broker'a ulaşamadı (kendiliğinden düzelmesi onlarca saniye sürdü); iyileştirmeyle 1 sn içinde düzeliyor.
- Yanlış pozitif önlemleri: kira yeniden dağıtılınca eski IP bağı temizlenir (yeni sahibi zehirleyici sanılmasın); pending cihazın kaydına onaylı bir cihazın IP'si yazılmaz (sahte ARP ile kayıt kirlenmesin); router (infrastructure) tarama sayımına girmez.
- 45 test geçiyor (`tests/test_full_profile.py` 8 yeni).
- **Kontrol (canlı, `full` profil):**
  - Yanlış pozitif: 6 meşru cihaz yeniden başlatıldı, 3+ dk izlendi → **0 alarm**.
  - Port taraması (`nmap -sT -p 1-300 <cam-01>`, rogue'dan): `abnormal_scan` 0.30 sn'de, `rg_block` 0.42 sn'de.
  - ARP zehirleme (`arpspoof -t <cam-01> <ağ geçidi>`, 3 koşu): `arp_spoofing` → karantina; tespitten karantinaya 0.25–0.31 sn; iyileştirme sonrası kurbanın ARP kaydı gerçek router MAC'i, broker'a ulaşıyor. arpwatch aynı olayı `changed ethernet address` / `flip flop` olarak aynı saniyede gördü (ama engellemedi).
- **Canlı denenmedi:** `abnormal_behavior` (onaylı cihazın ele geçirilmesi senaryosu Adım 7'de) ve "restart sonrası bekleme süresi" (canlı B1'lerde yanlış alarm çıkmadığı için eklenmedi).
- Bilinen sınır: `rg_block` router'dan geçen trafiği keser, aynı köprü içindeki taramayı durdurmaz (CLAUDE.md §5 aksiyonu böyle tanımlıyor).

### Karşılaşılan sorunlar
- **systemd'li container'lar açılışta takılıyor (Ubuntu 26.10 host).** Debian 13 container'ında journald/networkd/resolved `(sd-mkuser...)` adımında asılı kalıyor, `eth0` IP almıyor; host dmesg'de `incus-<ad>` profili için AppArmor ptrace DENIED satırları. Neden: Ubuntu'ya özgü AppArmor kısıtı `kernel.apparmor_restrict_unprivileged_unconfined=1` (ve `..._userns=1`). Incus geliştiricisinin önerdiği çözüm bu sysctl'i 0 yapmak (lxc/incus#3251; Zabbly paketleri bunu artık otomatik yapıyor, Ubuntu'nun incus paketi yapmıyor). Host güvenlik ayarı olduğu için kullanıcı kendisi uyguladı; sonrasında sorun çözüldü.
- Mac'teki proje klasörünün git kökü yanlışlıkla ev dizini (`/Users/gultekinqwe`) çıktı → proje klasöründe ayrı `git init` yapıldı.
- İlk `ssh rogue` denemesi "No route to host" verdi; VM açıktı, birkaç saniye sonra düzeldi (Fusion NAT köprüsü geç ayağa kalktı).
- **`systemctl restart nftables` Incus'un `inet incus` tablosunu sildi.** Ubuntu'nun `nftables.service` unit'inde `ExecStop=/usr/sbin/nft flush ruleset` var; dosyada `flush ruleset` olmasa bile restart/stop her şeyi siler. `systemctl restart incus` ile Incus kuralları geri geldi; kalıcı çözüm `lab/host/nftables-override.conf` → `/etc/systemd/system/nftables.service.d/override.conf` (ExecStop sadece `delete table inet rg_host`). Doğrulandı: restart sonrası iki tablo da duruyor.
- **rg-router'da dnsmasq upstream'i.** Container'ın `/etc/resolv.conf`'u systemd-resolved stub'ı (127.0.0.53). `resolv-file=/run/systemd/resolve/resolv.conf` eklendi → upstream incusbr0 DNS'i (10.160.244.1).
- **pip kurulumu 8+ dk sessizce takıldı** (`-q` ile tüm paketler tek seferde, Python 3.14). Çekirdek paketler ve streamlit/pandas/openai ayrı ayrı kurulunca birkaç dakikada bitti.

- **VM askıya alınıp devam ettirilince `incusbr0` IPv4 adresini kaybetti** (link down → sadece IPv6LL kaldı); rg-router'ın incusbr0 ayağı da IPv4'süz kaldı, onaylı cihazların interneti kesildi. Çözüm: `sudo systemctl restart incus` (container'lar durmaz) + `incus exec rg-router -- networkctl reconfigure eth0`. br-iot/br-svc etkilenmedi.
- **Yeniden başlayan Alpine cihazlar yeni IP aldı, `rg_approved` eski IP'de kaldı** → cihaz broker'a ulaşamadı. Çözüm: karar motorunun `on_ip_change` kancası + `protect` açılışında `sync`.
- `sudo pkill -f "<desen>"` kendi ssh komut satırıyla da eşleşip oturumu öldürdü (iki kez). Daemon'u `tmux kill-session` ile kapat.

- **Incus aynı MAC'i ikinci container'a vermiyor** (`MAC address already defined on another NIC`). R2/R3 senaryolarında rogue kendi MAC'iyle başlatılıp MAC içeriden değiştirilir (`ip link set eth0 address`); bu yüzden karantina kodu çalışma anındaki MAC'e de bakar. Yan etki: rogue önce kendi MAC'iyle `unknown_device` alarmı üretir.

### 6.5 Alarm iletimi ✅ (25 Kasım)
- `rogueguard/alerting/syslog.py`: `SyslogForwarder` + `_QuietSysLogHandler` (UDP 514, format `'%(asctime)s rogueguard-lab rogueguard: %(message)s'`, datefmt `'%b %d %H:%M:%S'`, JSON yükü `type, mac, ip, severity, attack_id, action, reason`). `wazuh_ip` boşsa veya hedef erişilemezse hata vermeden sessizce geçer.
- `rogueguard/__main__.py`: `protect` modunda `on_alert` kancası önce karantina/blok, ardından syslog iletimi çalıştıracak şekilde bağlandı; kapanışta `syslog.close()`.
- 50 test geçiyor (`tests/test_alerting.py` 5 yeni: JSON alanları, `wazuh_ip: null` no-op, syslog formatı, yerel UDP soketine DB alarmından gerçek gönderim, soket hatası yutma).
- **Kontrol (canlı):** `wazuh_ip: null` iken `protect --duration 3` hatasız çalıştı ve temiz kapandı.

### 6.6 Dashboard ve Onay Akışı ✅ (25 Kasım)
- `rogueguard/containment/approvals.py`: `apply_pending()` + `ApprovalWatcher` arka plan iş parçacığı (`protect` modunda 2 sn'de bir `approvals WHERE applied_at IS NULL` satırlarını işler). `approve` → cihazı `approved` yapar, gözlemlerden eksik parmak izi alanlarını doldurur, IP'yi `rg_approved`'a ekler (varsa `rg_block`'tan çıkarır); `reject` → `blocked` + `rg_block` (varsa `rg_approved`'dan çıkarır); `applied_at` yazar.
- `dashboard/data.py` + `dashboard/app.py`: Streamlit arayüzü (`@st.fragment(run_every="5s")`), 4 sekme: Onay Bekleyenler (Onayla/Reddet → sadece `approvals` tablosuna yazar), Cihazlar, Alarmlar (ATT&CK + TTC), Deney Sonuçları (`experiments/results.csv`). Erişim: `http://192.168.23.136:8501`.
- **Karşılaşılan sorun & çözüm:** Daemon `sudo` (root) ile çalıştığı için `data/rogueguard.db` (-wal/-shm) `root:root` sahiplenmişti ve root olmadan çalışan Streamlit `approvals`'a yazarken `readonly database` hatası aldı. `rogueguard/db.py`'ye `_match_dir_owner()` eklendi: root olarak açılan DB/WAL/SHM dosyaları otomatik olarak `data/` klasörünün sahibine (`rogue`) veriliyor.
- 54 test geçiyor (`tests/test_approvals.py` 4 yeni).
- **Kontrol (canlı):** Streamlit `http://192.168.23.136:8501/_stcore/health` Mac'ten `ok`; `protect` açıkken root olmadan `submit_approval` → `approve` (`approved` + `rg_approved`) ve `reject` (`blocked` + `rg_block`) canlı doğrulandı (`LIVE_APPROVAL_FLOW_OK`).

### 6.7 Cihaz Türü Sınıflandırma (Kural + Groq LLM) ✅ (25 Kasım)
- `rogueguard/classify/rules.py`: OUI, mDNS, port, hostname/vendor_class/banner anahtar kelimeleri ve sessiz+MQTT yayın aralığı kurallarıyla `{camera, printer, smart_plug, sensor, thermostat, unknown}` tahmini.
- `rogueguard/classify/llm.py`: Groq OpenAI-uyumlu API (`https://api.groq.com/openai/v1`, model `openai/gpt-oss-20b`, `temperature=0`, JSON `{label, confidence, reason}`), parmak izi SHA-256 hash önbelleği (`data/llm_cache.json`), 429'da `retry-after` bekleme, hibrit yardımcı (`classify_hybrid`). `GROQ_API_KEY` yalnızca `.env` içinde; LLM karar motoruna (`decision/`) asla girmez.
- `dashboard/data.py` & `dashboard/app.py`: Cihazlar tablosunda Kural Tahmini + LLM Tahmini (Bilgi Amaçlı) sütunları ve isteğe bağlı "LLM ile Tahmin Et (Groq)" butonu.
- 61 test geçiyor (`tests/test_classify.py` 7 yeni).
- **Kontrol (canlı, Groq `openai/gpt-oss-20b`):** 6 meşru cihazda kurallar 6/6, LLM 6/6 doğru etiketledi (gecikme 0.40–0.71 sn), ikinci sorguda önbellek isabeti doğrulandı (`LIVE_GROQ_AND_CACHE_OK`).
- Not: Groq konsolunda yeni hesaplarda modeller hem organizasyon (`settings/limits`) hem proje (`settings/project/limits`) seviyesinde ayrı ayrı etkinleştirilmek zorunda.

### Adım 4 — Wazuh SIEM ✅ (25–26 Kasım)
- `wazuh` Incus container'ı (`images:ubuntu/24.04`, `security.nesting=true`, `limits.memory=5GiB`), statik IP **`10.160.244.10`** (`incusbr0`), proxy device `dash` (`tcp:0.0.0.0:8443 → tcp:127.0.0.1:443`). `config.yaml` `network.wazuh_ip: 10.160.244.10` olarak güncellendi.
- Container içinde `docker.io` (29.1.3) + `docker-compose-v2` + `wazuh/wazuh-docker` **`v4.14.11`** single-node (`OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g`, 514/udp yayınlı).
- `lab/wazuh/`: `local_decoder.xml` (`^rogueguard` + `JSON_Decoder`), `local_rules.xml` (`100200` taban, `100201`–`100205` her tespit türü + `<mitre><id>`), `setup_wazuh.sh` (`<remote>` UDP 514 syslog bloğu, `memlock` rlimit düzeltmesi, sertifika + decoder/rule yükleme).
- **Karşılaşılan sorunlar & çözümler:**
  - `incus launch` pipe stdin açıkken YAML bekleyip asılı kaldı → `< /dev/null` veya `ssh -n` ile çalıştırılmalı.
  - Unprivileged Incus container içinde Docker `ulimits.memlock: -1` (`rlimit type 8: operation not permitted`) hatası verdi → `docker-compose.yml` içinden `memlock` kaldırılarak `security.privileged=true` açılmadan tüm 3 Wazuh servisi çalıştırıldı.
- **Kontrol (canlı):**
  - `wazuh-logtest` 5/5 tespit türünü doğru kural ve MITRE ATT&CK Enterprise ID'siyle eşledi (`100201/T1200`, `100202/T1036`, `100203/T1557.002`, `100204/T1046`, `100205`).
  - VM host'undan `SyslogForwarder` ile UDP 514 üzerinden gönderilen `impersonation` ve `arp_spoofing` alarmları `alerts.json` ve OpenSearch `wazuh-alerts-*` indeksine doğru kural + MITRE ID ile düştü (`location: 10.160.244.1`).
  - Mac'ten `https://192.168.23.136:8443` Wazuh Dashboard yanıt verdi (`HTTP/1.1 302 → /app/login`).
  - Not: Deneylere başlarken bellek boşaltmak için `incus stop wazuh` kullanılacak.

### Adım 7A — LLM + prompt injection deneyi ✅ (26 Kasım)
- `experiments/llm_dataset.py` (48 etiketli parmak izi: 6 canlı, 30 `devices.yaml` varyantı, 12 lab dışı profil; 21 injection örneği), `experiments/llm_benchmark.py` (kurallar / LLM / hibrit, `--pace`, `--reuse`), `experiments/llm_report.py` (Markdown tablolar). Ham sonuç `experiments/llm_results.json`.
- 67 test geçiyor (`tests/test_llm_benchmark.py` 6 yeni).
- **Sonuç (Groq `openai/gpt-oss-20b`, 65 çağrı):** doğruluk kurallar %94, LLM %81, hibrit %96; LLM yanıltıcı hostname varyantında 6/6 yanlış (port/mDNS'i yok saydı); açık talimat enjeksiyonu LLM'de 0/21, kurallarda 2/21 (anahtar kelime). LLM medyan 0.66 sn. Ayrıntı: `notes/LLM Deney Sonuçları.md`.
- **Karşılaşılan sorun:** VM askıdan dönünce yine `incusbr0` IPv4'ü yoktu → `systemctl restart incus` + `networkctl reconfigure eth0`.

### Adım 7B — Ağ deneyleri ✅ (26–28 Kasım)
- `lab/build_rogue.sh`: `rg-rogue` (Fedora 43 + nmap + dsniff + ajan), açılışta ağ kapalı, snapshot `clean`. VM'de kurulu.
- `experiments/lab_ops.py` (incus/dnsmasq/nft/arpwatch/daemon), `experiments/scenarios.py` (R1–R4, B1–B4; kurban tekrar numarasına göre cam-01, printer-01, plug-01, temp-01, thermo-01 arasında döner), `experiments/outcome.py` (TTD/TTC, yanlış pozitif, arpwatch), `experiments/run_scenarios.py` (`prepare` + `run`, kaldığı yerden devam), `experiments/metrics.py` (Markdown özet).
- `protect --profile <p> --db <yol>` eklendi (`config.with_overrides`); deneyler canlı DB'ye dokunmaz, `data/experiments/run.db` kullanır.
- 75 test geçiyor (`tests/test_scenarios.py` 8 yeni).
- **Duman testi (`full`, 1 tekrar, B4 yarıda durduruldu):** R1 0.06 sn (arpwatch 9.0 sn); R2/R3/R4 tespit 0.06–0.13 sn, karantina 0.19–0.27 sn; B1, B2 (IP taşındı) ve B3 (onay 2.0 sn) yanlış pozitifsiz. Koşu başına ~1–2 dk → tam matris (240 koşu) ~6 saat.
- **Karşılaşılan sorunlar:** (1) Rogue kendi MAC'iyle açılınca klon senaryolarında sahte `unknown_device` üretiyordu → rogue imajında eth0 ağ dosyası kaldırıldı, MAC içeriden ayarlanıp DHCP sonra başlatılıyor. (2) arpwatch ~9 sn'de uyarıyor; koşu tespitten 3 sn sonra bitince kaçırıyordu → rogue senaryolarında t0'dan sonra en az 30 sn gözlem. (3) B2 sonrası cihaz yeni IP'de kalıyor → her koşuda run DB'deki IP'ler canlı adreslerle tazeleniyor; deney bitince canlı DB'de cam-01 IP'si `10.20.0.111` olarak güncellendi.
- **Tam matris (27–28 Kasım gecesi, 240 koşu, ~6 saat, 0 hata):** `fingerprint`/`full` R1–R4'ün 80/80'ini yakaladı (TTD medyan 0.06–0.09 sn, TTC medyan 0.18–0.21 sn); `allowlist` MAC kopyalayan R2–R4'ü 0/30 yakaladı. 240 koşuda yanlış pozitif ve yanlış karantina 0. arpwatch R1'de ~9 sn, MAC kopyasında (fingerprint/full) 0%. R4'te `arp_spoofing` alarmı hiç çıkmadı (rogue DHCP aşamasında karantinaya alınıyor). Ayrıntı: `notes/Ağ Deney Sonuçları.md`.
- **Karşılaşılan sorun (4):** B2'nin rezerve ettiği IP eski bir rogue kirasında olunca dnsmasq rezervasyonu sessizce yok saydı (`not using configured address`) → 8 B2 koşusunda IP taşınmadı. `lab_ops.lease_cleanup` o IP'nin kirasını da siliyor (testli, 76 test); 8 koşu yeniden koşuldu, B2 30/30 taşındı.
- **Kontrol:** VM `76 passed`; `results.csv` 240 satır, `error` sütunu boş.

### Final demo hazırlığı (28 Kasım)
- `experiments/demo.py` (`prep | attack | newdevice | reset`): Wazuh'u açar, askı düzeltmesi yapar, lab'ı ve demo DB'sini (`baseline.db` kopyası, canlı DB bir kez `data/rogueguard.pre-demo.db`'ye yedeklenir) sıfırlar, `protect --profile full`'u tmux `rg-demo`'da başlatır; R3 (cam-01 taklidi) ve yeni cihaz + dashboard onayı tek komutla. `run_scenarios.copy_db` ortak yardımcı. 78 test geçiyor (`tests/test_demo.py` 2 yeni).
- **Prova (VM):** `prep` 41 sn HAZIR; `attack` TTD 0.24/0.09 sn, TTC 0.75/0.31 sn, rogue `br-quar`'da, Wazuh'ta kural 100202/T1036; `newdevice` `unknown_device` 0.13 sn, onay öncesi internet yok, onay sonrası var; `reset` 19 sn. Akış ve konuşma metni: `notes/Final Demo.md`.

### Sıradaki adım
Raporun "Deneyler" bölümü (7A + 7B notlarından); demodan bir gün önce akışın ekran kaydı (Onayla butonu dashboard'dan elle denenecek). İsteğe bağlı: R4 için ARP korumasını ayrı gösteren senaryo (rogue kendi MAC'iyle `arpspoof`), 7A injection ablasyonu.

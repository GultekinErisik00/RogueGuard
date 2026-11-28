---
tags: [rogueguard, demo]
---
# Final Demo (≤ 5 dk)

Harita: [[RogueGuard]] · Betik: `experiments/demo.py` · Tasarım: `docs/superpowers/specs/2026-11-28-final-demo-design.md`

## Demodan ~10 dk önce
1. Mac'te terminal: `ssh rogue`, sonra `cd ~/rogueguard && .venv/bin/python -m experiments.demo prep`. Wazuh'u açar, askıdan dönüşü düzeltir, lab'ı ve demo DB'sini sıfırlar, daemon'u başlatır. Sonunda **HAZIR** yazmalı (provada ~40 sn).
2. Tarayıcıda iki sekme açılır:
   - `http://192.168.23.136:8501`: Cihazlar sekmesinde **"LLM ile Tahmin Et"**'e bir kez basılır (önbellekli, hızlı).
   - `https://192.168.23.136:8443`: Wazuh'a giriş yapılır, Discover/Threat Hunting'de `rule.id:100202` filtresi açık bırakılır.
3. Terminal yazısı büyütülür (sınıfın görebileceği boyuta).

## Akış
| Süre | Ekran | Söylenecek | Komut |
|---|---|---|---|
| 0:00–0:45 | Dashboard → Cihazlar | "6 IoT cihazı (+ router): her biri farklı imaj, DHCP istemcisi, OUI, port ve mDNS. Kural tabanlı tür karar motorunda; LLM tahmini sadece bilgi amaçlı." | — |
| 0:45–2:30 | Terminal → Alarmlar → Wazuh | "Saldırgan kameranın MAC'ini, hostname'ini, portlarını, mDNS'ini ve MQTT davranışını kopyalıyor. MAC listesi bunu kaçırır (deneyde allowlist 0/30); parmak izi DHCP option 55 ve vendor class farkından yakalıyor." → Alarmlar: `impersonation` / T1036 → `br-quar`, Wazuh: kural 100202, T1036 Masquerading | `.venv/bin/python -m experiments.demo attack` |
| 2:30–3:30 | Terminal → Onay Bekleyenler | "Yeni ama meşru bir cihaz: engellenmez, beklemeye alınır (T1200). İnternet yok." → **Onayla**'ya bas → terminalde `ONAYLANDI internet: VAR` | `.venv/bin/python -m experiments.demo newdevice` |
| 3:30–5:00 | Deney Sonuçları | "240 koşu: allowlist R2–R4'te 0/30, fingerprint/full 60/60; tespit ~0.1 sn, karantina ~0.2 sn; 0 yanlış pozitif. arpwatch yeni MAC'i ~9 sn'de, MAC kopyasını hiç görmedi." | — |

Provada (28 Kasım) `attack`: TTD 0.24 / 0.09 sn, TTC 0.75 / 0.31 sn, toplam ~10 sn. `newdevice`: alarm 0.13 sn, onaydan sonra internet var. `reset`: ~19 sn.

## Bir şey ters giderse
- Komut 30 sn içinde `ALARM` yazmazsa ekran kaydına geç (kayıt demodan bir gün önce alınır).
- `prep` `EKSİK` derse listede ne yazıyorsa ona bak. Wazuh gelmediyse demo Wazuh olmadan da yürür, alarm dashboard'da görünür.
- Demo sonrası: `.venv/bin/python -m experiments.demo reset` (cam-01 geri gelir); bellek için `incus stop wazuh`. Demo öncesi canlı DB `data/rogueguard.pre-demo.db`'de duruyor.

## Notlar
- Dashboard'daki 7. cihaz router (`10.20.0.1`, `infrastructure`).
- `attack`'tan sonra cam-01 kapalı kalır (rogue onun MAC'ini kullandı, DB'de `quarantined`); sadece `reset` geri getirir.

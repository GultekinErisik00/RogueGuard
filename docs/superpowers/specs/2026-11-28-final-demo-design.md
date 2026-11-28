# Final Demo Tasarımı (A akışı, ≤ 5 dk)

Tarih: 28 Kasım 2026 · Demo: 1–5 Aralık 2026

## Amaç
Projenin özünü tek hikâyede göstermek: **rogue gelir → yakalanır → karantinaya alınır → SIEM'e düşer**. Hocanın üç zorunlu geri bildirimi de görünür olmalı: farklı cihazlar, ATT&CK Enterprise ve LLM ile kural tabanlı sınıflandırma.

- **Hedefler:** 5 dakikayı geçmemek, her canlı adımı tek komutla tetiklemek, demo öncesi lab'ı tek komutla hazır hâle getirmek.
- **Hedef dışı:** ARP zehirleme demosu (rapordaki 6.3 canlı testi ve 7B sonuçlarıyla anlatılır), yeni RogueGuard özelliği.
- **Başarısızlık sayılır:** canlı adımın komut beklerken 30 sn'den uzun takılması, meşru bir cihazın karantinaya düşmesi.

## Yaklaşımlar
- **A) Tek saldırı hikâyesi, derin (seçilen):** R3 canlı, sonra yeni meşru cihaz + onay, sonra deney sonuçları. Anlatımı kolay, her adım gerçekten canlı. ARP gösterilmiyor.
- **B) Üç kısa saldırı (R1, R3, ARP):** Daha çok yetenek gösteriyor ama anlatıma zaman kalmıyor, ayrıca yeni bir ARP senaryosu gerekiyor.
- **C) Kısa canlı gösteri + sunum:** Risk en düşük, ama demodan çok sunuma benziyor.

Kullanıcı A'yı seçti.

## Akış (süreler)
| Zaman | Ekran | Ne gösterilir | Tetik |
|---|---|---|---|
| 0:00–0:45 | Dashboard → Cihazlar | 6 meşru cihaz (farklı imaj, OUI, hostname, port, mDNS); Kural Tahmini ve LLM Tahmini sütunları (LLM yalnız bilgi amaçlı) | — |
| 0:45–2:30 | Terminal + Dashboard → Alarmlar + `incus list` + Wazuh | cam-01'i taklit eden rogue (R3: MAC, hostname, port/banner, mDNS ve MQTT kopyası) → `impersonation` / T1036, ~0.2 sn'de `br-quar`. Wazuh'ta aynı alarm (kural 100202, T1036). | `demo.py attack` |
| 2:30–3:30 | Dashboard → Onay Bekleyenler | Yeni bir cihaz → `unknown_device` / T1200, `pending`. Sunucu **Onayla**'ya kendisi basar, cihaz `rg_approved`'a girer ve internete çıkar. | `demo.py newdevice` |
| 3:30–5:00 | Dashboard → Deney Sonuçları | 240 koşu: allowlist R2–R4 0/30, fingerprint/full 60/60, TTC medyan ~0.2 sn, 0 yanlış pozitif, arpwatch R1'de ~9 sn ve MAC kopyasında %0 | — |

## Bileşenler (tek dosya: `experiments/demo.py`, VM'de çalışır)
Var olan `experiments/lab_ops.py` yardımcılarını kullanır, yeni RogueGuard kodu yazılmaz.

- `prep`: askı düzeltmesi (`incusbr0` IPv4 yoksa incus restart + router eth0 reconfigure), `incus start wazuh` ve hazır olana kadar bekleme, meşru cihazlar br-iot'ta ve IP almış (`ensure_legit`), `rg-rogue` `clean` snapshot'a döner, `rg_block` boşalır, demo DB hazırlanır, `protect --profile full` tmux'ta başlar, Streamlit ayakta mı diye bakılır. Sonunda tek satır "HAZIR" ya da neyin eksik olduğu yazılır.
- `attack`: R3 cam-01'e karşı (cam-01 kapatılır, rogue cam-01'in MAC'i ve hostname'iyle ve ajan profiliyle gelir). Alarm ve karantina süresi ekrana yazılır.
- `newdevice`: rogue sıfırlanıp yeni rastgele MAC ve `newcam-xxxx` hostname'iyle gelir. **Otomatik onay yok**, onay dashboard'dan verilir.
- `reset`: demo sonrası (ya da prova arasında) lab'ı `prep` sonrası duruma döndürür: rogue `clean`, cam-01 tekrar br-iot'ta ve açık, rg_block boş, demo DB yeniden kopyalanır.

**Demo DB.** Alarm sekmesinin temiz başlaması için `data/rogueguard.db` yedeklenir (`data/rogueguard.pre-demo.db`), yerine öğrenilmiş envanterin kopyası (`experiments/baseline.db`) konur. Cihaz IP'leri, `run_scenarios` gibi canlı duruma göre güncellenir (B2 koşuları IP'leri .190–.195'e kaydırdı), sonra `sync` çalışır.

## Yedek
- Demodan bir gün önce aynı akış ekran kaydına alınır (macOS ekran kaydı, Mac tarafında). Canlı adım 30 sn içinde sonuç vermezse kayda geçilir.
- Demo günü, sunumdan ~10 dk önce: `ssh rogue`, `demo.py prep`, Wazuh'a giriş yapılır, tarayıcıda dashboard ile Wazuh sekmeleri açık tutulur.

## Builder'a bırakılanlar (benim kararlarım)
- Komut adları ve çıktı biçimi.
- Wazuh "hazır" kontrolü: dashboard'un 8443 portunda yanıt vermesi.
- `attack` adımında kurban olarak sabit cam-01 (demo görseli için kamera en anlaşılır olanı).
- Wazuh'ta alarmın kendi filtresiyle (rule.id 100202) gösterilmesi. Kaydedilmiş arama gerekiyorsa provada eklenir.

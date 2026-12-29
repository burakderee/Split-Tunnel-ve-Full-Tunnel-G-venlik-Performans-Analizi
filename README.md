# Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi

Kurumsal VPN mimarilerinde **Split Tunnel** (Split-Include / Split-Exclude) ve **Full Tunnel** stratejilerinin **DNS sızıntısı**, **gecikme (latency)** ve **erişim kontrolü** boyutlarında teknik analizi, karar gerekçelendirmesi ve etkileşimli laboratuvar uygulaması.

## Proje Özeti

- **Proje Adı:** Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi
- **Kapsam:** İki tünel stratejisinde DNS sızıntısı, gecikme ve erişim kontrolü
- **Hedef:** Uygun tünel stratejisini ölçülebilir kriterlerle gerekçelendirmek
- **Tasarım Çıktısı:** Strateji Seçim Matrisi (Güvenlik, Görünürlük, Bant Genişliği) — [`docs/strateji-secim-matrisi.md`](docs/strateji-secim-matrisi.md)
- **Laboratuvar Uygulaması:** Python CLI simülatörü, gerçek ortam WireGuard/OpenVPN/NRPT şablonları ve etkileşimli web arayüzü (`web/index.html`)

---

## Strateji Seçim Matrisi Özeti

| Tünel Stratejisi | Güvenlik (0-100) | Görünürlük (0-100) | Bant Genişliği (0-100) | DNS Sızıntı Riski | Ortalama SaaS RTT |
| :--- | :---: | :---: | :---: | :--- | :---: |
| **Full Tunnel (Tam Tünel)** | 95 | 96 | 35 | Çok Düşük (%0 kill-switch ile) | ~92 ms |
| **Split-Include** | 55 | 42 | 95 | Yüksek (%65+ NRPT yoksa) | ~22 ms |
| **Split-Exclude** | 78 | 74 | 76 | Düşük-Orta (%12 Split-DNS ile) | ~28 ms |
| **Hibrit ZTNA / SASE** | 90 | 88 | 86 | Çok Düşük (%2 DoH/DoT + NRPT) | ~26 ms |

---

## Proje Dizin Yapısı

```text
├── configs/
│   ├── dns/nrpt-split-dns.ps1            # Windows NRPT Split-DNS sızıntı önleme şablonu
│   ├── openvpn/
│   │   ├── full-tunnel-server.conf       # OpenVPN Full Tunnel sunucu şablonu
│   │   └── split-tunnel-server.conf      # OpenVPN Split Tunnel sunucu şablonu
│   └── wireguard/
│       ├── full-tunnel.conf              # WireGuard Full Tunnel istemci şablonu
│       └── split-tunnel.conf             # WireGuard Split Tunnel istemci şablonu
├── data/
│   └── strategy_matrix.json              # Strateji seçim matrisi ve senaryo veri seti
├── docs/
│   ├── strateji-secim-matrisi.md         # Tasarım Çıktısı: Strateji Seçim Matrisi
│   └── laboratuvar-kilavuzu.md           # Adım adım laboratuvar uygulama kılavuzu
├── lab/
│   ├── models.py                         # Veri modelleri
│   ├── dns_leak_analyzer.py              # DNS sızıntısı analiz modülü
│   ├── latency_benchmark.py              # Gecikme, hairpinning ve gateway yük simülatörü
│   ├── access_control_sim.py             # Erişim kontrolü ve SOC görünürlük simülatörü
│   ├── matrix_engine.py                  # Strateji Seçim Matrisi ağırlıklı karar motoru
│   └── cli.py                            # Komut satırı arayüzü
├── outputs/                              # Laboratuvar çıktıları (JSON, CSV, Markdown)
├── tests/
│   └── test_lab.py                       # Otomatik birim testleri
└── web/
    ├── index.html                        # Etkileşimli Strateji Seçim Matrisi & Lab Arayüzü
    ├── styles.css
    └── app.js
```

---

## Hızlı Başlangıç

### 1. Tüm Laboratuvar Analizlerini Çalıştır
```powershell
python -m lab.cli run-all
```

### 2. Özel Ağırlıklarla Strateji Seçimi Yap
```powershell
python -m lab.cli evaluate --security 0.50 --visibility 0.35 --bandwidth 0.15 --scenario "Finans Kurumu"
```

### 3. Birim Testlerini Çalıştır
```powershell
python -m unittest discover -s tests -v
```

### 4. Etkileşimli Web Laboratuvarını Aç
`web/index.html` dosyasını doğrudan tarayıcınızda açabilirsiniz (harici bağımlılık veya sunucu gerektirmez).

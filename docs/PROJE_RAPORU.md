# Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi — Teknik Proje Raporu

| Bilgi Alanı | Değer |
| :--- | :--- |
| **Proje Adı** | Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi |
| **Doküman Türü** | Kapsamlı Teknik Analiz, Laboratuvar Doğrulama ve Mimari Karar Raporu |
| **Analiz Kapsamı** | DNS Sızıntısı, Gecikme/Hairpinning, VPN Ağ Geçidi Yükü, Erişim Kontrolü, SOC Görünürlüğü ve Strateji Seçim Matrisi |
| **Proje Sürümü** | `1.0.0` ([`data/strategy_matrix.json`](../data/strategy_matrix.json)) |
| **Test Parametreleri** | 500 eşzamanlı kullanıcı, WireGuard protokolü, 1.000 Mbps ağ geçidi (ek duyarlılık analizleri: IPsec/OpenVPN ve 100–1.000 kullanıcı) |
| **Doğrulama Durumu** | Otomatik birim testleri: **11/11 başarılı** (`0.002 s`) |
| **Rapor Tarihi** | 29 Aralık 2026 |

---

## 1. Yönetici Özeti (Executive Summary)

Bu rapor, kurumsal uzaktan erişim mimarilerinde kullanılan dört temel tünel stratejisinin — **Full Tunnel (Tam Tünel)**, **Split Tunnel — Split-Include**, **Split Tunnel — Split-Exclude** ve **Hibrit Dinamik Tünel (ZTNA / SASE)** — güvenlik, görünürlük ve performans boyutlarında kanıta dayalı karşılaştırmasını sunmaktadır. Analiz, projeye ait Python simülasyon motoru (`lab/`), karar matrisi veri seti (`data/strategy_matrix.json`), laboratuvar çıktıları (`outputs/`), gerçek ortam yapılandırma şablonları (`configs/`) ve etkileşimli web arayüzü (`web/`) incelenerek hazırlanmıştır.

### Temel Bulgular

| Boyut | Full Tunnel | Split-Include (Korumasız) | Split-Exclude (Split-DNS) | Hibrit ZTNA / SASE |
| :--- | :---: | :---: | :---: | :---: |
| **Güvenlik Skoru (0–100)** | **95** | 55 | 78 | 90 |
| **Görünürlük Skoru (0–100)** | **96** | 42 | 74 | 88 |
| **Bant Genişliği Skoru (0–100)** | 35 | **95** | 76 | 86 |
| **DNS Sızıntı Oranı (Lab, 10 Sorgu)** | **%0.0** (0/10) | **%100.0** (10/10; 3 iç alan adı) | **%0.0** (0/10) | **%0.0** (0/10) |
| **SaaS RTT (Lab, 500 Kullanıcı, WG)** | 136.0 ms | **19.0 ms** | 21.0 ms | 24.0 ms |
| **VPN Gateway Yükü (Lab, 500 Kul., WG)** | **%100.0 (Darboğaz)** | **%29.9** | %59.8 | %41.8 |
| **SOC Görünürlüğü (Lab, 7 Senaryo)** | **%100.0** | %28.6 | %57.1 | %85.7 |
| **Tehdit Engelleme Oranı (Lab)** | **%100.0** | **%0.0** | **%100.0** | **%100.0** |
| **Yan Hareket (Lateral Movement) Riski** | Çok Düşük | **Yüksek** | Orta | Düşük |

> **Ana Karar Özeti:**
> 1. **Korumasız Split-Include kabul edilemez güvenlik riski taşır:** Laboratuvar simülasyonunda 10 DNS sorgusunun tamamı (%100.0) ISP DNS sunucusuna sızmış, 3 iç kurumsal alan adı (`.corp.example`, `.internal.local`) açığa çıkmış ve zararlı C2 / Shadow IT trafiği **%0.0** engellenme oranıyla SOC denetimini tamamen baypas etmiştir.
> 2. **Full Tunnel maksimum merkezi kontrolü yüksek performans bedeliyle sunar:** 500 eşzamanlı kullanıcı ve WireGuard altında VPN ağ geçidi **%100.0** doygunluğa ulaşmış, hairpinning ve kuyruk gecikmesi nedeniyle SaaS RTT değeri **136.0 ms** ve jitter **16.3 ms** düzeyine çıkmıştır.
> 3. **Geleneksel VPN'de en dengeli geçiş stratejisi Split-Exclude'dur:** Regülasyon öncelikli **Finans/Bankacılık** (`86.35/100`) ve dengeli **Modern SASE Dönüşümü** (`77.30/100`) senaryolarında geleneksel VPN kategorisinde **Full Tunnel** birinci olurken; **Hibrit Kurumsal Ofis** (`76.20/100`) ve **Yazılım Geliştirme/DevOps** (`76.10/100`) senaryolarında **Split-Exclude** birinci sırayı almıştır.
> 4. **Hibrit ZTNA / SASE dört senaryonun tamamında genel liderdir:** Ağırlıklı skorlar sırasıyla Finans **`88.70/100`**, Modern SASE **`88.20/100`**, Hibrit Ofis **`87.90/100`** ve DevOps **`87.40/100`** olarak hesaplanmıştır; ancak lisans maliyeti ve IdP/ajan entegrasyonu gerektirmesi nedeniyle kademeli geçiş planlanmalıdır.

---

## 2. Proje Kapsamı, Mimari Karşılaştırma ve Metodoloji

### 2.1. İncelenen Tünel Stratejileri

Projede dört yönlendirme ve güvenlik denetim modeli değerlendirilmiştir ([`data/strategy_matrix.json`](../data/strategy_matrix.json)):

1. **Full Tunnel (Tam Tünel — `full_tunnel`):** `0.0.0.0/0` ve `::/0` yönlendirmesiyle istemcinin tüm internet ve iç ağ trafiği ile DNS sorguları merkezi VPN ağ geçidine ve kurumsal güvenlik yığınına (NGFW + SWG + DLP + IDS/IPS) zorlanır.
2. **Split Tunnel — Split-Include (`split_include`):** Yalnızca tanımlı kurumsal IP blokları (ör. `10.10.0.0/16`) VPN üzerinden gönderilir; kalan SaaS, genel internet ve (koruma yoksa) DNS trafiği doğrudan yerel ISP arayüzünden çıkar.
3. **Split Tunnel — Split-Exclude (`split_exclude`):** Varsayılan olarak tüm trafik tünelden geçer; ancak yüksek bant genişliği tüketen güvenilir SaaS IP/uygulamaları (ör. Microsoft 365, Zoom, Google Workspace) tünel dışına alınır. Bilinmeyen internet trafiği merkezde denetlenmeye devam eder.
4. **Hibrit Dinamik Tünel (`hybrid_ztna`):** Uygulama bazlı ZTNA erişimi, en yakın bulut PoP noktası üzerinden çalışan SWG/DoH/DoT DNS güvenliği ve kurumsal alan adları için NRPT/Split-DNS bileşimini uygular.

### 2.2. Mimari Trafik Akışı

```mermaid
flowchart LR
    subgraph FT["Full Tunnel (Tam Tunel)"]
        C1["Istemci"] -->|"0.0.0.0/0 ve ::/0"| VPN1["Kurumsal VPN Gateway"]
        VPN1 --> NGFW1["NGFW / IDS / DLP / Kurumsal DNS"]
        NGFW1 --> INT1["Ic Ag (10.10.0.0/16)"]
        NGFW1 --> NET1["Internet ve SaaS (Hairpinning)"]
    end

    subgraph SI["Split-Include (Yalnizca Kurumsal)"]
        C2["Istemci"] -->|"10.10.0.0/16"| VPN2["Kurumsal VPN Gateway"]
        VPN2 --> INT2["Ic Ag (10.10.0.0/16)"]
        C2 -->|"Diger Tum Trafik"| ISP2["Yerel ISP / DNS (Sizinti Riski)"]
        ISP2 --> NET2["Internet, SaaS ve C2 (Denetimsiz)"]
    end

    subgraph SE["Split-Exclude (Guvenilir SaaS Haric)"]
        C3["Istemci"] -->|"Bilinmeyen + Ic Ag"| VPN3["Kurumsal VPN Gateway / NGFW"]
        VPN3 --> INT3["Ic Ag (10.10.0.0/16)"]
        VPN3 --> PUB3["Bilinmeyen Internet (Denetimli)"]
        C3 -->|"Guvenilir SaaS Istisnasi"| ISP3["Yerel ISP (Dusuk Gecikme)"]
        ISP3 --> SAAS3["M365 / Zoom / Workspace"]
    end

    subgraph ZT["Hibrit ZTNA / SASE"]
        C4["Istemci (ZTNA + DoH/NRPT)"] -->|"Ic Uygulama (L7 Posture)"| ZTNA["ZTNA Broker / Kurumsal DNS"]
        ZTNA --> INT4["Ic Uygulamalar"]
        C4 -->|"SaaS + Web (DoH/DoT)"| POP["En Yakin Bulut SWG PoP"]
        POP --> SAAS4["Internet ve SaaS (Dusuk Gecikme + Denetim)"]
    end
```

### 2.3. Laboratuvar Mimarisi ve İncelenen Bileşenler

Proje, harici Python paketi gerektirmeyen (Python 3.10+ standart kütüphanesi) modüler bir benzetim ve karar destek altyapısına sahiptir:

- **Veri Modelleri:** [`lab/models.py`](../lab/models.py) — `StrategyProfile`, `DnsAnalysisReport`, `LatencyProfileResult`, `AccessControlReport`, `MatrixDecisionReport` veri sınıfları.
- **DNS Sızıntı Modülü:** [`lab/dns_leak_analyzer.py`](../lab/dns_leak_analyzer.py) — 10 örnek alan adı üzerinden çözümleyici, tünel kullanımı, sızıntı ve risk sınıflandırması.
- **Gecikme/Bant Genişliği Modülü:** [`lab/latency_benchmark.py`](../lab/latency_benchmark.py) — WireGuard, IPsec ve OpenVPN kapsülleme ek yükleri, hairpinning cezası ve yük bazlı kuyruk gecikmesi modeli.
- **Erişim Kontrolü Modülü:** [`lab/access_control_sim.py`](../lab/access_control_sim.py) — 7 trafik senaryosunda rota, SOC denetim durumu, aksiyon ve 0–10 arası risk puanlaması.
- **Karar Motoru:** [`lab/matrix_engine.py`](../lab/matrix_engine.py) — Ağırlık normalizasyonu, sıralama, gerekçe üretimi ve CSV dışa aktarımı.
- **CLI ve Çıktılar:** [`lab/cli.py`](../lab/cli.py) üzerinden üretilen [`outputs/lab_report.json`](../outputs/lab_report.json), [`outputs/lab_summary.md`](../outputs/lab_summary.md) ve [`outputs/strategy_matrix.csv`](../outputs/strategy_matrix.csv).
- **Görsel Arayüz ve Şablonlar:** Etkileşimli web laboratuvarı ([`web/index.html`](../web/index.html)) ve gerçek ortam yapılandırma şablonları (`configs/`).

### 2.4. Metodolojik Not: Referans Matris vs. Parametrik Laboratuvar Çıktısı

Rapor kapsamında iki tamamlayıcı veri kaynağı şeffaf biçimde ayrıştırılmıştır:

| Kaynak | Neyi Temsil Eder? | Örnek Fark (`Full Tunnel` / `Split-Exclude`) |
| :--- | :--- | :--- |
| **Tasarım Matrisi** ([`data/strategy_matrix.json`](../data/strategy_matrix.json)) | Genel kurumsal ortalama profil değerleri (strateji kıyaslama tabanı) | `Full Tunnel` SaaS RTT: `92.0 ms`, GW yükü: `%88.0`; `Split-Exclude` DNS sızıntı profili: `%12` (kısmi politika hatası payıyla); `Hibrit ZTNA`: `%2`. |
| **Laboratuvar Simülasyonu** ([`outputs/lab_report.json`](../outputs/lab_report.json)) | Belirli yük ve kural parametrelerindeki deney çıktısı (500 kullanıcı, WG, 1 Gbps GW, 10 alan adı) | `Full Tunnel` SaaS RTT: `136.0 ms`, GW yükü: `%100.0` (doygunluk nedeniyle); `Split-Exclude` DNS sızıntısı: `%0.0` (3 SaaS alan adı bilinçli istisna olarak `is_leak=False` işaretlenmiştir). |

Bu ayrım, referans tasarım skorları ile belirli yük senaryosundaki deneysel çıktıların birbiriyle karıştırılmamasını sağlar.

---

## 3. DNS Sızıntısı (DNS Leak) Analizi ve Bulgular

### 3.1. Temel Laboratuvar Sonuçları

Test kümesi, dört kategoride toplam **10 alan adından** oluşmaktadır ([`lab/dns_leak_analyzer.py`](../lab/dns_leak_analyzer.py)):
- **İç Kurumsal (`internal` — 3):** `erp.corp.example`, `git.internal.local`, `hr-db.corp.example`
- **Güvenilir SaaS (`saas` — 3):** `teams.microsoft.com`, `zoom.us`, `outlook.office365.com`
- **Genel Web (`public` — 2):** `github.com`, `news.example.org`
- **Zararlı (`malicious` — 2):** `suspicious-c2.bad-domain.example`, `phishing-login.example.net`

[`outputs/lab_summary.md`](../outputs/lab_summary.md) ve [`outputs/lab_report.json`](../outputs/lab_report.json) içinde kayıtlı temel test sonuçları:

| Strateji | Koruma Ayarı | Toplam Sorgu | Sızan Sorgu | Sızıntı Oranı | İç Alan Adı Sızıntısı | Değerlendirme |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Full Tunnel (Tam Tünel)** | Kill-switch aktif | 10 | 0 | **%0.0** | 0 | GÜVENLİ — DNS sızıntısı tespit edilmedi. |
| **Split-Include (Korumasız)** | NRPT kapalı | 10 | 10 | **%100.0** | **3** | KRİTİK RİSK — 3 iç kurumsal alan adı ISP'ye sızdı. |
| **Split-Exclude (Split-DNS)** | NRPT aktif | 10 | 0 | **%0.0** | 0 | GÜVENLİ — Bilinmeyen/iç sorgular kurumsal DNS'te. |
| **Hibrit ZTNA + DoH/NRPT** | NRPT + DoH aktif | 10 | 0 | **%0.0** | 0 | GÜVENLİ — İç sorgu VPN DNS'te, dış sorgu bulut DoH'ta. |

### 3.2. Parametrik Duyarlılık Analizi (Kill-Switch ve NRPT Etkisi)

Laboratuvar modülü farklı koruma anahtarlarıyla (`enable_nrpt`, `enable_killswitch`) çalıştırıldığında kritik iki operasyonel bulgu ortaya çıkmaktadır:

| Strateji | `enable_nrpt` | `enable_killswitch` | Sızan / Toplam | Sızıntı Oranı | İç Alan Adı Sızıntısı | Teknik Yorum |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `full_tunnel` | `False` | `True` | `0 / 10` | **%0.0** | 0 | Tüm UDP/TCP 53 ve DoT trafiği tünel içine kilitli. |
| `full_tunnel` | `False` | **`False`** | **`4 / 10`** | **%40.0** | 0 | Windows SMHNR paralel sorgusu nedeniyle `public` ve `malicious` sorgular ISP DNS'e sızdı. |
| `split_include` | `False` | `False` | `10 / 10` | **%100.0** | **3** | Tüm iç, SaaS, genel ve zararlı sorgular yerel ISP DNS'ten çıktı. |
| `split_include` | **`True`** | `False` | `7 / 10` | **%70.0** | **0** | NRPT, 3 iç alan adı sızıntısını tamamen önledi; ancak dış/zararlı 7 sorgu hâlâ ISP DNS'e gitti. |
| `split_exclude` | `True` | `False` | `0 / 10` | **%0.0** | 0 | 3 SaaS sorgusu bilinçli istisna (`isp_local_dns`, `risk_level: low`), kalan 7 sorgu VPN DNS'te. |
| `hybrid_ztna` | `True` | `True` | `0 / 10` | **%0.0** | 0 | 3 iç sorgu VPN DNS'te; 7 dış/SaaS/zararlı sorgu şifreli `cloud_doh_dns` üzerinden korundu. |

> **Kritik Mimari Ders:** Yalnızca *Full Tunnel* seçmek sıfır DNS sızıntısı için tek başına yeterli değildir; **kill-switch kapalıysa** Windows Smart Multi-Homed Name Resolution (SMHNR) davranışı nedeniyle genel ve zararlı alan adı sorgularının **%40.0'ı** sızabilmektedir. Benzer şekilde **Split-Include + NRPT**, iç kurumsal alan adı ifşasını (**3 → 0**) kapatır; ancak kurumsal DNS filtresinden geçmeyen zararlı alan adı (`suspicious-c2.bad-domain.example`, `phishing-login.example.net`) sorgularını engellemez.

### 3.3. Sorgu Kategorisi Bazlı Risk Profili

| Kategori | Full Tunnel (KS=Açık) | Split-Include (Korumasız) | Split-Exclude (Split-DNS) | Hibrit ZTNA + DoH/NRPT |
| :--- | :--- | :--- | :--- | :--- |
| **`internal` (3)** | `corporate_vpn_dns` (`none`) | `isp_local_dns` (**`critical`**) | `corporate_vpn_dns` (`none`) | `corporate_vpn_dns` (`none`) |
| **`saas` (3)** | `corporate_vpn_dns` (`none`) | `isp_local_dns` (`medium`) | `isp_local_dns` (`low` — istisna) | `cloud_doh_dns` (`none`) |
| **`public` (2)** | `corporate_vpn_dns` (`none`) | `isp_local_dns` (`medium`) | `corporate_vpn_dns` (`none`) | `cloud_doh_dns` (`none`) |
| **`malicious` (2)** | `corporate_vpn_dns` (`none`) | `isp_local_dns` (**`high`**) | `corporate_vpn_dns` (`none`) | `cloud_doh_dns` (`none`) |

**Öne Çıkan Azaltım (Mitigation) Tedbirleri:**
- **Full Tunnel:** OpenVPN `block-outside-dns` veya WireGuard güvenlik duvarı kill-switch kuralını aktif tutun; IPv6 DNS sızıntısına karşı `::/0` yönlendirmesi veya IPv6 engelleme uygulayın.
- **Split-Include:** Windows istemcilerde NRPT kurallarını zorlayın, GPO ile SMHNR'yi devre dışı bırakın ve uç noktada DoH/DoT tabanlı DNS güvenlik ajanı konumlandırın.
- **Split-Exclude:** Hariç tutulan SaaS alan adı/IP listelerini otomatik güncelleyin; Split-DNS/NRPT tutarlılığını düzenli doğrulayın.
- **Hibrit ZTNA:** DoH/DoT sertifika doğrulaması, cihaz duruşu (posture) kontrolü ve tünel dışı düz metin UDP/53 engellemesi uygulayın.

---

## 4. Gecikme (Latency), Hairpinning ve VPN Ağ Geçidi Yükü Analizi

### 4.1. Simülasyon Modeli Parametreleri

[`lab/latency_benchmark.py`](../lab/latency_benchmark.py) modülündeki trafik ve kapasite varsayımları:
- **Trafik dağılımı:** %25 iç ağ, %50 SaaS/Video, %25 genel internet.
- **VPN'e yönlenen trafik oranları:** Full Tunnel `1.00`, Split-Exclude `0.50`, Hibrit ZTNA `0.35`, Split-Include `0.25`.
- **Ağ geçidi kapasitesi ve talep:** `1000.0 Mbps` nominal kapasite, kullanıcı başına ortalama `2.2 Mbps` toplam trafik.
- **Protokol katsayıları:**
  - `wireguard`: `2.5 ms` kapsülleme ek yükü, `0.92` verimlilik (`920 Mbps` efektif kapasite)
  - `ipsec`: `5.5 ms` kapsülleme ek yükü, `0.84` verimlilik (`840 Mbps` efektif kapasite)
  - `openvpn`: `9.0 ms` kapsülleme ek yükü, `0.72` verimlilik (`720 Mbps` efektif kapasite)
- **Kuyruk gecikmesi (M/M/1 benzeri parçalı fonksiyon):** `%60` altında düşük doğrusal artış (`u × 0.08`), `%60–85` arası orta eğim (`4.8 + (u − 60) × 0.55`), `%85` üzerinde dik artış (`18.5 + (u − 85) × 2.4`). Darboğaz eşiği `%80.0`.

### 4.2. Temel Laboratuvar Sonuçları (500 Kullanıcı, WireGuard)

| Strateji | İç Ağ RTT (ms) | SaaS RTT (ms) | Genel Web RTT (ms) | Jitter (ms) | VPN GW Yükü | Kişi Başı Tahmini BW (Mbps) | Darboğaz |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Full Tunnel** | 85.0 | **136.0** | 130.0 | **16.3** | **%100.0** | 1.8 | **EVET** |
| **Split-Include** | **30.9** | **19.0** | **24.0** | **2.5** | **%29.9** | **7.4** | Hayır |
| **Split-Exclude** | 34.3 | 21.0 | 71.8 | 4.1 | %59.8 | 3.7 | Hayır |
| **Hibrit ZTNA / SASE** | 32.6 | 24.0 | 29.0 | 3.2 | %41.8 | 5.3 | Hayır |

```mermaid
xychart-beta
    title "SaaS RTT Karsilastirmasi (ms) - 500 Kullanici, WireGuard"
    x-axis ["Full Tunnel", "Split-Include", "Split-Exclude", "Hibrit ZTNA"]
    y-axis "Gecikme (ms)" 0 --> 150
    bar [136.0, 19.0, 21.0, 24.0]
```

```mermaid
xychart-beta
    title "VPN Ag Gecidi Yuku (%) - 500 Kullanici, WireGuard"
    x-axis ["Full Tunnel", "Split-Include", "Split-Exclude", "Hibrit ZTNA"]
    y-axis "Kullanim (%)" 0 --> 100
    bar [100.0, 29.9, 59.8, 41.8]
```

**Temel Performans Çıkarımları:**
- **Hairpinning (Tromboning) etkisi:** 500 kullanıcı altında Full Tunnel SaaS RTT değeri (`136.0 ms`), Split-Include'a (`19.0 ms`) göre **7.16 kat**, Split-Exclude'a (`21.0 ms`) göre **6.48 kat**, Hibrit ZTNA'ya (`24.0 ms`) göre **5.67 kat** daha yüksektir.
- **Ses/video kalitesi (Jitter):** Full Tunnel'da jitter **16.3 ms** seviyesine yükselirken, diğer üç stratejide `2.5–4.1 ms` aralığında kalarak gerçek zamanlı konferans trafiğini sağlıklı destekler.
- **Ağ geçidi tasarrufu:** Yalnızca güvenilir SaaS trafiğinin hariç tutulması (Split-Exclude), VPN ağ geçidi yükünü **%100.0'den %59.8'e** indirmiş (`40.2` puanlık azalma); kişi başı kullanılabilir bant genişliğini **1.8 Mbps'den 3.7 Mbps'e** çıkarmıştır.

### 4.3. Protokol Duyarlılık Analizi (500 Kullanıcı)

| Protokol | Strateji | İç Ağ RTT (ms) | SaaS RTT (ms) | Genel Web RTT (ms) | Jitter (ms) | GW Yükü | Kişi Başı BW (Mbps) | Darboğaz |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **WireGuard** | Full Tunnel | 85.0 | 136.0 | 130.0 | 16.3 | %100.0 | 1.8 | Evet |
| **WireGuard** | Split-Include | 30.9 | 19.0 | 24.0 | 2.5 | %29.9 | 7.4 | Hayır |
| **WireGuard** | Split-Exclude | 34.3 | 21.0 | 71.8 | 4.1 | %59.8 | 3.7 | Hayır |
| **WireGuard** | Hibrit ZTNA | 32.6 | 24.0 | 29.0 | 3.2 | %41.8 | 5.3 | Hayır |
| **IPsec** | Full Tunnel | 88.0 | 140.2 | 134.2 | 16.3 | %100.0 | 1.7 | Evet |
| **IPsec** | Split-Include | 34.1 | 19.0 | 24.0 | 2.6 | %32.7 | 6.7 | Hayır |
| **IPsec** | Split-Exclude | 40.3 | 21.0 | 78.4 | 4.6 | %65.5 | 3.4 | Hayır |
| **IPsec** | Hibrit ZTNA | 35.6 | 24.0 | 29.0 | 3.3 | %45.8 | 4.8 | Hayır |
| **OpenVPN** | Full Tunnel | 91.5 | 145.1 | 139.1 | 16.3 | %100.0 | 1.4 | Evet |
| **OpenVPN** | Split-Include | 38.1 | 19.0 | 24.0 | 2.7 | %38.2 | 5.8 | Hayır |
| **OpenVPN** | Split-Exclude | 49.8 | 21.0 | 88.6 | 5.7 | %76.4 | 2.9 | Hayır |
| **OpenVPN** | Hibrit ZTNA | 39.4 | 24.0 | 29.0 | 3.4 | %53.5 | 4.1 | Hayır |

Protokol seçimi özellikle tünelden geçen trafik oranı yüksekken belirginleşmektedir: 500 kullanıcı altında **Split-Exclude** kullanıldığında **OpenVPN** (`%76.4` GW yükü, `49.8 ms` iç RTT) darboğaz eşiğine (`%80`) yaklaşırken, **WireGuard** (`%59.8` GW yükü, `34.3 ms` iç RTT) belirgin kapasite marjı sunar.

### 4.4. Kullanıcı Ölçeklendirme Analizi (WireGuard)

| Kullanıcı | Full Tunnel (SaaS / GW) | Split-Include (SaaS / GW) | Split-Exclude (SaaS / GW) | Hibrit ZTNA (SaaS / GW) |
| :---: | :---: | :---: | :---: | :---: |
| **100** | 83.4 ms / %23.9 (BW: 9.2) | 19.0 ms / %6.0 (BW: 36.8) | 21.0 ms / %12.0 (BW: 18.4) | 24.0 ms / %8.4 (BW: 26.3) |
| **250** | 86.3 ms / %59.8 (BW: 3.7) | 19.0 ms / %14.9 (BW: 14.7) | 21.0 ms / %29.9 (BW: 7.4) | 24.0 ms / %20.9 (BW: 10.5) |
| **500** | **136.0 ms / %100.0** (BW: 1.8)* | 19.0 ms / %29.9 (BW: 7.4) | 21.0 ms / %59.8 (BW: 3.7) | 24.0 ms / %41.8 (BW: 5.3) |
| **1.000** | **136.0 ms / %100.0** (BW: 0.9)* | 19.0 ms / %59.8 (BW: 3.7) | **21.0 ms / %100.0** (BW: 1.8)* | **24.0 ms / %83.7** (BW: 2.6)* |

*\*Darboğaz uyarısı aktif (`GW yükü >= %80.0`). Not: Simülasyon motoru `utilization_pct` değerini `%100.0` ile sınırlandırdığı için `Full Tunnel` RTT değerleri 500 ve 1.000 kullanıcıda sabit görünmektedir; gerçek ağlarda kuyruk gecikmesi ve paket kaybı %100 üzerinde hızla ıraksayacaktır.*

---

## 5. Erişim Kontrolü, SOC Görünürlüğü ve Yan Hareket Analizi

### 5.1. Özet Karşılaştırma ([`outputs/lab_summary.md`](../outputs/lab_summary.md))

| Strateji | SOC Görünürlüğü | Tehdit Engelleme Oranı | Yan Hareket (Lateral Movement) Riski |
| :--- | :---: | :---: | :--- |
| **Full Tunnel (Tam Tünel)** | **%100.0** (7/7) | **%100.0** (2/2) | Çok Düşük (Yerel ağ izolasyonu aktif) |
| **Split-Include** | **%28.6** (2/7) | **%0.0** (0/2) | **Yüksek** (Dual-homed köprü / pivot riski) |
| **Split-Exclude** | %57.1 (4/7) | **%100.0** (2/2) | Orta (İç ağ dışındaki trafik kısmen izole) |
| **Hibrit ZTNA / SASE** | %85.7 (6/7) | **%100.0** (2/2) | Düşük (Uygulama bazlı mikro-segmentasyon) |

### 5.2. Trafik Senaryosu Bazlı Detaylı Denetim Matrisi

Aşağıdaki tablo, [`outputs/lab_report.json`](../outputs/lab_report.json) içinde kayıtlı 7 trafik senaryosunda her stratejinin rotasını, aksiyonunu ve 0–10 risk skorunu gösterir:

| Hedef / Senaryo | Trafik Türü | Full Tunnel | Split-Include | Split-Exclude | Hibrit ZTNA / SASE |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `10.10.5.20` (Kurumsal ERP) | `internal_erp` | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 2) | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `cloud_swg_ztna` / `ALLOW_INSPECTED` (Risk: 1) |
| `10.10.8.15` (Finans DB) | `internal_erp` | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 2) | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `cloud_swg_ztna` / `ALLOW_INSPECTED` (Risk: 1) |
| `teams.microsoft.com` | `trusted_saas` | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `direct_isp` / `BYPASSED_UNINSPECTED` (Risk: 4) | `direct_isp` / `ALLOW_LOCAL` (Risk: 3) | `cloud_swg_ztna` / `ALLOW_INSPECTED` (Risk: 1) |
| `zoom.us` | `trusted_saas` | `vpn_ngfw` / `ALLOW_INSPECTED` (Risk: 1) | `direct_isp` / `BYPASSED_UNINSPECTED` (Risk: 4) | `direct_isp` / `ALLOW_LOCAL` (Risk: 3) | `cloud_swg_ztna` / `ALLOW_INSPECTED` (Risk: 1) |
| `185.220.x.x` (Zararlı C2) | `malicious_c2` | `vpn_ngfw` / `BLOCKED_BY_FW` (Risk: 1) | `direct_isp` / **`BYPASSED_UNINSPECTED` (Risk: 9)** | `vpn_ngfw` / `BLOCKED_BY_FW` (Risk: 2) | `cloud_swg_ztna` / `BLOCKED_BY_FW` (Risk: 1) |
| `paste-exfil.example` (Shadow IT) | `shadow_it` | `vpn_ngfw` / `BLOCKED_BY_FW` (Risk: 1) | `direct_isp` / **`BYPASSED_UNINSPECTED` (Risk: 9)** | `vpn_ngfw` / `BLOCKED_BY_FW` (Risk: 2) | `cloud_swg_ztna` / `BLOCKED_BY_FW` (Risk: 1) |
| `192.168.1.50` (Yerel LAN) | `local_lan` | `vpn_ngfw` / `BLOCKED_BY_FW` (Risk: 1) | `local_interface` / `ALLOW_LOCAL` (Risk: 6) | `local_interface` / `ALLOW_LOCAL` (Risk: 4) | `local_interface` / `ALLOW_LOCAL` (Risk: 3) |

**Güvenlik Yorumu:**
- **Dual-Homed Köprü Riski:** `Split-Include` altında istemci aynı anda güvenilmeyen bir yerel ağa (ör. kafe Wi-Fi, `192.168.1.50`) ve kurumsal iç ağa (`10.10.x.x`) erişebilir. Yerel güvenlik duvarı veya EDR izolasyonu yoksa saldırgan bu uç noktayı sıçrama tahtası (*pivot*) olarak kullanabilir.
- **Shadow IT ve Veri Sızıntısı:** `Split-Include`'da `paste-exfil.example` ve `185.220.x.x` C2 trafiği **9/10 risk puanıyla** merkezi SOC kayıtlarının dışına çıkar. **Split-Exclude**, yalnızca bilinen SaaS trafiğini dışarı alarak tehdit engelleme oranını **%0.0'dan %100.0'e** taşır; ancak SaaS içi DLP/CASB eksikliği nedeniyle güvenilir SaaS üzerinden veri sızıntısı riski kısmen sürer.
- **ZTNA Farkı:** `Hibrit ZTNA`, `teams.microsoft.com` ve `zoom.us` gibi güvenilir SaaS trafiğini dahi en yakın bulut SWG PoP üzerinden denetleyerek SOC görünürlüğünü **%85.7** seviyesine çıkarır (dışarıda kalan tek trafik yerel LAN yazıcısıdır).

---

## 6. Strateji Seçim Matrisi ve Kurumsal Senaryo Gerekçelendirmeleri

### 6.1. Ağırlıklı Karar Modeli

En uygun strateji, üç kriterin ($w_{\text{güvenlik}} + w_{\text{görünürlük}} + w_{\text{bant}} = 1$) normalizasyonu ve doğrusal ağırlıklı toplamı ile hesaplanır ([`lab/matrix_engine.py`](../lab/matrix_engine.py)):

$$\text{Toplam Skor}_i = w_{\text{güvenlik}} \cdot S_{\text{güvenlik},i} + w_{\text{görünürlük}} \cdot S_{\text{görünürlük},i} + w_{\text{bant}} \cdot S_{\text{bant},i}$$

### 6.2. Referans Strateji Matrisi ([`outputs/strategy_matrix.csv`](../outputs/strategy_matrix.csv))

| Strateji | Yönlendirme Modeli | Güvenlik | Görünürlük | Bant Genişliği | DNS Sızıntı Riski (Referans) | Ort. SaaS RTT (Ref.) | VPN GW Yükü (Ref.) | Erişim Kontrolü |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :--- |
| **Full Tunnel** | `0.0.0.0/0`, `::/0` | **95** | **96** | 35 | Çok Düşük (Kill-switch ile %0) | 92.0 ms | %88.0 | Merkezi (NGFW + SWG + DLP + IDS/IPS) |
| **Split-Include** | Yalnızca kurumsal IP blokları | 55 | 42 | **95** | Yüksek (NRPT yoksa %65+) | **22.0 ms** | **%24.0** | Kısmi (Yalnızca iç alt ağlar) |
| **Split-Exclude** | Güvenilir SaaS hariç tam tünel | 78 | 74 | 76 | Düşük-Orta (Split-DNS ile %12) | 28.0 ms | %46.0 | Yüksek (Bilinmeyen trafik merkezde) |
| **Hibrit ZTNA** | ZTNA + Bulut SWG/DNS + NRPT | 90 | 88 | 86 | Çok Düşük (DoH/DoT + NRPT %2) | 26.0 ms | %35.0 | Uygulama Bazlı Zero Trust + Bulut SWG + EDR |

### 6.3. Kurumsal Senaryo Sıralamaları ve Gerekçeler

#### Senaryo 1: Finans / Bankacılık ve Regüle Kurum
- **Ağırlıklar:** Güvenlik `%50` | Görünürlük `%35` | Bant Genişliği `%15`
- **Baskın Öncelik:** Güvenlik (BDDK / PCI-DSS / KVKK, sıkı DLP, tam SIEM kayıt zorunluluğu)

| Sıra (Genel) | Strateji | Ağırlıklı Skor | Sıra (Geleneksel VPN) |
| :---: | :--- | :---: | :---: |
| 1 | **Hibrit ZTNA / SASE** | **88.70** | — |
| 2 | **Full Tunnel (Tam Tünel)** | **86.35** | **1** |
| 3 | Split-Exclude | 76.30 | 2 |
| 4 | Split-Include | 56.45 | 3 |

- **Gerekçe:** Geleneksel VPN ortamında **Full Tunnel**, en yakın alternatif Split-Exclude'u **10.05 puan** farkla geride bırakır; çünkü regülasyon uyumu ve sıfır DNS/veri sızıntısı bant genişliği maliyetinden önceliklidir. Modern bulut yatırımı olan kurumlarda **Hibrit ZTNA**, Full Tunnel'ı **2.35 puan** farkla geçerek benzer güvenliği `92 ms → 26 ms` SaaS gecikme iyileşmesiyle sunar.

#### Senaryo 2: Hibrit Kurumsal Ofis (M365 / Zoom Yoğun)
- **Ağırlıklar:** Güvenlik `%35` | Görünürlük `%25` | Bant Genişliği `%40`
- **Baskın Öncelik:** Bant Genişliği (dengeli güvenlik ve yüksek SaaS/video konferans performansı)

| Sıra (Genel) | Strateji | Ağırlıklı Skor | Sıra (Geleneksel VPN) |
| :---: | :--- | :---: | :---: |
| 1 | **Hibrit ZTNA / SASE** | **87.90** | — |
| 2 | **Split-Exclude** | **76.20** | **1** |
| 3 | Full Tunnel | 71.25 | 2 |
| 4 | Split-Include | 67.75 | 3 |

- **Gerekçe:** Geleneksel VPN'de **Split-Exclude**, Full Tunnel'ı **4.95 puan** farkla geçerek güvenilir SaaS trafiğini doğrudan çıkarırken bilinmeyen internet trafiğini merkezde denetlemeyi sürdürür. **Hibrit ZTNA**, Split-Exclude'un **11.70 puan** önündedir.

#### Senaryo 3: Yazılım Geliştirme & Bulut/DevOps Ekibi
- **Ağırlıklar:** Güvenlik `%25` | Görünürlük `%20` | Bant Genişliği `%55`
- **Baskın Öncelik:** Bant Genişliği (büyük container imajları, CI/CD artefaktları, düşük gecikme)

| Sıra (Genel) | Strateji | Ağırlıklı Skor | Sıra (Geleneksel VPN) |
| :---: | :--- | :---: | :---: |
| 1 | **Hibrit ZTNA / SASE** | **87.40** | — |
| 2 | **Split-Exclude** | **76.10** | **1** |
| 3 | Split-Include | 74.40 | 2 |
| 4 | Full Tunnel | 62.20 | 3 |

- **Gerekçe (Önemli İçgörü):** Proje dokümanı ([`docs/strateji-secim-matrisi.md`](../docs/strateji-secim-matrisi.md)) nitel olarak NRPT + EDR destekli `Split-Include` yaklaşımını da bu profil için aday gösterse de, matematiksel skorlamada (`w = [0.25, 0.20, 0.55]`) **Split-Exclude** (`76.10`), düşük güvenlik/görünürlük cezası nedeniyle **Split-Include** (`74.40`) stratejisini **1.70 puan** farkla geride bırakmıştır. Birim testte doğrulandığı üzere (`w = [0.15, 0.15, 0.70]`), ancak bant genişliği önceliği çok baskın olduğunda geleneksel VPN'de **Split-Include** birinci sıraya çıkar.

#### Senaryo 4: Modern SASE / Zero Trust Dönüşümü
- **Ağırlıklar:** Güvenlik `%40` | Görünürlük `%30` | Bant Genişliği `%30`
- **Baskın Öncelik:** Güvenlik (dengeli üç boyutlu modern mimari)

| Sıra (Genel) | Strateji | Ağırlıklı Skor | Sıra (Geleneksel VPN) |
| :---: | :--- | :---: | :---: |
| 1 | **Hibrit ZTNA / SASE** | **88.20** | — |
| 2 | **Full Tunnel (Tam Tünel)** | **77.30** | **1** |
| 3 | Split-Exclude | 76.20 | 2 |
| 4 | Split-Include | 63.10 | 3 |

- **Gerekçe:** Geleneksel VPN içinde Full Tunnel (`77.30`) ile Split-Exclude (`76.20`) arasında yalnızca **1.10 puanlık** dar bir fark vardır; geçiş sürecinde kısa vadede Full Tunnel veya Split-Exclude, hedef mimaride ise Full Tunnel'ı **10.90 puan** geride bırakan **Hibrit ZTNA** önerilir.

---

## 7. Gerçek Ortam Konfigürasyon Önerileri ve Şablon İncelemesi

Projenin `configs/` dizininde yer alan beş laboratuvar şablonu üretim ortamına uyarlama açısından incelenmiş ve aşağıdaki teknik öneriler çıkarılmıştır.

### 7.1. WireGuard Yapılandırma Önerileri

| Dosya | Mod | Kritik Ayarlar | Üretim Ortamı Sertleştirme Önerisi |
| :--- | :--- | :--- | :--- |
| [`configs/wireguard/full-tunnel.conf`](../configs/wireguard/full-tunnel.conf) | Full Tunnel | `Address = 10.200.0.10/32, fd00:200::10/128`, `DNS = 10.10.0.53, 10.10.0.54`, `MTU = 1420`, `AllowedIPs = 0.0.0.0/0, ::/0`, `PresharedKey`, `PersistentKeepalive = 25` | Şablondaki `PostUp`/`PreDown` `iptables` kill-switch satırları yorum halindedir (`#`); üretimde **mutlaka etkinleştirilmeli** ve IPv6 (`ip6tables`) eşleniği eklenmelidir. |
| [`configs/wireguard/split-tunnel.conf`](../configs/wireguard/split-tunnel.conf) | Split-Include | `AllowedIPs = 10.10.0.0/16, 172.16.20.0/24, 10.200.0.0/24`, `DNS = 10.10.0.53`, `MTU = 1420` | Sadece `DNS = 10.10.0.53` satırı tek başına Windows SMHNR sızıntısını önlemez; **Windows NRPT** veya Linux `systemd-resolved` split-DNS ile eşleştirilmelidir. `Split-Exclude` için dinamik rota/script otomasyonu kullanılmalıdır. |

### 7.2. OpenVPN Yapılandırma Önerileri

| Dosya | Mod | Kritik Ayarlar | Üretim Ortamı Sertleştirme Önerisi |
| :--- | :--- | :--- | :--- |
| [`configs/openvpn/full-tunnel-server.conf`](../configs/openvpn/full-tunnel-server.conf) | Full Tunnel | `proto udp`, `tls-crypt ta.key`, `push "redirect-gateway def1 bypass-dhcp"`, `push "dhcp-option DNS 10.10.0.53/54"`, `push "block-outside-dns"`, `cipher AES-256-GCM`, `auth SHA256` | IPv6 trafiğini de yönlendirmek veya engellemek için ek `redirect-gateway ipv6` / güvenlik duvarı kuralı değerlendirilmelidir. Modern istemcilerde `data-ciphers AES-256-GCM:CHACHA20-POLY1305` tercih edilebilir. |
| [`configs/openvpn/split-tunnel-server.conf`](../configs/openvpn/split-tunnel-server.conf) | Split-Include | `redirect-gateway` **yok**; `push "route 10.10.0.0 255.255.0.0"`, `push "route 172.16.20.0 255.255.255.0"`, `push "dhcp-option DNS 10.10.0.53"`, `push "dhcp-option DOMAIN corp.example"` | `block-outside-dns` burada yer almadığından uç noktalarda NRPT, EDR ve bulut DNS filtreleme (DoH/DoT) zorunlu kılınmalıdır. |

> **Performans Notu:** Laboratuvar analizinde 500 kullanıcı ve Split-Exclude altında OpenVPN (`%76.4` GW yükü) WireGuard'a (`%59.8` GW yükü) göre belirgin daha fazla kaynak tüketmiştir. Yüksek eşzamanlı kullanıcı sayısında **WireGuard** veya donanım hızlandırmalı **IPsec** tercih edilmeli; OpenVPN kullanılıyorsa **DCO (Data Channel Offload)** ve UDP taşıma katmanı etkinleştirilmelidir.

### 7.3. Windows NRPT Split-DNS Önerisi

[`configs/dns/nrpt-split-dns.ps1`](../configs/dns/nrpt-split-dns.ps1) betiği, varsayılan olarak güvenli önizleme modunda (`-Apply` anahtarı olmadan) çalışır ve `.corp.example` ile `.internal.local` ad alanlarını `10.10.0.53` ve `10.10.0.54` kurumsal DNS sunucularına bağlar:

```powershell
# Önizleme (değişiklik yapmaz)
.\configs\dns\nrpt-split-dns.ps1

# Uygulama (Yönetici / Administrator yetkisiyle)
.\configs\dns\nrpt-split-dns.ps1 -Apply

# Doğrulama
Get-DnsClientNrptRule
```

**Ek Uç Nokta Sertleştirme Adımları:**
1. GPO/Intune üzerinden Windows **SMHNR** (*Turn off smart multi-homed name resolution*) ilkesini kapatın.
2. Tarayıcılarda kontrolsüz genel DoH (ör. `8.8.8.8` / `1.1.1.1`) kullanımını kurumsal DNS politikasına yönlendirin.
3. Kurumsal alan adlarına ek olarak iç PKI, Active Directory ve geliştirme alt alan adlarını (`*.corp.local`, `*.internal.example`) NRPT kapsamına dahil edin.
4. `configs/` şablonlarındaki `<CLIENT_PRIVATE_KEY_PLACEHOLDER>`, `<SERVER_PUBLIC_KEY_PLACEHOLDER>` ve `<PRESHARED_KEY_PLACEHOLDER>` değerlerini üretimde merkezi sır yönetimi / PKI otomasyonu ile döndürün; özel anahtarları sürüm kontrolüne eklemeyin.

---

## 8. Risk Analizi, Model Kısıtları ve İyileştirme Yol Haritası

### 8.1. Öncelikli Teknik Riskler

| Risk | Etkilenen Strateji | Etki | Olasılık | Önerilen Azaltım |
| :--- | :--- | :---: | :---: | :--- |
| **İç alan adı DNS sızıntısı** | Split-Include (Korumasız) | Kritik | Yüksek | Windows NRPT + `systemd-resolved` + SMHNR kapatma |
| **Kill-switch yokluğunda SMHNR DNS sızıntısı** | Full Tunnel | Orta-Yüksek | Orta | `block-outside-dns` / `iptables` & Windows Firewall DNS kilidi |
| **Dual-homed köprü / pivot saldırısı** | Split-Include, Split-Exclude | Yüksek | Orta | Uç nokta firewall yerel ağ izolasyonu + EDR + ZTNA mikro-segmentasyon |
| **VPN ağ geçidi doygunluğu ve hairpinning** | Full Tunnel (500+ kul.), Split-Exclude (1000+ kul.) | Yüksek | Yüksek | SaaS bypass (Split-Exclude), WireGuard geçişi, yatay GW ölçekleme veya SASE |
| **SaaS IP listesi eskimesi ve kısmi DNS sapması** | Split-Exclude | Orta | Orta | Microsoft/Zoom resmi uç nokta API'leri ile otomatik güncelleme |
| **Shadow IT / C2 trafiğinde SOC kör noktası** | Split-Include | Kritik | Yüksek | Split-Exclude'a geçiş + bulut SWG / DNS güvenlik ajanı |
| **IPv6 tünel dışı kaçış (Dual-stack sızıntısı)** | Tüm VPN stratejileri | Orta-Yüksek | Orta | `::/0` yönlendirmesi veya IPv6 engelleme kuralı |

### 8.2. Laboratuvar Modelinin Kısıtları

1. **Analitik simülasyon tabanı:** Sonuçlar gerçek paket yakalama (pcap) yerine deterministik/parametrik bir Python modelinden (`lab/`) üretilmiştir.
2. **`%100.0` doygunluk tavanı:** `latency_benchmark.py` kullanım oranını `%100.0` ile sınırlandırdığı için 500 ve 1.000 kullanıcı arasındaki gerçek kuyruk patlaması (paket kaybı, TCP retransmisyon) RTT değerlerine yansımamaktadır.
3. **Sabit trafik dağılımı ve 10 alan adlı örneklem:** Gerçek kurumlarda iç/SaaS/web oranları departmana göre değişir; DNS sızıntı yüzdeleri de kurumsal trafik profiline göre yeniden ölçülmelidir.
4. **Maliyet ve lisans boyutu:** Karar matrisi teknik kriterlere (Güvenlik, Görünürlük, Bant Genişliği) odaklanır; SASE/ZTNA toplam sahip olma maliyeti (TCO) kurum bütçesiyle ayrıca değerlendirilmelidir.

### 8.3. Üç Fazlı İyileştirme ve Dönüşüm Yol Haritası

```mermaid
flowchart LR
    P1["Faz 1 (0-30 Gun): Acil Hijyen ve Gorunurluk"] --> P2["Faz 2 (30-90 Gun): Mimari Optimizasyon ve Pilot"]
    P2 --> P3["Faz 3 (90-180+ Gun): Hibrit ZTNA / SASE Donusumu"]
```

- **Faz 1 — Acil Hijyen ve Risk Kapatma (0–30 Gün):**
  - Tüm istemcilerde `enable_killswitch` / `block-outside-dns` ve IPv6 sızıntı kontrollerini doğrulayın.
  - Korumasız `Split-Include` profillerini tespit edip **Windows NRPT** (`nrpt-split-dns.ps1`) ve **SMHNR kapatma** politikalarını devreye alın.
  - Gerçek pilot grupta `dnsleaktest`, `Wireshark` (UDP/53, TCP/853, DoH), `iperf3` ve sentetik SaaS RTT ölçümleriyle laboratuvar varsayımlarını kalibre edin.
- **Faz 2 — Mimari Optimizasyon ve Protokol İyileştirme (30–90 Gün):**
  - Regüle/yüksek riskli gruplarda (finans, yönetici, güvenilmeyen Wi-Fi) **Full Tunnel** + kill-switch politikasını zorunlu tutun.
  - Hibrit ofis ve mühendislik ekiplerinde **Split-Exclude** mimarisine geçerek güvenilir M365/Zoom medya akışlarını otomatik liste güncellemesiyle tünel dışına alın.
  - Yüksek eşzamanlı yükte OpenVPN yerine **WireGuard** veya DCO/donanım hızlandırmalı çözüm pilotu gerçekleştirin.
  - Split-Tunnel kullanan tüm uç noktalarda EDR, yerel LAN izolasyonu ve SIEM log korelasyonunu tamamlayın.
- **Faz 3 — Hibrit ZTNA / SASE Dönüşümü (90–180+ Gün):**
  - Kimlik sağlayıcı (IdP) ve cihaz duruşu (*posture*) kontrollerine bağlı uygulama bazlı **ZTNA** erişimine geçin.
  - En yakın bulut PoP üzerinden **SWG + şifreli DNS (DoH/DoT) + CASB/DLP** katmanlarını devreye alarak hem `%85+` SOC görünürlüğü hem `<30 ms` SaaS gecikmesini eşzamanlı sağlayın.
  - Strateji Seçim Matrisini çeyreklik olarak güncel ağırlıklarla yeniden çalıştırıp mimari kararları denetim izine bağlayın.

---

## 9. Doğrulama, Tekrarlanabilirlik ve Proje Dosya Dizini

### 9.1. Otomatik Birim Testleri ve Tekrarlanabilirlik

Rapor hazırlanırken proje dizininde `python -m unittest discover -s tests -v` komutu çalıştırılmış ve **11 testin tamamı `0.002 s` içinde başarılı (`OK`)** olmuştur:

- `TestDnsLeakAnalyzer` (4 test): Full Tunnel kill-switch `%0`, korumasız Split-Include iç alan adı sızıntısı, Split-Include + NRPT iç sızıntıyı sıfırlama, Hibrit ZTNA `%0`.
- `TestLatencyBenchmark` (2 test): Full Tunnel > Split-Include SaaS RTT ve GW yükü; WireGuard < OpenVPN iç RTT.
- `TestAccessControlSim` (2 test): Full Tunnel `%100` görünürlük ve engelleme; Split-Include `%0` engelleme ve `<%50` görünürlük.
- `TestStrategyMatrixEngine` (3 test): Ağırlık normalizasyonu; güvenlik ağırlıklı gelenekselde Full Tunnel; bant genişliği ağırlıklı (`0.15/0.15/0.70`) gelenekselde Split-Include seçimi.

### 9.2. CLI ve Etkileşimli Kullanım

```powershell
# Tüm simülasyonları çalıştır ve JSON/CSV/MD çıktıları üret
python -m lab.cli run-all --users 500 --protocol wireguard

# Özel ağırlıklarla karar matrisi değerlendir (isteğe bağlı: --traditional-only)
python -m lab.cli evaluate --security 0.50 --visibility 0.35 --bandwidth 0.15 --scenario "Finans Kurumu"

# Tekil modül analizleri
python -m lab.cli dns-test
python -m lab.cli latency-test --users 500 --protocol wireguard
python -m lab.cli access-test
```

Sunucu veya harici bağımlılık gerektirmeyen etkileşimli web arayüzü [`web/index.html`](../web/index.html) üzerinden ağırlık kaydırıcıları, DNS sızıntı anahtarı ve gecikme simülatörü doğrudan tarayıcıda incelenebilir.

### 9.3. İncelenen Kaynak Dosyalar

- Genel Dokümantasyon: [`README.md`](../README.md), [`docs/strateji-secim-matrisi.md`](strateji-secim-matrisi.md), [`docs/laboratuvar-kilavuzu.md`](laboratuvar-kilavuzu.md)
- Veri ve Çıktılar: [`data/strategy_matrix.json`](../data/strategy_matrix.json), [`outputs/lab_summary.md`](../outputs/lab_summary.md), [`outputs/lab_report.json`](../outputs/lab_report.json), [`outputs/strategy_matrix.csv`](../outputs/strategy_matrix.csv)
- Laboratuvar Modülleri: [`lab/models.py`](../lab/models.py), [`lab/dns_leak_analyzer.py`](../lab/dns_leak_analyzer.py), [`lab/latency_benchmark.py`](../lab/latency_benchmark.py), [`lab/access_control_sim.py`](../lab/access_control_sim.py), [`lab/matrix_engine.py`](../lab/matrix_engine.py), [`lab/cli.py`](../lab/cli.py)
- Konfigürasyon Şablonları: [`configs/wireguard/full-tunnel.conf`](../configs/wireguard/full-tunnel.conf), [`configs/wireguard/split-tunnel.conf`](../configs/wireguard/split-tunnel.conf), [`configs/openvpn/full-tunnel-server.conf`](../configs/openvpn/full-tunnel-server.conf), [`configs/openvpn/split-tunnel-server.conf`](../configs/openvpn/split-tunnel-server.conf), [`configs/dns/nrpt-split-dns.ps1`](../configs/dns/nrpt-split-dns.ps1)
- Testler ve Web Arayüzü: [`tests/test_lab.py`](../tests/test_lab.py), [`web/index.html`](../web/index.html)

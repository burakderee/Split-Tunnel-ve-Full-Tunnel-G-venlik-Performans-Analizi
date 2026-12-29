# Tasarım Çıktısı: VPN Tünel Stratejisi Seçim Matrisi

**Proje:** Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi  
**Kapsam:** DNS Sızıntısı, Gecikme (Latency) ve Erişim Kontrolü  
**Hedef:** Kurumsal gereksinimlere göre en uygun tünel stratejisini ölçülebilir kriterlerle gerekçelendirmek.

---

## 1. Mimari Karşılaştırma

```mermaid
flowchart LR
    subgraph FT["Full Tunnel (Tam Tünel)"]
        C1["İstemci"] -->|"0.0.0.0/0 (Tüm Trafik + DNS)"| VPN1["Kurumsal VPN Gateway"]
        VPN1 --> FW1["NGFW / IDS / DLP / Kurumsal DNS"]
        FW1 --> INT1["İç Ağ (10.10.0.0/16)"]
        FW1 --> NET1["İnternet & SaaS (Hairpinning)"]
    end

    subgraph ST["Split Tunnel (Bölünmüş Tünel)"]
        C2["İstemci"] -->|"10.10.0.0/16"| VPN2["Kurumsal VPN Gateway"]
        VPN2 --> INT2["İç Ağ (10.10.0.0/16)"]
        C2 -->|"Doğrudan Çıkış (0.0.0.0/0)"| ISP2["Yerel ISP / DNS (Sızıntı Riski)"]
        ISP2 --> NET2["İnternet & SaaS (Düşük Gecikme)"]
    end
```

---

## 2. Strateji Seçim Matrisi (Güvenlik, Görünürlük, Bant Genişliği)

Aşağıdaki matris, dört temel tünel yaklaşımını **Güvenlik**, **Görünürlük** ve **Bant Genişliği** boyutlarında 0–100 ölçeğinde değerlendirir:

| Tünel Stratejisi | Yönlendirme Modeli | Güvenlik (0-100) | Görünürlük (0-100) | Bant Genişliği (0-100) | DNS Sızıntı Riski | Ortalama SaaS Gecikmesi | Erişim Kontrolü Modeli |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: | :--- |
| **Full Tunnel** | `0.0.0.0/0`, `::/0` | **95** | **96** | **35** | Çok Düşük (%0 kill-switch ile) | ~92 ms | Merkezi NGFW + SWG + DLP + IDS/IPS |
| **Split-Include** | Yalnızca kurumsal alt ağlar | **55** | **42** | **95** | Yüksek (%65+ NRPT yoksa) | ~22 ms | Kısmi (Yalnızca iç ağ trafiği) |
| **Split-Exclude** | Güvenilir SaaS hariç tam tünel | **78** | **74** | **76** | Düşük-Orta (%12 Split-DNS ile) | ~28 ms | Yüksek (Bilinmeyen trafik merkezde) |
| **Hibrit ZTNA / SASE** | Uygulama bazlı ZTNA + Bulut SWG | **90** | **88** | **86** | Çok Düşük (%2 DoH/DoT + NRPT) | ~26 ms | Zero Trust (Kimlik + Cihaz Duruşu) |

---

## 3. Teknik Boyutların Derinlemesine Analizi

### 3.1. DNS Sızıntısı (DNS Leak)
- **Full Tunnel:** Tüm UDP/TCP 53 ve DoT (853) sorguları tünel içine zorlanır. İstemci güvenlik duvarında tünel dışı DNS çıkışı engellendiğinde (**Kill-Switch + Firewall DNS Lock**) sızıntı oranı `%0` düzeyindedir.
- **Split-Include (Korumasız):** İşletim sistemi (özellikle Windows Smart Multi-Homed Name Resolution - SMHNR), en hızlı yanıt veren arayüz olan yerel ISP DNS'ine paralel sorgu gönderebilir. Bu durum, kullanıcının ziyaret ettiği alan adlarının ve hatta iç kurumsal alan adlarının (`.corp.local`) ISP tarafından görülmesine yol açar.
- **Azaltım (Mitigation):** Split Tunnel kullanıldığında Windows üzerinde **NRPT (Name Resolution Policy Table)**, Linux üzerinde `systemd-resolved` split-DNS kuralları ve şifreli kurumsal DNS (**DoH/DoT**) zorunlu kılınmalıdır.

### 3.2. Gecikme (Latency) ve Bant Genişliği
- **Hairpinning (Tromboning) Etkisi:** Full Tunnel'da kullanıcının Microsoft 365, Zoom veya AWS gibi coğrafi olarak yakındaki bir SaaS servisine erişimi önce merkez ofisteki VPN ağ geçidine, oradan tekrar internete yönlenir. Bu durum RTT değerini tipik olarak `2x–4x` artırır ve jitter nedeniyle ses/görüntü kalitesini düşürür.
- **VPN Gateway Doygunluğu:** 1.000 eşzamanlı uzaktan çalışanın video konferans trafiğinin Full Tunnel üzerinden geçirilmesi, merkez ofis internet hattını ve VPN şifreleme CPU kapasitesini hızla doygunluğa ulaştırır.
- **Split-Exclude Çözümü:** Yalnızca güvenilir ve yüksek hacimli SaaS IP bloklarının (örn. Teams/Zoom medya akışları) tünel dışına alınması, VPN ağ geçidi yükünü `%45–%60` oranında düşürürken bilinmeyen internet trafiğinin güvenlik denetimini korur.

### 3.3. Erişim Kontrolü (Access Control) ve Görünürlük
- **Merkezi Denetim vs. Uç Nokta Denetimi:** Full Tunnel, tek bir merkezden NGFW, SSL/TLS inspection, DLP ve SIEM korelasyonu sağlar. Split Tunnel'da ise yerel internet çıkışına giden trafik merkezi güvenlik duvarını baypas eder.
- **Dual-Homed Köprü Riski:** Split Tunnel kullanan bir istemci aynı anda hem güvenilmeyen bir yerel ağa (örn. kafe Wi-Fi) hem de kurumsal ağa bağlıdır. Uç nokta güvenlik duvarı ve EDR yoksa, yerel ağdaki bir saldırgan istemciyi sıçrama tahtası (pivot) olarak kullanabilir.
- **Zero Trust (ZTNA) Yaklaşımı:** Ağ katmanı (L3) yerine uygulama katmanında (L7) kimlik ve cihaz sağlığına (posture) dayalı erişim kontrolü uygulamak, split tunnel kaynaklı yan hareket riskini minimize eder.

---

## 4. Ağırlıklı Karar Formülü ve Gerekçelendirme

Bir kurum için en uygun strateji, üç temel boyutun ağırlıklandırılmasıyla matematiksel olarak hesaplanır:

$$
\text{Toplam Skor}_i = w_{\text{güvenlik}} \cdot S_{\text{güvenlik}, i} + w_{\text{görünürlük}} \cdot S_{\text{görünürlük}, i} + w_{\text{bant}} \cdot S_{\text{bant}, i}
$$

Burada $w_{\text{güvenlik}} + w_{\text{görünürlük}} + w_{\text{bant}} = 1$ koşulu sağlanır.

### Örnek Kurumsal Senaryo Gerekçeleri

1. **Finans / Bankacılık / Kamu ($w = [0.50, 0.35, 0.15]$):**
   - **Önerilen Strateji:** **Full Tunnel** (veya bulut yatırımı varsa **Hibrit ZTNA**).
   - **Gerekçe:** Regülasyon (BDDK, PCI-DSS, ISO 27001) tüm ağ trafiğinin kayıt altına alınmasını ve sıfır DNS/veri sızıntısını zorunlu kılar. Bant genişliği maliyeti, veri ihlali maliyetinin çok altındadır.
2. **Hibrit Kurumsal Ofis ($w = [0.35, 0.25, 0.40]$):**
   - **Önerilen Strateji:** **Hibrit ZTNA** veya geleneksel VPN ortamında **Split-Exclude**.
   - **Gerekçe:** Video konferans ve bulut üretkenlik araçları nedeniyle Full Tunnel darboğaza girer; Split-Exclude güvenilir SaaS trafiğini doğrudan çıkarırken bilinmeyen trafiği merkezde denetler.
3. **Yazılım Geliştirme & DevOps ($w = [0.25, 0.20, 0.55]$):**
   - **Önerilen Strateji:** **Split-Include (NRPT + EDR destekli)** veya **Hibrit ZTNA**.
   - **Gerekçe:** Büyük Docker imajları, paket depoları ve düşük gecikmeli bulut API erişimleri yüksek bant genişliği gerektirir; güvenlik uç nokta EDR ve DNS filtreleme ile telafi edilir.

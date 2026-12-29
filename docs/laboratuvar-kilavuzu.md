# Laboratuvar Uygulama Kılavuzu

Bu kılavuz, **Split Tunnel ve Full Tunnel Güvenlik/Performans Analizi** projesinin laboratuvar ortamında çalıştırılması, test edilmesi ve sonuçların yorumlanması için adım adım yönergeleri içerir.

## 1. Laboratuvar Hedefleri

1. **DNS Sızıntısı Testi:** Full Tunnel, Korumasız Split-Include, Split-Exclude ve NRPT/DoH destekli Hibrit ZTNA stratejilerinde DNS sorgularının hangi çözümleyiciye gittiğini gözlemlemek.
2. **Gecikme (Latency) ve Bant Genişliği Analizi:** Hairpinning etkisini, şifreleme ek yükünü (WireGuard vs OpenVPN) ve VPN ağ geçidi yükünü ölçümlemek.
3. **Erişim Kontrolü ve Politika Simülasyonu:** Kurumsal ERP, SaaS uygulamaları, zararlı C2 alan adları ve yerel ağ cihazlarına yönelik erişim/görünürlük davranışlarını karşılaştırmak.
4. **Strateji Seçim Matrisi Hesaplaması:** Kurumsal ağırlıklara (`güvenlik`, `görünürlük`, `bant genişliği`) göre en uygun tünel stratejisini otomatik olarak hesaplayıp gerekçelendirmek.

---

## 2. Kurulum ve Çalıştırma

Proje yalnızca Python 3.10+ standart kütüphanesini kullanır; ek paket kurulumu gerektirmez.

### 2.1. Tam Laboratuvar Analizini Çalıştırma
```powershell
python -m lab.cli run-all
```
Bu komut:
- Tüm 4 tünel stratejisi için DNS sızıntısı, gecikme ve erişim kontrolü simülasyonlarını yürütür.
- Ön tanımlı 4 kurumsal senaryo için Strateji Seçim Matrisini hesaplar.
- Sonuçları `outputs/lab_report.json`, `outputs/strategy_matrix.csv` ve `outputs/lab_summary.md` dosyalarına kaydeder.

### 2.2. Özel Ağırlıklarla Strateji Seçimi
Kendi kurumunuzun güvenlik, görünürlük ve bant genişliği önceliklerine göre karar almak için:
```powershell
python -m lab.cli evaluate --security 0.45 --visibility 0.35 --bandwidth 0.20 --scenario "Özel Kurumsal Senaryo"
```

### 2.3. Tekil Modül Deneyleri
```powershell
# DNS Sızıntısı Analizi
python -m lab.cli dns-test

# Gecikme ve Bant Genişliği Karşılaştırması
python -m lab.cli latency-test --users 500 --protocol wireguard

# Erişim Kontrolü Simülasyonu
python -m lab.cli access-test
```

### 2.4. İnteraktif Web Laboratuvar Arayüzü
`web/index.html` dosyasını herhangi bir modern web tarayıcısında açarak ağırlık kaydırıcılarıyla (slider) anlık matris hesaplaması yapabilir, DNS sızıntı akışını ve gecikme grafiklerini etkileşimli olarak inceleyebilirsiniz.

---

## 3. Gerçek Ortam Konfigürasyon Şablonları

`configs/` klasöründe laboratuvar veya pilot ağ ortamında doğrudan test edilebilecek örnek yapılandırmalar yer alır:

| Dosya | Açıklama |
| :--- | :--- |
| `configs/wireguard/full-tunnel.conf` | Tüm IPv4/IPv6 trafiğini tünele yönlendiren WireGuard istemci ayarı (`0.0.0.0/0, ::/0`). |
| `configs/wireguard/split-tunnel.conf` | Yalnızca kurumsal alt ağları tünele gönderen Split-Include WireGuard ayarı. |
| `configs/openvpn/full-tunnel-server.conf` | `redirect-gateway def1` ve `block-outside-dns` içeren OpenVPN sunucu ayarı. |
| `configs/openvpn/split-tunnel-server.conf` | Yalnızca kurumsal rotaları dağıtan Split Tunnel OpenVPN ayarı. |
| `configs/dns/nrpt-split-dns.ps1` | Windows istemcilerde Split Tunnel DNS sızıntısını önlemek için NRPT kural betiği. |

---

## 4. Birim Testleri

Tüm laboratuvar motorunun doğruluğunu test etmek için:
```powershell
python -m unittest discover -s tests -v
```

# Colonial Pipeline (Mayıs 2021) — Yetkisiz VPN/SSH Erişimi Tespit Aracı (v2)

## Proje Özeti
Bu proje, Mayıs 2021'de gerçekleşen **Colonial Pipeline** siber saldırısının başlangıç vektörünü (çok faktörlü doğrulaması bulunmayan, uzun süredir pasif durumdaki bir VPN hesabının parolasıyla yetkisiz erişim sağlanması) izole bir laboratuvar ortamında simüle etmek ve kimlik doğrulama logları üzerinden tespit etmek amacıyla geliştirilmiştir.

## Depo Yapısı
- `docs/gun1_olay_analiz_raporu.md`: Olay 5 teknik analizi, MITRE ATT&CK eşleştirmesi ve savunma boşlukları.
- `docs/gun2_saldiri_adimlari.md`: İzole Docker ağında gerçekleştirilen adım adım saldırı simülasyonu.
- `docs/gun3_arac_tasarimi.md`: Veri akışı mimari diyagramı ve tespit kurallarının sözde kodu.
- `docs/gun5_olcum_raporu.md`: Yeniden oynatma testleri, TPR (%100) ve FPR (%0) ölçüm sonuçları.
- `docs/gun6_atlatma_raporu.md`: Dağıtık/yavaşlatılmış saldırı ve harf duyarlılığı atlatma testleri ile `v2` yaması.
- `docs/gun7_sunum_ozeti.md`: 10 dakikalık sunum akışı ve teknik soru-cevap rehberi.
- `lab/docker-compose.yml`: Dış internete kapalı (`internal: true`) SSH/VPN hedefi ve merkezi log toplayıcı.
- `src/detector.py`: 3 katmanlı (imza, korelasyon/eşik, davranışsal) JSON alarm üreten Python tespit aracı (`v2`).
- `src/evaluate.py`: TPR ve FPR metriklerini otomatik hesaplayan değerlendirme betiği.
- `samples/`: Laboratuvarda üretilen saldırı (`auth_sample.log`), temiz trafik (`normal_traffic.log`) ve atlatma (`evasion_sample.log`) log örnekleri.
- `tests/test_detector.py`: Otomatik birim testleri.

## Kurulum ve Çalıştırma
Python 3.10+ yüklü bir ortamda herhangi bir üçüncü parti paket kurulumuna gerek kalmadan çalışır:

```bash
# 1. Tespit aracını örnek saldırı logu üzerinde çalıştırma
python src/detector.py --input samples/auth_sample.log --output alerts.json

# 2. Otomatik birim testlerini çalıştırma
python -m unittest discover -s tests

# 3. TPR / FPR ölçüm metriklerini hesaplama
PYTHONPATH=. python src/evaluate.py
```

## Tespit Kuralları (v2)
1. **`Pasif_Eski_Hesap_Aktiflesmesi` (`T1078` - HIGH):** Küçük/büyük harf duyarsız normalizasyon ile pasif/emekli VPN hesaplarının (`eski_vpn_user` vb.) oturum açmasını yakalar.
2. **`Brute_Force_Sonrasi_Basarili_Giris` (`T1110 / T1078` - CRITICAL):** 1 saatlik (3600 sn) kayan pencerede farklı veya aynı IP adreslerinden gelen en az 3 başarısız deneme sonrası gerçekleşen başarılı girişi korele eder.
3. **`Alisilmadik_Saat_veya_Kaynak_IP_Erisimi` (`T1133` - MEDIUM):** Kurumsal mesai saatleri (08:00-19:00) dışında veya güvenilir IP blokları (`10.0.0.0/8`, `192.168.1.0/24`) haricinden açılan oturumları raporlar.

## Sınırlamalar ve Gelecek Geliştirmeler
- **Parola Püskürtme (Password Spraying):** Farklı kullanıcılara tek tek parola denenmesi senaryosu için IP bazlı benzersiz kullanıcı sayacı eklenebilir.
- **Gerçek Zamanlı Akış:** Şu an toplu (batch) dosya okuma modunda çalışan araç, `tail -F` veya syslog soketi dinleyecek şekilde genişletilebilir.

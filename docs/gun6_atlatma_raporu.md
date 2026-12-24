# 6. Gün: Atlatma (Evasion) Testleri ve Kod Yaması (v2) Raporu

## 1. Uygulanan Atlatma Senaryoları

### Senaryo A: Dağıtık ve Yavaşlatılmış Brute Force (Kural 2 Atlatması)
- **Yöntem:** Saldırgan tek IP üzerinden 5 dakika içinde 3 deneme yapmak yerine, 4 farklı dış IP adresinden (`185.220.101.4`, `.8`, `.12`, `.19`) 10'ar dakika arayla deneme yaparak `muhendis_ali` hesabına sızmıştır.
- **v1 Sonucu:** Sayaç `(kaynak_ip, kullanici)` çiftine ve 300 saniyelik pencereye bağlı olduğu için Kural 2 tetiklenmemiş ve saldırı atlatılmıştır (**False Negative**).

### Senaryo B: Büyük/Küçük Harf Manipülasyonu ile Pasif Hesap Erişimi (Kural 1 Atlatması)
- **Yöntem:** Saldırgan mesai saatinde (14:15) iç ağdan `ESKI_VPN_USER` şeklinde büyük harfli kullanıcı adı kullanarak oturum açmıştır.
- **v1 Sonucu:** İzleme listesi büyük/küçük harf duyarlı çalıştığı için Kural 1 tetiklenmemiştir.

## 2. Uygulanan Kod Yaması (`v2`) ve Doğrulama
1. **Kullanıcı Bazlı Korelasyon ve Genişletilmiş Zaman Penceresi:** `src/detector.py` dosyasında başarısız deneme sayacı IP bağımsız olarak kullanıcı bazında birleştirilmiş ve zaman penceresi `300` saniyeden `3600` saniyeye (1 saat) çıkarılmıştır.
2. **Kullanıcı Adı Normalizasyonu:** Kullanıcı adları `.lower()` ile küçük harfe dönüştürülerek büyük/küçük harf atlatmaları kapatılmıştır.
3. **Doğrulama Sonucu:** `samples/evasion_sample.log` dosyası `v2` ile yeniden çalıştırıldığında hem `Brute_Force_Sonrasi_Basarili_Giris` (`CRITICAL`) hem de `Pasif_Eski_Hesap_Aktiflesmesi` (`HIGH`) alarmlarının eksiksiz üretildiği ve önceki temiz trafik testlerinde FPR değerinin **%0.0** olarak korunduğu doğrulanmıştır.

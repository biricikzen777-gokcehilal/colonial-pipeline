# 7. Gün: Final Sunum Özeti ve Teknik Soru-Cevap Rehberi

## 10 Dakikalık Sunum Akışı
1. **Olay Özeti ve Kök Neden (2 dk):** Mayıs 2021 Colonial Pipeline saldırısında MFA'sız, eski bir VPN hesabının sızdırılmış parolayla kullanılması (`T1133`, `T1078`).
2. **İzole Lab ve Log Toplama (2 dk):** `internal: true` ayarlı Docker ağı (`172.28.0.0/24`), hedef OpenSSH sunucusu ve salt okunur (`:ro`) log toplayıcı mimarisi.
3. **Tespit Aracı ve Canlı Demo (3 dk):** `src/detector.py` aracının 3 kuralı (İmza, Eşik/Korelasyon, Davranışsal) ve 6 zorunlu alanı içeren JSON alarm çıktısının gösterimi.
4. **Ölçüm ve Atlatma İyileştirmesi (3 dk):** İlk sürümde (%100 TPR, %0 FPR) dağıtık/yavaşlatılmış brute-force ve büyük/küçük harf atlatmalarının tespit edilip `v2` yamasıyla kapatılması.

## Olası Eğitmen Soruları ve Kısa Cevaplar
- **Soru: Laboratuvarın dış ağa kapalı olduğunu nasıl doğruladınız?**
  - **Cevap:** `docker-compose.yml` içindeki ağ tanımında `internal: true` kullanıldı; nitekim test sırasında konteyner içinden paket yöneticisi (`apk add`) çalıştırıldığında dış ağ erişimi olmadığı doğrulandı.
- **Soru: Kural 2 neden sadece başarısız girişleri değil, ardından gelen başarılı girişi hedefliyor?**
  - **Cevap:** İnternete açık servislerde sürekli başarısız tarama denemeleri (gürültü) olur. Başarısız denemelerin ardından gelen başarılı oturum açmayı korele etmek yanlış pozitifleri (FPR) düşürür ve gerçek sızmayı önceliklendirir (`CRITICAL`).
- **Soru: 6. günde kendi aracınızı nasıl atlattınız ve nasıl düzelttiniz?**
  - **Cevap:** İlk sürümde sayaç `(IP, kullanıcı)` çiftine ve 5 dakikaya bağlıydı; farklı IP'lerden 10'ar dakika arayla deneme yaparak ve kullanıcı adını büyük harfle (`ESKI_VPN_USER`) girerek alarmları atlattım. `v2` sürümünde kullanıcı adını `.lower()` ile normalize edip sayacı kullanıcı bazlı 1 saatlik pencereye genişleterek açığı kapattım.

# 5. Gün: Yeniden Oynatma ve Ölçüm Raporu

## 1. Test Veri Setleri
- **Saldırı Trafiği (`samples/auth_sample.log`):** 2. günde izole Docker laboratuvarında üretilen, 5 başarısız parola denemesi ve ardından mesai dışı saatte (23:03) bilinmeyen dış IP (`172.28.0.99`) üzerinden `eski_vpn_user` hesabıyla yapılan başarılı giriş oturumu.
- **Temiz Trafik (`samples/normal_traffic.log`):** Mesai saatleri (09:15 - 16:50) içinde güvenilir kurumsal IP bloklarından (`10.10.0.0/16` ve `192.168.1.0/24`) aktif personel hesaplarıyla yapılan 5 normal oturum (tek seferlik yanlış parola düzeltmesi dahil).

## 2. Ölçüm Sonuçları (v1)

| Metrik | Değer | Açıklama |
| :--- | :---: | :--- |
| **Toplam Gerçek Saldırı Oturumu** | 1 | `eski_vpn_user` hesabı üzerinden yapılan yetkisiz erişim |
| **Yakalanan Saldırı (True Positive)** | 1 | 3 kuralın tamamı (`T1078`, `T1110/T1078`, `T1133`) tetiklendi |
| **TPR (Yakalama Oranı)** | **%100.0** | Saldırı eksiksiz tespit edildi |
| **Toplam Temiz Oturum** | 5 | Normal mesai içi personel girişleri |
| **Yanlış Alarm (False Positive)** | 0 | Tek seferlik hatalı parola girişi eşik (3) altında kaldığı için yanlış alarm üretmedi |
| **FPR (Yanlış Alarm Oranı)** | **%0.0** | Temiz trafikte yanlış alarm oluşmadı |

## 3. Gözlem ve Değerlendirme
- Tek seferlik kullanıcı yazım hatası (`Failed password` -> hemen ardından `Accepted password`), `BRUTE_FORCE_THRESHOLD = 3` eşiği sayesinde yanlış pozitif üretmeden filtrelenmiştir.
- Ancak bu test setinde saldırgan tüm denemeleri tek bir IP'den ve 1 dakika içinde gerçekleştirmiştir. 6. gündeki atlatma testlerinde yavaşlatılmış ve dağıtık saldırılara karşı kuralların dayanıklılığı sınanacaktır.

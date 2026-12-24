# 1. Gün: Olay Analiz Raporu — Colonial Pipeline (Mayıs 2021)

## Teknik Künye
- **Olay Adı:** Colonial Pipeline Fidye Yazılımı Saldırısı (Olay 5)
- **Tarih ve Etkilenen Kurum:** 7 Mayıs 2021, Colonial Pipeline Co. (ABD)
- **Hazırlayan:** Biricik Zen AYDOĞUŞ
- **İlgili Zafiyet / Kök Neden:** Spesifik bir yazılım CVE'sinden ziyade yapılandırma ve kimlik yönetimi zafiyeti (Çok Faktörlü Doğrulama - MFA eksikliği ve eski/kullanılmayan VPN hesabının aktif bırakılması).

## 1. Olay Zaman Çizelgesi
- **İlk Erişim Nasıl Sağlandı?** Saldırganlar (DarkSide grubu), karanlık ağda (Dark Web) sızdırılmış parolalar arasından bulunan, MFA koruması olmayan eski bir VPN hesabının geçerli kimlik bilgilerini kullanarak kurumsal ağa sızdı.
- **Saldırgan Sistemde Neler Yaptı?** Ağa sızdıktan sonra yetki yükseltme ve yanal hareket (lateral movement) adımlarıyla kritik sunuculara ulaştı. Ardından yaklaşık 100 GB hassas veriyi dışarı sızdırdı (data exfiltration) ve faturalandırma ile operasyonel sistemleri şifreleyen fidye yazılımını devreye aldı.
- **Olay Nasıl ve Ne Zaman Fark Edildi?** 7 Mayıs 2021 sabahı erken saatlerde kontrol odasındaki bir çalışanın bilgisayarda fidye notunu görmesiyle fark edildi. Şirket, saldırının operasyonel teknoloji (OT) ağına sıçramasını önlemek için tüm boru hattı operasyonlarını geçici olarak durdurdu.

## 2. MITRE ATT&CK Haritası

| Taktik | Teknik (ID) | Bu Olaydaki Karşılığı |
| :--- | :--- | :--- |
| **Initial Access** (İlk Erişim) | External Remote Services (`T1133`) & Valid Accounts (`T1078`) | MFA'sız eski bir VPN hesabının geçerli parolasıyla dış ağdan kurumsal ağa giriş yapılması. |
| **Credential Access** (Kimlik Bilgisi Erişimi) | Brute Force (`T1110`) / Unsecured Credentials (`T1552`) | Sızdırılmış parolaların denenmesi veya sistem içi parolaların toplanması. |
| **Exfiltration** (Veri Sızdırma) | Exfiltration Over Alternative Protocol (`T1048`) | Fidye yazılımı çalıştırılmadan önce ~100 GB verinin dış sunuculara aktarılması. |
| **Impact** (Etki) | Data Encrypted for Impact (`T1486`) | Sistemlerin şifrelenmesi ve yakıt dağıtım operasyonlarının durdurulması. |

## 3. Tespit Fırsatları
- **Saldırgan Hangi İzleri Bıraktı?**
  - **Kimlik Doğrulama Logları (`/var/log/auth.log` veya VPN logları):** Aynı kullanıcıya yönelik ardışık başarısız giriş denemeleri (brute-force/credential stuffing), ardından gelen başarılı giriş, alışılmadık kaynak IP adresinden bağlantı ve mesai dışı/gece saatlerinde oturum açma.
  - **Hesap Durumu:** Uzun süredir (örneğin 30+ gün) hiç kullanılmamış bir hesabın aniden aktifleşmesi.
- **Aracımız Hangi İzi Hedefleyecek ve Neden?**
  - Aracımız ilk erişim aşamasındaki kimlik doğrulama ve VPN/SSH erişim loglarını hedefleyecek. Çünkü saldırıyı veri sızdırma veya fidye yazılımı aşamasına gelmeden, daha ilk adımda (*"O gün orada olsaydım..."* sorusuna yanıt olarak) durdurmanın en erken noktası burasıdır.

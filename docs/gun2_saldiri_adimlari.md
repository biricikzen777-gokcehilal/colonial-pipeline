# 2. Gün: İzole Laboratuvar Kurulumu ve Saldırı Simülasyonu

## 1. Laboratuvar Mimarisi
- **Ağ Yapısı:** 172.28.0.0/24 alt ağı üzerinde internal: true parametresiyle dış internete tamamen kapalı izole Docker ağı.
- **Hedef Sistem (cp_vpn_ssh_target - 172.28.0.10):** Çok faktörlü doğrulaması (MFA) bulunmayan, parola ile erişime açık eski VPN/SSH sunucusu (eski_vpn_user).
- **Log Toplayıcı (cp_log_collector - 172.28.0.20):** Hedef sistemin kimlik doğrulama kayıtlarını salt okunur (:ro) olarak izleyen merkezi log sunucusu.
- **Saldırgan Makinesi (cp_attacker - 172.28.0.99):** Aynı izole ağda yer alan test istemcisi.

## 2. Adım Adım Saldırı Senaryosu (MITRE ATT&CK)

### Adım 1: Dış Uzaktan Erişim Servisine Erişim ve Parola Tahmini (T1133 & T1110)
Saldırgan, internete açık/erişilebilir MFA'sız uzaktan erişim noktasına (172.28.0.10:2222) eski bir hesap adı (eski_vpn_user) ile ardışık başarısız giriş denemeleri gerçekleştirir:
`ash
ssh -o StrictHostKeyChecking=no -p 2222 eski_vpn_user@172.28.0.10
`
- **Beklenen İz:** Kısa süre içinde aynı kaynak IP (172.28.0.99) üzerinden art arda Failed password for eski_vpn_user log kayıtları.

### Adım 2: Geçerli Hesap ile Başarılı Oturum Açma (T1078 - Valid Accounts)
Ardışık başarısız denemelerin hemen ardından doğru parola ile sisteme sızılır ve temel sistem keşfi yapılır:
`ash
whoami
id
uname -a
`
- **Beklenen İz:** Başarısız denemelerin hemen ardından gelen Accepted password for eski_vpn_user from 172.28.0.99 kaydı, olağandışı giriş saati ve uzun süredir pasif olan hesabın aniden aktifleşmesi.

### Adım 3: Etki ve Fidye Yazılımı Aşaması (Senaryo Notu)
Proje kuralları gereği gerçek zararlı yazılım indirilmemiş ve çalıştırılmamıştır. Gerçek olayda saldırgan bu erişimin ardından yatay hareket ve veri sızdırma sonrası fidye yazılımı (DarkSide) çalıştırarak operasyonları durdurmuştur.

import unittest
from src.detector import analyze_logs


class TestColonialPipelineDetector(unittest.TestCase):
    def test_clean_normal_login_triggers_no_alert(self):
        """Mesai saatinde, guvenli IP'den, aktif kullanici ile tek seferde giris alarm uretmemeli."""
        logs = [
            "2026-12-24T10:30:00+03:00 sshd[101]: Accepted password for aktif_muhendis from 10.10.5.12 port 50122 ssh2"
        ]
        alerts = analyze_logs(logs)
        self.assertEqual(len(alerts), 0)

    def test_attack_scenario_triggers_all_three_rules(self):
        """Pasif hesap + brute force + mesai disi/bilinmeyen IP saldirisi 3 kurali da tetiklemeli."""
        logs = [
            "2026-12-24T03:10:01+03:00 sshd[201]: Failed password for eski_vpn_user from 172.28.0.99 port 51001 ssh2",
            "2026-12-24T03:10:05+03:00 sshd[201]: Failed password for eski_vpn_user from 172.28.0.99 port 51001 ssh2",
            "2026-12-24T03:10:09+03:00 sshd[201]: Failed password for eski_vpn_user from 172.28.0.99 port 51001 ssh2",
            "2026-12-24T03:10:15+03:00 sshd[205]: Accepted password for eski_vpn_user from 172.28.0.99 port 51009 ssh2",
        ]
        alerts = analyze_logs(logs)
        rule_names = {a["rule_name"] for a in alerts}
        self.assertIn("Pasif_Eski_Hesap_Aktiflesmesi", rule_names)
        self.assertIn("Brute_Force_Sonrasi_Basarili_Giris", rule_names)
        self.assertIn("Alisilmadik_Saat_veya_Kaynak_IP_Erisimi", rule_names)


if __name__ == "__main__":
    unittest.main()

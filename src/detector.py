import argparse
import ipaddress
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

# Kural 1 icin izleme listesi (kucuk harf normalize edilmis pasif/eski hesaplar)
INACTIVE_USERS = {"eski_vpn_user", "legacy_admin", "test_vpn"}

# Kural 2 icin esik degerleri (v2: dagitik ve yavaslatilmis saldirilara karsi genisletildi)
BRUTE_FORCE_THRESHOLD = 3
TIME_WINDOW_SECONDS = 3600  # 1 saatlik kayan pencere

# Kural 3 icin kurumsal guvenli IP bloklari ve mesai saatleri
TRUSTED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("192.168.1.0/24"),
]
WORK_START_HOUR = 8
WORK_END_HOUR = 19

LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?"
    r".*?(?P<status>Failed|Accepted)\s+password\s+for\s+(?:invalid\s+user\s+)?"
    r"(?P<user>[\w.-]+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+port\s+(?P<port>\d+)"
)

def parse_timestamp(ts_str: str | None) -> datetime:
    if not ts_str:
        return datetime.now().astimezone()
    cleaned = ts_str.strip().replace(" ", "T")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return dt if dt.tzinfo else dt.astimezone()
    except ValueError:
        return datetime.now().astimezone()

def parse_line(line: str) -> dict | None:
    match = LOG_PATTERN.search(line)
    if not match:
        return None
    data = match.groupdict()
    return {
        "timestamp": parse_timestamp(data.get("timestamp")),
        "status": data["status"],
        "user": data["user"],
        "ip": data["ip"],
        "port": data["port"],
        "raw": line.strip(),
    }

def is_untrusted_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not any(ip_obj in net for net in TRUSTED_NETWORKS)
    except ValueError:
        return True

def create_alert(event: dict, rule_name: str, mitre_id: str, severity: str) -> dict:
    return {
        "timestamp": event["timestamp"].isoformat(),
        "source": event["ip"],
        "rule_name": rule_name,
        "mitre_attack_id": mitre_id,
        "severity": severity,
        "evidence": event["raw"],
    }

def analyze_logs(lines: list[str]) -> list[dict]:
    alerts: list[dict] = []
    # v2: Hem (ip, user) hem de dagitik saldirilar icin sadece user bazli takip
    user_failed_attempts: dict[str, list[datetime]] = defaultdict(list)

    for line in lines:
        event = parse_line(line)
        if not event:
            continue

        norm_user = event["user"].lower()
        now = event["timestamp"]
        cutoff = now - timedelta(seconds=TIME_WINDOW_SECONDS)

        if event["status"] == "Failed":
            user_failed_attempts[norm_user].append(now)
            user_failed_attempts[norm_user] = [
                t for t in user_failed_attempts[norm_user] if t >= cutoff
            ]

        elif event["status"] == "Accepted":
            # Kural 1 (v2): Buyuk/kucuk harf duyarsiz pasif hesap kontrolu
            if norm_user in INACTIVE_USERS:
                alerts.append(
                    create_alert(
                        event,
                        "Pasif_Eski_Hesap_Aktiflesmesi",
                        "T1078",
                        "HIGH",
                    )
                )

            # Kural 2 (v2): Dagitik IP ve genisletilmis pencere (1 saat) brute force korelasyonu
            recent_fails = [t for t in user_failed_attempts[norm_user] if t >= cutoff]
            if len(recent_fails) >= BRUTE_FORCE_THRESHOLD:
                alerts.append(
                    create_alert(
                        event,
                        "Brute_Force_Sonrasi_Basarili_Giris",
                        "T1110 / T1078",
                        "CRITICAL",
                    )
                )
                user_failed_attempts[norm_user].clear()

            # Kural 3: Mesai disi saat veya bilinmeyen kaynak IP erisimi
            hour = now.hour
            outside_hours = hour < WORK_START_HOUR or hour >= WORK_END_HOUR
            if outside_hours or is_untrusted_ip(event["ip"]):
                alerts.append(
                    create_alert(
                        event,
                        "Alisilmadik_Saat_veya_Kaynak_IP_Erisimi",
                        "T1133",
                        "MEDIUM",
                    )
                )

    return alerts

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Colonial Pipeline (Olay 5) VPN/SSH Yetkisiz Erisim Tespit Araci (v2)"
    )
    parser.add_argument("--input", required=True, help="Analiz edilecek log dosyasi yolu")
    parser.add_argument("--output", help="Alarmlarin kaydedilecegi JSON dosya yolu")
    args = parser.parse_args()

    log_path = Path(args.input)
    if not log_path.exists():
        raise FileNotFoundError(f"Log dosyasi bulunamadi: {log_path}")

    lines = log_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    alerts = analyze_logs(lines)

    output_json = json.dumps(alerts, ensure_ascii=False, indent=2)
    print(output_json)

    if args.output:
        Path(args.output).write_text(output_json, encoding="utf-8")

if __name__ == "__main__":
    main()

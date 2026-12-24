import json
from pathlib import Path
from src.detector import analyze_logs

def load_lines(path_str: str) -> list[str]:
    return Path(path_str).read_text(encoding="utf-8", errors="ignore").splitlines()

def main() -> None:
    attack_lines = load_lines("samples/auth_sample.log")
    normal_lines = load_lines("samples/normal_traffic.log")

    attack_alerts = analyze_logs(attack_lines)
    normal_alerts = analyze_logs(normal_lines)

    # 1 gercek saldiri oturumu ve 5 temiz oturum uzerinden metrik hesabi
    total_attacks = 1
    detected_attacks = 1 if len(attack_alerts) > 0 else 0
    tpr = (detected_attacks / total_attacks) * 100

    total_clean_sessions = 5
    false_positives = len(normal_alerts)
    fpr = (false_positives / total_clean_sessions) * 100

    report = {
        "gercek_saldiri_sayisi": total_attacks,
        "yakalanan_saldiri_sayisi": detected_attacks,
        "tetiklenen_kural_sayisi": len(attack_alerts),
        "tetiklenen_kurallar": [a["rule_name"] for a in attack_alerts],
        "temiz_oturum_sayisi": total_clean_sessions,
        "yanlis_alarm_sayisi": false_positives,
        "TPR_yakalama_orani_yuzde": round(tpr, 2),
        "FPR_yanlis_alarm_orani_yuzde": round(fpr, 2),
    }

    print(json.dumps(report, ensure_ascii=False, indent=2))

if __name__ == "__main__":
    main()

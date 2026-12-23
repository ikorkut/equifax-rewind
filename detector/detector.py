import argparse
import json

from rules import rule_length, rule_signature

REQUEST_RULES = [
    (rule_signature, "T1190"),
    (rule_length, "T1190"),
]


def check_request(request):
    alerts = []
    for rule, technique in REQUEST_RULES:
        severity = rule(request)
        if severity:
            alerts.append({
                "timestamp": request["time"],
                "source": request["ip"],
                "rule": rule.__name__,
                "technique": technique,
                "severity": severity,
                "evidence": request["content_type"],
            })
    return alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, help="nginx JSON log file")
    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as log_file:
        for line in log_file:
            if line.strip():
                for alert in check_request(json.loads(line)):
                    print(json.dumps(alert, ensure_ascii=False))


if __name__ == "__main__":
    main()
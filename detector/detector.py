import argparse
import json

from rules import rule_length, rule_shell, rule_signature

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


def check_process(process):
    severity = rule_shell(process)
    if severity:
        return [{
            "timestamp": process["time"],
            "source": "struts",
            "rule": rule_shell.__name__,
            "technique": "T1059",
            "severity": severity,
            "evidence": f"{process['initiator']} -> {process['name']}",
        }]
    return []


def read_lines(path, handler):
    alerts = []
    with open(path, encoding="utf-8") as log_file:
        for line in log_file:
            if line.strip():
                alerts.extend(handler(json.loads(line)))
    return alerts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", help="nginx JSON istek logu")
    parser.add_argument("--proc", help="surec kaydi JSON")
    args = parser.parse_args()

    alerts = []
    if args.input:
        alerts += read_lines(args.input, check_request)
    if args.proc:
        alerts += read_lines(args.proc, check_process)

    for alert in alerts:
        print(json.dumps(alert, ensure_ascii=False))


if __name__ == "__main__":
    main()
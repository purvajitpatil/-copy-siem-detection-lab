"""Run the Sigma rules over log files and print an alert timeline.

Example: python tools/detect.py samples/scenario_linux_intrusion.log
"""
import argparse
from pathlib import Path

from parse_logs import parse_file
from sigma_engine import load_rules, run

ROOT = Path(__file__).resolve().parent.parent
DETAILS = ("src_ip", "user", "command", "command_line", "exe", "path", "group",
           "CommandLine", "SourceImage", "TargetObject", "Details")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logs", nargs="+", help="log files to check")
    args = parser.parse_args()
    rules = load_rules(ROOT / "sigma")
    for path in args.logs:
        events, skipped = parse_file(path)
        alerts = run(rules, events)
        print(f"\n{path}: {len(events)} events, {len(alerts)} alerts, {len(skipped)} lines not parsed")
        for alert in alerts:
            rule, event = alert["rule"], alert["event"]
            techniques = [t[7:].upper() for t in rule["tags"] if t.startswith("attack.t")]
            print(f"\n{alert['time']:%Y-%m-%d %H:%M:%S}  {rule['level'].upper():<8}  {rule['title']}"
                  f"  [{', '.join(techniques)}]")
            for field in DETAILS:
                if event.get(field):
                    value = event[field]
                    print(f"    {field}: {', '.join(value) if isinstance(value, list) else value}")


if __name__ == "__main__":
    main()

"""Replay the samples through wazuh-logtest in a running Wazuh manager container.

Example: python tools/wazuh_check.py wazuh-test
"""
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIRED = re.compile(r"^\s+id: '(\d+)'", re.MULTILINE)


def rules_fired(container, log):
    result = subprocess.run(
        ["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest"],
        input=log.read_text(encoding="utf-8"), capture_output=True, text=True, timeout=120)
    output = result.stdout + result.stderr
    events = sum(1 for line in log.read_text(encoding="utf-8").splitlines() if line)
    if output.count("**Phase 1") != events:
        raise SystemExit(f"wazuh-logtest did not process every line of {log}:\n{output[-1500:]}")
    return FIRED.findall(output)


def main():
    container = sys.argv[1]
    cases = yaml.safe_load((ROOT / "tests/cases.yml").read_text())
    expected_ids = {str(i) for i in cases.values()}
    failures = 0
    for name, rule_id in cases.items():
        attack = rules_fired(container, ROOT / "samples" / name / "attack.log")
        benign = rules_fired(container, ROOT / "samples" / name / "benign.log")
        noisy = sorted(expected_ids & set(benign))
        good = str(rule_id) in attack and not noisy
        failures += not good
        print(f"{'PASS' if good else 'FAIL'}  {name:<24} expected {rule_id}  "
              f"attack fired {attack}  benign fired {benign}")
        if not good:
            print(f"::error title=Wazuh {name}::expected {rule_id}, attack fired {attack}, benign fired {benign}")
    print(f"{len(cases) - failures} of {len(cases)} detections passed on the Wazuh engine")
    print(f"::notice title=Wazuh engine::{len(cases) - failures} of {len(cases)} detections passed")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()

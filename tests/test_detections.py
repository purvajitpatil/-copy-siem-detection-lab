import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from parse_logs import parse_file  # noqa: E402
from sigma_engine import load_rules, match_condition, run  # noqa: E402

RULES = load_rules(ROOT / "sigma")
CASES = yaml.safe_load((ROOT / "tests/cases.yml").read_text())


def alerts_for(path):
    events, skipped = parse_file(path)
    assert not skipped, f"unparsed lines in {path}"
    return [a["rule"]["name"] for a in run(RULES, events)]


@pytest.mark.parametrize("name", CASES)
def test_attack_is_detected(name):
    assert name in alerts_for(ROOT / "samples" / name / "attack.log")


@pytest.mark.parametrize("name", CASES)
def test_normal_activity_is_quiet(name):
    assert alerts_for(ROOT / "samples" / name / "benign.log") == []


def test_every_alerting_rule_has_a_case():
    assert {r["name"] for r in RULES if r["level"] != "informational"} == set(CASES)


def test_every_attack_line_alerts_for_single_event_rules():
    correlated = {r["name"] for r in RULES if "correlation" in r}
    for name in set(CASES) - correlated:
        events, _ = parse_file(ROOT / "samples" / name / "attack.log")
        assert alerts_for(ROOT / "samples" / name / "attack.log").count(name) == len(events), name


def test_intrusion_scenario_timeline():
    assert alerts_for(ROOT / "samples/scenario_linux_intrusion.log") == [
        "ssh_bruteforce", "ssh_bruteforce_success", "sudo_shell_escape", "shadow_read",
        "authorized_keys_change", "uid0_account", "logging_disabled"]


def test_condition_logic():
    state = {"a": True, "b": False, "filter_x": True}
    assert match_condition("a and not b", state)
    assert not match_condition("a and not 1 of filter_*", state)
    assert match_condition("b or (a and not b)", state)

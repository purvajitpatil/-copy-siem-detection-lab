"""A small Sigma evaluator, enough for the rules in this repo.

Supports: contains, startswith, endswith, all, re, wildcards, conditions with
and/or/not/"1 of x*"/"all of x*", and event_count, value_count and
temporal_ordered correlations. Anything else raises an error, so an
unsupported rule can never look like a quiet one.
"""
import re
from collections import defaultdict
from datetime import timedelta
from pathlib import Path

import yaml

LOGSOURCE_KEYS = ("product", "service", "category")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


def load_rules(folder):
    rules = []
    for path in sorted(Path(folder).rglob("*.yml")):
        for rule in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            rule["file"] = path.as_posix()
            rules.append(rule)
    return rules


def wildcard(text):
    return "".join({"*": ".*", "?": "."}.get(char, re.escape(char)) for char in str(text))


def match_value(actual, expected, mods):
    actual = str(actual)
    if "re" in mods:
        return re.search(expected, actual) is not None
    pattern = wildcard(expected)
    if "contains" in mods:
        pattern = f".*{pattern}.*"
    elif "startswith" in mods:
        pattern = f"{pattern}.*"
    elif "endswith" in mods:
        pattern = f".*{pattern}"
    return re.fullmatch(pattern, actual, re.IGNORECASE | re.DOTALL) is not None


def match_selection(event, selection):
    for key, expected in selection.items():
        field, *mods = key.split("|")
        unknown = set(mods) - {"contains", "startswith", "endswith", "all", "re"}
        if unknown:
            raise ValueError(f"unsupported Sigma modifier: {unknown}")
        if field not in event:
            return False
        actuals = event[field] if isinstance(event[field], list) else [event[field]]
        wanted = expected if isinstance(expected, list) else [expected]
        combine = all if "all" in mods else any
        if not combine(any(match_value(a, w, mods) for a in actuals) for w in wanted):
            return False
    return True


def match_condition(condition, results):
    def expand(match):
        prefix = match[2].rstrip("*")
        names = [n for n in results if n.startswith(prefix)]
        if not names:
            raise ValueError(f"condition matches no selection: {match[0]}")
        joiner = " or " if match[1] == "1" else " and "
        return "(" + joiner.join(names) + ")"

    tokens = re.findall(r"\(|\)|\w+", re.sub(r"\b(1|all) of (\w+\*?)", expand, condition))
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def parse_or():
        value = parse_and()
        while peek() == "or":
            take()
            right = parse_and()
            value = value or right
        return value

    def parse_and():
        value = parse_not()
        while peek() == "and":
            take()
            right = parse_not()
            value = value and right
        return value

    def parse_not():
        token = take()
        if token == "not":
            return not parse_not()
        if token == "(":
            value = parse_or()
            take()
            return value
        return results[token]

    outcome = parse_or()
    if position != len(tokens):
        raise ValueError(f"could not parse condition: {condition}")
    return outcome


def match_rule(rule, event):
    source = rule["logsource"]
    if any(source[k] != event.get(k) for k in LOGSOURCE_KEYS if k in source):
        return False
    detection = rule["detection"]
    results = {n: match_selection(event, s) for n, s in detection.items() if n != "condition"}
    return match_condition(detection["condition"], results)


def correlate(rule, hits):
    """hits maps a rule name to its [(time, event)]. Returns the correlation's own hits."""
    spec = rule["correlation"]
    span = timedelta(**{UNITS[spec["timespan"][-1]]: int(spec["timespan"][:-1])})
    groups = defaultdict(list)
    for name in spec["rules"]:
        for when, event in hits[name]:
            groups[tuple(event.get(f) for f in spec["group-by"])].append((when, name, event))
    found = []
    for members in groups.values():
        members.sort(key=lambda m: m[0])
        window = []
        for when, name, event in members:
            window = [m for m in window if when - m[0] <= span] + [(when, name, event)]
            if spec["type"] == "event_count":
                fired = len(window) >= spec["condition"]["gte"]
            elif spec["type"] == "value_count":
                field = spec["condition"]["field"]
                fired = len({m[2].get(field) for m in window}) >= spec["condition"]["gte"]
            elif spec["type"] == "temporal_ordered":
                pending = list(spec["rules"])
                for _, seen, _ in window:
                    if pending and seen == pending[0]:
                        pending.pop(0)
                fired = not pending
            else:
                raise ValueError(f"unsupported correlation: {spec['type']}")
            if fired:
                found.append((when, event))
                window = []  # one alert per burst
    return sorted(found, key=lambda h: h[0])


def run(rules, events):
    """Return alerts in time order. Informational rules only feed correlations."""
    hits = {}
    for rule in rules:
        if "detection" in rule:
            hits[rule["name"]] = [(e["time"], e) for e in events if match_rule(rule, e)]
    waiting = [r for r in rules if "correlation" in r]
    while waiting:
        ready = [r for r in waiting if all(n in hits for n in r["correlation"]["rules"])]
        if not ready:
            raise ValueError("a correlation refers to a rule that does not exist")
        for rule in ready:
            hits[rule["name"]] = correlate(rule, hits)
            waiting.remove(rule)
    alerts = [{"time": when, "rule": rule, "event": event}
              for rule in rules if rule["level"] != "informational"
              for when, event in hits[rule["name"]]]
    return sorted(alerts, key=lambda a: a["time"])

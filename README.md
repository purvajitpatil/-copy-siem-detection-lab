# SIEM Detection Lab

[![detection tests](https://github.com/purvajitpatil/-copy-siem-detection-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/purvajitpatil/-copy-siem-detection-lab/actions/workflows/tests.yml)

A small SOC lab that detects simulated attacks on Linux and Windows with Wazuh and Sigma. It covers the path from raw log to alert, triage and incident report, with each detection mapped to MITRE ATT&CK.

## What is in here

| SOC skill | Where to look |
|---|---|
| Detection engineering | 17 detections in [`sigma/`](sigma), with 15 custom rules in [`wazuh/siem_lab_rules.xml`](wazuh/siem_lab_rules.xml) and 2 mapped to Wazuh's own |
| Alert triage and response | [`playbooks/`](playbooks) for SSH compromise, Linux post-exploitation and Windows endpoint alerts |
| Incident reporting | [Worked example](incidents/example-linux-intrusion.md) and a [blank template](incidents/template.md) |
| Tuning and false positives | [`docs/tuning.md`](docs/tuning.md) |
| ATT&CK mapping | [Coverage table](docs/coverage.md) and a [Navigator layer](docs/navigator_layer.json) |
| Log analysis | Parser and correlation engine in [`tools/`](tools) |

## How it works

```mermaid
flowchart LR
  A[Kali or second VM] -->|simulated attacks| L[Linux VM<br>auditd + sshd logs]
  A -->|simulated attacks| W[Windows VM<br>Sysmon]
  L -->|Wazuh agent| M[Wazuh manager<br>custom rules]
  W -->|Wazuh agent| M
  M --> D[Dashboard alert]
  D --> P[Playbook triage]
  P --> R[Incident report]
```

## Try it in two minutes

This needs only Python 3.10 or later, not a full SIEM.

```bash
pip install -r requirements.txt
python tools/detect.py samples/scenario_linux_intrusion.log
```

It rebuilds a full synthetic intrusion from 18 log lines. The first alerts look like this:

```text
2026-12-28 10:00:35  MEDIUM    SSH brute force from one source  [T1110.001]
2026-12-28 10:01:02  HIGH      SSH login after brute force  [T1110.001, T1078]
2026-12-28 10:02:20  HIGH      Sudo shell escape  [T1548.003]
```

To build the real lab, follow [`docs/setup.md`](docs/setup.md).

## How the detections are tested

Every detection has an attack sample that must alert and a normal sample that must stay quiet. GitHub Actions checks them in two ways on each push:

1. **Sigma:** rules are linted, then run by the Python engine in this repo.
2. **Wazuh:** the same logs are replayed through `wazuh-logtest` on a real Wazuh 4.14.12 manager.

```bash
python -m pytest -q
```

## Limits

- The sample logs are synthetic and few. Passing tests show that the rules work as written, not how often they would be right in a real company.
- Windows samples are replayed as JSON, because `wazuh-logtest` cannot create real event channel input. Those rules still need a check on a live Windows agent.
- Results from the live lab go in [`docs/lab-results.md`](docs/lab-results.md), which is empty until the lab has been run.

## Safety

Run the simulations only on machines you own. The project was built with AI assistance.

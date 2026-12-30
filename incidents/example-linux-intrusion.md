# Incident report: SSH compromise of lab-web01

> **Training exercise.** This report is based on the synthetic log [`scenario_linux_intrusion.log`](../samples/scenario_linux_intrusion.log). No real system was attacked. Response steps are recommendations and were not carried out.

| Field | Value |
|---|---|
| Incident ID | LAB-001 |
| Severity | P1, critical |
| First activity | 2026-12-28 10:00:00 UTC |
| First alert | 2026-12-28 10:00:35 UTC |
| Host | lab-web01 |
| Accounts | deploy (compromised), sysupdate (created by the attacker) |

## Summary

An outside address guessed the password of the `deploy` account over SSH. The attacker gained root access about 80 seconds later. They then read the password file, added two ways to return, and tried to stop monitoring. The host should be treated as fully compromised and rebuilt.

## Timeline (UTC)

| Time | Event | Detection | ATT&CK |
|---|---|---|---|
| 10:00:00 | First of 10 failed logins for `deploy` from 203.0.113.50 | | T1110.001 |
| 10:00:35 | Eighth failure, brute force alert | 5763 | T1110.001 |
| 10:01:02 | Successful password login from the same address | 40112 | T1078 |
| 10:02:20 | `sudo find . -exec /bin/sh` gives a root shell | 100110 | T1548.003 |
| 10:02:51 | `/etc/shadow` read with `cat` | 100120 | T1003.008 |
| 10:03:50 | Root's `authorized_keys` written with `tee` | 100122 | T1098.004 |
| 10:04:22 | Account `sysupdate` created with UID 0 | 40501 (100141 if it happened alone) | T1136.001 |
| 10:05:18 | `systemctl stop wazuh-agent` run | 100131 | T1685 |

## Analysis

**Confirmed by the logs**

- The login came from the address that had just failed 10 times, which makes a normal user mistake unlikely.
- The auditd events carry `auid=1001` while running as `uid=0`. They came from one login session, not a separate root login.
- The earlier login by `asha` from 198.51.100.7 has no failures before it and only a routine `apt update` after it. It was reviewed and looks unrelated.

**Likely, but not confirmed**

- `auid=1001` belongs to `deploy`. Check this in `/etc/passwd`.
- The password hashes were copied. The logs show a read, not a transfer.
- The key added to root belongs to the attacker. The file itself must be collected.

## Indicators

| Type | Value | Context |
|---|---|---|
| IP address | 203.0.113.50 | Source of the brute force and login |
| Account | sysupdate, UID 0 | Backdoor account |
| File | /root/.ssh/authorized_keys | Changed at 10:03:50 |

## Recommended response

1. Isolate lab-web01 and keep it running for evidence collection.
2. Save the auth and audit logs, process list, connections and `authorized_keys`.
3. Block 203.0.113.50 and search every other host for it.
4. Disable `deploy` and `sysupdate`, and reset all passwords stored on the host.
5. Rebuild from a clean image, because the attacker had root.

## Root cause

Password logins were open to outside addresses, `deploy` had a password that could be guessed, and its sudo rights allowed `find`, which can start a shell.

## Lessons

| Action | Why |
|---|---|
| Allow SSH keys only, through a VPN | Stops password guessing |
| Remove `find` and `vim` from sudo rights | Closes the route to root |
| Page an analyst on rule 40112 | It fired 78 seconds before the attacker had root |
| Alert when an agent disconnects | The last step targeted monitoring itself |

## Open questions

- Was the `deploy` password used on other systems?
- What happened on the host after 10:05:18, once the agent may have stopped?

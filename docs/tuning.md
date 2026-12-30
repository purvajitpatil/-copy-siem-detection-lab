# Tuning notes

Why the rules look the way they do, including what went wrong.

## A built-in rule hid an attack

The first version of rule 100110 (sudo shell escape) was a child of Wazuh rule 5402 only. Replaying the samples on a real manager showed that the first attack line raised **5403, "First time user executed sudo"**, at level 4. The custom rule stayed silent. An attacker using a freshly stolen account would have hit exactly this case.

**Fix:** make 100110 a child of both 5402 and 5403. The first test was also too loose, because it passed when any line alerted. Now every attack line must alert.

## A stronger built-in rule replaces the UID 0 alert

On its own, creating a UID 0 account raises rule 100141 at level 14. In the full intrusion scenario it raises Wazuh's **40501**, "Attacks followed by the addition of an user", at level 15 instead. Wazuh reports one rule per event, and that one ranks higher.

**Decision:** keep this behaviour, because the alert is more severe and the raw log still shows `UID=0`. The playbook lists both rules, and the scenario test expects 40501.

## auditd hides reverse shells in hex

auditd hex-encodes any argument that contains a space. `bash -i >& /dev/tcp/...` is therefore logged as `62617368...`, and a search for `/dev/tcp/` finds nothing. The Wazuh rule also looks for the hex form, and the Python parser decodes arguments before matching.

## Windows paths have doubled backslashes

Wazuh stores event channel paths with doubled backslashes. Path patterns use `\\+`, which matches one or more.

## Built-in rules were reused

Wazuh already detects SSH brute force (5763) and a login after repeated failures (40112). Rewriting them would create duplicate alerts, so the lab maps to them instead.

## Expected false positives

| Detection | Likely cause | How to handle it |
|---|---|---|
| SSH password spray | Shared jump host or NAT address | Exclude that address in the rule, and record why |
| Shadow file read | Backup agent | Add its full path to the exclusion list, never a whole folder |
| Cron or authorized_keys change | Ansible or an administrator | Match to a change ticket, then exclude the automation account |
| PowerShell encoded command | Management tools | Exclude by parent process and signer, not by the flag |
| LSASS access | Security products | Exclude the exact signed path |

## Known gaps

- Wazuh's `different_user` compares earlier failures with the current user. It does not count distinct users, so rule 100100 and the Sigma version can alert at different points.
- A slow spray, below the time window, is missed.
- The spray rule covers existing accounts. Wazuh handles unknown usernames separately, in rules 5710 and 5712.
- The reverse shell rule covers `/dev/tcp` only, not netcat, Python or other tools.
- Attackers can rename tools. The Windows rules match on file names, so checking `OriginalFileName` would be a good next step.
- If an attacker stops the agent, the last event may never arrive. Alert on agent disconnects too.

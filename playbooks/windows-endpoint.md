# Windows endpoint alert

**Rules:** 100200 encoded PowerShell, 100201 LSASS access, 100202 Office child process, 100203 shadow copies deleted, 100204 Run key, 100205 scheduled task

## Triage

1. Build the process tree from Sysmon event 1: parent, child, command line, user and hash.
2. Decode encoded PowerShell without running it:

   ```bash
   echo 'BASE64_TEXT' | base64 -d | iconv -f UTF-16LE -t UTF-8
   ```

3. Look up the file **hash** on VirusTotal. Do not upload the file, because it may hold private data.
4. Check whether the same hash, command or address appears on other hosts.

| Alert | Normal reasons | Escalate if |
|---|---|---|
| Encoded PowerShell | Management tools | It downloads content or the parent is Office or a browser |
| LSASS access | Security software | The program runs from Downloads, Temp or a user folder |
| Office child process | Rare add-ins | The child is a shell or script host, almost always |
| Shadow copies deleted | Backup maintenance | No ticket exists. Treat as ransomware and act now. |
| Run key or task | Per-user updaters | The file is unsigned or recently created |

## Contain

1. Isolate the host from the network. For deleted shadow copies, do this first and investigate after.
2. For LSASS access, reset the password of every account that was logged on, starting with administrators.
3. Collect the file, Sysmon log and registry or task entry before you remove anything.
4. For a malicious document, find everyone else who received it.

# SSH account compromise

**Rules:** 5763 brute force, 40112 login after failures, 100100 password spray
**ATT&CK:** T1110.001, T1110.003, T1078

## Triage

1. Did any login succeed from the same address? If yes, treat it as **P1**.

   ```bash
   sudo grep 'Accepted' /var/log/auth.log | grep 'SOURCE_IP'
   ```

2. Is the address internal, a known office or VPN, or unknown?
3. Were real accounts targeted, or only guesses such as `admin` and `test`?
4. After a success, look for sudo use, new accounts and new keys. See [Linux post-exploitation](linux-post-exploitation.md).

| What you see | Decision |
|---|---|
| Failures only, unknown address | True positive, no compromise. Block and close. |
| Failures then success, user confirms a mistyped password from a known address | Benign. Close with the confirmation noted. |
| Failures then success, unknown address or user denies it | Compromise. Escalate. |

## Contain

1. Isolate the host, or block the address at the firewall.
2. Lock the account with `sudo usermod -L USER`, and remove any keys you do not recognise. Locking the password does not stop key logins.
3. End its sessions with `sudo loginctl terminate-user USER`.

Collect logs and running processes **before** you restart or rebuild anything.

## Recover and prevent

Reset the password everywhere it was reused. Turn off password logins, require keys or MFA, and limit who can reach port 22.

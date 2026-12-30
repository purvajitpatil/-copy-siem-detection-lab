# Playbooks

| Playbook | Rules |
|---|---|
| [SSH account compromise](ssh-compromise.md) | 5763, 40112, 100100 |
| [Linux post-exploitation](linux-post-exploitation.md) | 100110 to 100141, 40501 |
| [Windows endpoint alert](windows-endpoint.md) | 100200 to 100205 |

## Priority

| Priority | When | Target to start triage (lab goal) |
|---|---|---|
| P1 | Critical alert, or a high alert with signs of success on the same host | 15 minutes |
| P2 | Single high alert | 1 hour |
| P3 | Medium alert | 4 hours |

## For every alert

1. Read the raw log, not only the alert title.
2. Ask who, what, where and when. Then check what the same user, host and address did in the hour before and after.
3. Decide: true positive, benign true positive (real but allowed) or false positive.
4. Write down the evidence and the reason, even when you close it.
5. Escalate as soon as there are signs of success. Do not wait for full proof.

# Lab setup

## What you need

| Machine | Suggested size | Purpose |
|---|---|---|
| Host with Docker | 8 GB RAM free, 50 GB disk | Wazuh manager, indexer and dashboard |
| Ubuntu VM | 2 GB RAM | Linux target |
| Windows 10 or 11 VM (optional) | 4 GB RAM | Windows target |

With 8 GB of RAM in total, run Wazuh and the Ubuntu VM only. Put the VMs on a host-only or internal network.

## 1. Start Wazuh

```bash
sudo sysctl -w vm.max_map_count=262144
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.12
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Open `https://localhost`. The default login is in Wazuh's `docker-compose.yml`. Change it by following the Wazuh documentation, and never expose the lab to the internet.

## 2. Add the custom rules

From the folder of this repo:

```bash
MANAGER=$(docker ps --filter ancestor=wazuh/wazuh-manager:4.14.12 --format '{{.Names}}')
docker cp wazuh/siem_lab_rules.xml "$MANAGER":/var/ossec/etc/rules/
docker exec "$MANAGER" chown wazuh:wazuh /var/ossec/etc/rules/siem_lab_rules.xml
docker exec "$MANAGER" /var/ossec/bin/wazuh-analysisd -t
docker exec "$MANAGER" /var/ossec/bin/wazuh-control restart
```

The `-t` command checks the rules. Restart only if it reports no rule errors.

## 3. Connect the Linux VM

1. In the dashboard, choose **Deploy new agent** and run the command it gives you on the VM.
2. Turn on auditd with the lab rules:

   ```bash
   sudo apt install -y auditd rsyslog
   sudo cp wazuh/agent/lab.rules /etc/audit/rules.d/
   sudo augenrules --load
   sudo auditctl -l
   ```

3. Merge [`linux-localfile.xml`](../wazuh/agent/linux-localfile.xml) into `/var/ossec/etc/ossec.conf`, then run `sudo systemctl restart wazuh-agent`.

If loading fails because a watched folder does not exist, create the folder or remove that line.

## 4. Connect the Windows VM (optional)

1. Deploy the agent from the dashboard.
2. Download [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) and run `Sysmon64.exe -accepteula -i sysmon-lab.xml` as administrator, using [`sysmon-lab.xml`](../wazuh/agent/sysmon-lab.xml).
3. Merge [`windows-localfile.xml`](../wazuh/agent/windows-localfile.xml) into `ossec.conf` and restart the Wazuh service.

## 5. Test it

Take a VM snapshot, then follow [`simulate/README.md`](../simulate/README.md). In the dashboard, filter on `rule.groups: siem_lab`. Record what happened in [`lab-results.md`](lab-results.md).

## If an alert does not appear

1. Is the raw event on the VM? Check `sudo ausearch -k lab_exec -ts recent` or `/var/log/auth.log`.
2. Is the agent active in the dashboard?
3. Does the rule match? Paste the raw line into `/var/ossec/bin/wazuh-logtest` on the manager.

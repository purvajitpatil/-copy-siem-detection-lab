#!/usr/bin/env bash
# Creates harmless activity that should trigger the Linux rules.
# Run ONLY on a lab VM that you own, after taking a snapshot.
#   sudo -v && LAB_VM=yes ./linux_lab_sim.sh
# Nothing leaves the machine: the /dev/tcp test points at a closed loopback port.
set -u

if [ "${LAB_VM:-}" != "yes" ]; then
  echo "Stopped. Run this on a disposable lab VM with LAB_VM=yes set." >&2
  exit 1
fi
if [ "$(id -u)" -eq 0 ]; then
  echo "Run as a normal user with sudo rights, not as root." >&2
  exit 1
fi

cleanup() {
  sudo rm -f /etc/cron.d/siem-lab-test
  sudo userdel labtemp 2>/dev/null
}
trap cleanup EXIT

step() { printf '\n[%s] %s\n' "$(date '+%H:%M:%S')" "$1"; sleep 2; }

step "Sudo shell escape (rule 100110)"
sudo /usr/bin/find /etc/hostname -exec /bin/sh -c 'id' ';'

step "Unexpected read of /etc/shadow (rule 100120)"
sudo /usr/bin/head -c 0 /etc/shadow

step "Cron file written (rule 100121)"
echo '# siem lab test, no job here' | sudo tee /etc/cron.d/siem-lab-test >/dev/null

step "Bash /dev/tcp to a closed local port (rule 100130)"
bash -c 'echo lab test > /dev/tcp/127.0.0.1/9' 2>/dev/null || true

step "User added to the sudo group, then removed (rule 100140)"
sudo useradd --no-create-home --shell /usr/sbin/nologin labtemp
sudo usermod -aG sudo labtemp

step "Done. Test files are being removed. Check the Wazuh dashboard."

# Creating test activity

Use only virtual machines that you own. Take a snapshot first and keep them on a host-only or internal network.

**Linux:** [`linux_lab_sim.sh`](linux_lab_sim.sh) triggers five rules with harmless commands and removes what it created.

```bash
sudo -v && LAB_VM=yes ./linux_lab_sim.sh
```

**SSH rules:** from a second VM, type a wrong password several times. `sshd` closes a connection after a few failures, so reconnect until you have at least eight inside two minutes. Then log in correctly to test rule 40112.

```bash
ssh labuser@LAB_VM_IP
```

**Windows:** these are safe to run in a lab VM.

```powershell
# Rule 100200: the encoded text is only Write-Host 'lab test'
powershell.exe -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACcAbABhAGIAIAB0AGUAcwB0ACcA

# Rule 100205: creates a task that points to a file that does not exist, then deletes it
schtasks.exe /create /tn SiemLabTest /tr C:\Users\Public\labtest.exe /sc once /st 23:59 /f
schtasks.exe /delete /tn SiemLabTest /f

# Rule 100204: adds a Run value that points to a file that does not exist, then deletes it
reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SiemLabTest /d C:\Users\Public\labtest.exe /f
reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SiemLabTest /f
```

For wider coverage, use [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team). Read each test before you run it.

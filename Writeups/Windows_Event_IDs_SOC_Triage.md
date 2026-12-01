# 🪟 Windows Event IDs for SOC Triage

### *A Practical Reference for Investigating Windows Hosts*

<p align="center">
<img src="https://img.shields.io/badge/Category-Incident%20Response-blue?style=for-the-badge">
<img src="https://img.shields.io/badge/Logs-Windows%20Event%20Log-success?style=for-the-badge">
<img src="https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red?style=for-the-badge">
</p>

---

## 📖 Overview

When an alert fires on a Windows host, the Security, System, and PowerShell logs usually hold the story. Knowing which Event IDs to pull first saves a lot of time during triage.

These notes group the most useful IDs by **investigation stage**, with what each one tells you and what to watch out for.

---

## 🔐 Authentication

| Event ID | Meaning | Look for |
| :-: | --- | --- |
| **4624** | Successful logon | Logon Type, source IP, unusual hours |
| **4625** | Failed logon | Bursts from one IP (brute force) or one password across many users (spraying) |
| **4648** | Logon with explicit credentials | `runas` or lateral movement with stolen creds |
| **4672** | Special privileges assigned | Admin-level logons — who and when |
| **4771** | Kerberos pre-auth failed | Password spraying against domain accounts |
| **4769** | Kerberos service ticket requested | RC4 encryption (`0x17`) on service accounts → Kerberoasting |

### Logon Types worth memorising

| Type | Meaning | Why it matters |
| :-: | --- | --- |
| 2 | Interactive (keyboard) | Someone physically or via console |
| 3 | Network | SMB, mapped drives — common in lateral movement |
| 4 | Batch | Scheduled tasks |
| 5 | Service | Service accounts starting |
| 7 | Unlock | Workstation unlock |
| 10 | RemoteInteractive | RDP sessions |

---

## ⚙️ Execution

| Event ID | Log | Meaning |
| :-: | --- | --- |
| **4688** | Security | New process created (enable command-line auditing to get arguments) |
| **4104** | PowerShell/Operational | Script block logging — captures deobfuscated script content |
| **4103** | PowerShell/Operational | Module logging — pipeline execution details |

> Script block logging (4104) is one of the best sources for catching encoded or obfuscated PowerShell, because Windows logs the script **after** it's decoded.

---

## 🔁 Persistence

| Event ID | Log | Meaning |
| :-: | --- | --- |
| **4698** | Security | Scheduled task created |
| **4702** | Security | Scheduled task updated |
| **7045** | System | New service installed |
| **4720** | Security | User account created |
| **4732** | Security | Member added to a security-enabled local group (e.g. Administrators) |

A new local admin account (**4720 → 4732**) created outside a change window should always be escalated.

---

## 🧹 Defence Evasion

| Event ID | Log | Meaning |
| :-: | --- | --- |
| **1102** | Security | Security audit log cleared |
| **104** | System | System log cleared |
| **4719** | Security | Audit policy changed |

Log clearing is rarely legitimate on production hosts — treat **1102** as high severity and pull everything you can from before the clear (forwarded SIEM copies, Sysmon, EDR).

---

## 🧭 Triage Workflow

1. **Scope the account** — 4624/4625 for the user in question: where did they log in from, with which Logon Type?
2. **Check privilege** — any 4672 for that session? Any 4732 group changes?
3. **Follow execution** — 4688 and 4104 around the logon time.
4. **Look for persistence** — 4698, 7045, 4720 after the suspicious activity.
5. **Check for cover-up** — 1102 / 104 anywhere in the window.
6. **Build the timeline** and map each step to ATT&CK.

---

## 🛠️ Pulling Events Quickly (PowerShell)

```powershell
# Failed logons in the last 24 hours, grouped by source IP
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-1)} |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -eq 'IpAddress' | Select-Object -ExpandProperty '#text' } |
  Group-Object | Sort-Object Count -Descending

# New services installed
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} | Select-Object TimeCreated, Message
```

---

## 🎯 MITRE ATT&CK Mapping

| Activity | Event IDs | Technique |
| --- | --- | --- |
| Brute force / spraying | 4625, 4771 | T1110 |
| Kerberoasting | 4769 | T1558.003 |
| PowerShell execution | 4104 | T1059.001 |
| Scheduled task | 4698 | T1053.005 |
| New service | 7045 | T1543.003 |
| Local account creation | 4720 | T1136.001 |
| Log clearing | 1102, 104 | T1070.001 |

---

## 💡 Key Takeaways

* Logon Type turns a generic 4624 into a meaningful clue (RDP vs SMB vs console).
* Enable command-line auditing for 4688 and PowerShell script block logging — defaults miss a lot.
* Persistence events right after a suspicious logon are what turn an alert into an incident.
* A cleared log is evidence in itself.

---

<p align="center"><b>🚀 Learn • Practice • Document • Improve</b></p>

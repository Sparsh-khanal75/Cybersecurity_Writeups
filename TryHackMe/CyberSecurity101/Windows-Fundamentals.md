# TryHackMe – Cyber Security 101: Windows Fundamentals

Notes from the **Windows and AD Fundamentals** module of the Cyber Security 101 path. They cover the theory questions: what each answer means and why it matters for security work.

---

## Windows Fundamentals 1

| Task | Question | Answer | Why it matters |
|---|---|---|---|
| 3 – The Desktop (GUI) | Which selection hides/disables the Search box? | `Hidden` | Taskbar right-click → Search → Hidden |
| 3 – The Desktop (GUI) | Which selection hides/disables the Task View button? | `Show Task View button` | Unticking it removes the button |
| 3 – The Desktop (GUI) | Besides Clock and Network, what other icon is in the Notification Area? | `Action Center` | Central place for system and security alerts |
| 4 – The File System | What is the meaning of NTFS? | `New Technology File System` | Journaling FS with permissions, compression, EFS encryption and Alternate Data Streams (ADS). Malware uses ADS to hide data |
| 5 – Windows\System32 | System variable for the Windows folder? | `%windir%` | Windows may not be on `C:`, so scripts and attackers use `%windir%`. System32 holds critical OS binaries (and many LOLBins) |
| 6 – User Accounts | Built-in account for guest access? | `Guest` | Disabled by default; an enabled Guest account is a red flag |
| 7 – UAC | What does UAC mean? | `User Account Control` | Admins run with a standard token until elevation is approved. Doesn't apply to the built-in Administrator by default |
| 9 – Task Manager | Keyboard shortcut to open Task Manager? | `Ctrl+Shift+Esc` | First stop for checking running processes and resource use |

### Still to do (needs the lab VM)
- Task 6 – name of the other user account, its groups, and its account description (`lusrmgr.msc`)
- Task 8 – last setting in Control Panel (Small icons view)

---

## Windows Fundamentals 2

| Task | Question | Answer | Why it matters |
|---|---|---|---|
| 6 – Resource Monitor | Command to open Resource Monitor? | `resmon.exe` | Per-process CPU, disk, network and memory. Handy for spotting suspicious network connections |
| 8 – Registry Editor | Command to open the Registry Editor? | `regedt32.exe` | `regedit.exe` also works. The registry holds persistence locations (Run keys, services), so it's key for DFIR |

### Still to do (needs the lab VM)
- Task 2 – service with "Systems Internals" as manufacturer; who the Windows license is registered to
- Task 4 – when the scheduled task runs; the hidden shared folder
- Task 5 – System Name; value of `ComSpec`

---

## Key takeaways
- Know the quick-launch commands (`msconfig`, `lusrmgr.msc`, `compmgmt.msc`, `msinfo32`, `resmon`, `regedit`). They're faster than the GUI and show up in attacker activity too.
- NTFS ADS, the registry, scheduled tasks and services are common **persistence and hiding** spots, so they're worth checking in any Windows investigation.

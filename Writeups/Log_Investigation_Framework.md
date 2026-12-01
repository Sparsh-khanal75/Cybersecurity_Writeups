# 📜 Investigating Web Server Logs — A SOC Analyst's Framework

### *Notes from TryHackMe SOC Level 2 — Working with Logs*

<p align="center">
<img src="https://img.shields.io/badge/TryHackMe-SOC%20Level%202-red?style=for-the-badge&logo=tryhackme">
<img src="https://img.shields.io/badge/Category-Log%20Analysis-blue?style=for-the-badge">
<img src="https://img.shields.io/badge/Focus-Web%20Logs-success?style=for-the-badge">
</p>

---

## 📖 Overview

Logs are the primary evidence a SOC analyst works with. A single web server can write thousands of lines a minute, so the skill isn't reading logs — it's knowing **what question you're asking** before you start searching.

These notes cover how web access logs are structured, the six questions that drive any log investigation, and the command-line techniques I use to answer them quickly.

> The log lines below are illustrative examples written for these notes, not data from a real environment.

---

## 🧱 Anatomy of an Access Log Line

Nginx and Apache both default to the **Combined Log Format**:

```
203.0.113.45 - - [01/Dec/2026:08:14:22 +0000] "GET /login.php?user=admin' OR '1'='1 HTTP/1.1" 200 1543 "-" "sqlmap/1.7.2#stable"
```

| Field | Value | Why it matters |
| --- | --- | --- |
| Client IP | `203.0.113.45` | Who made the request (may be a proxy/CDN — check `X-Forwarded-For`) |
| Timestamp | `01/Dec/2026:08:14:22 +0000` | Builds the timeline; always note the timezone |
| Request | `GET /login.php?user=...` | Method + path + query string — where payloads appear |
| Status | `200` | Did it succeed? A `200` on an attack payload is a red flag |
| Size | `1543` | Unusually large responses can indicate data exfiltration |
| Referer | `-` | Where the request came from; empty for scripted tools |
| User-Agent | `sqlmap/1.7.2` | Often reveals automated tooling outright |

---

## 🧠 The Six Investigative Questions

Every log investigation should answer these, in roughly this order:

| # | Question | What to look for |
| :-: | --- | --- |
| 1️⃣ | **Who?** | Source IPs, usernames, user-agents |
| 2️⃣ | **What?** | Requested resources, payloads, actions taken |
| 3️⃣ | **When?** | First seen, last seen, burst patterns |
| 4️⃣ | **Where?** | Which host, service, endpoint was targeted |
| 5️⃣ | **Why?** | Attacker objective — recon, credential access, exfiltration |
| 6️⃣ | **How?** | Technique and tooling — map to MITRE ATT&CK |

Answering *who* and *when* first scopes the problem; *why* and *how* turn raw events into an incident narrative.

---

## 🔍 Answering Them from the Command Line

### Who — top talkers

```bash
awk '{print $1}' access.log | sort | uniq -c | sort -rn | head
```

A single IP with thousands of requests in minutes usually means scanning or brute force.

### Who — suspicious user-agents

```bash
awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -rn
```

Watch for `sqlmap`, `Nikto`, `gobuster`, `curl`, `python-requests`, or empty user-agents.

### What — attack payloads in requests

```bash
grep -Ei "union.*select|or '1'='1|<script|\.\./|/etc/passwd|cmd=" access.log
```

### What — failed vs successful responses

```bash
awk '{print $9}' access.log | sort | uniq -c | sort -rn
```

A wall of `404`s followed by a `200` is classic directory brute-forcing that found something.

### When — build the timeline for one IP

```bash
grep "203.0.113.45" access.log | awk '{print $4, $7, $9}' | head -20
grep "203.0.113.45" access.log | awk '{print $4}' | sed -n '1p;$p'   # first & last seen
```

---

## 🧩 Putting It Together — Example Narrative

| Question | Finding |
| --- | --- |
| Who | `203.0.113.45`, user-agent `gobuster` then `sqlmap` |
| What | ~4,000 `404`s on random paths, then SQLi payloads against `/login.php` |
| When | 08:02 – 08:19 UTC, a 17-minute window |
| Where | Public web server, login endpoint |
| Why | Credential access / authentication bypass |
| How | Directory enumeration → SQL injection (T1595.003, T1190) |

The status codes tell you whether to escalate: SQLi payloads returning `200` with response sizes that differ from normal login failures suggest the injection may have worked.

---

## 🎯 MITRE ATT&CK Mapping

| Technique | ID |
| --- | --- |
| Active Scanning: Wordlist Scanning | T1595.003 |
| Exploit Public-Facing Application | T1190 |
| Brute Force | T1110 |

---

## 💡 Key Takeaways

* Decide which question you're answering **before** you grep.
* Status code + response size together tell you whether an attack succeeded.
* User-agents are easy to spoof, but lazy attackers often don't bother.
* Always confirm the real client IP when a load balancer or CDN sits in front.
* Turn findings into a timeline — that's what an incident report needs.

---

<p align="center"><b>🚀 Learn • Practice • Document • Improve</b></p>

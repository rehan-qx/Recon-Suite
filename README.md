# N1xR00t Recon Suite
**Author:** Muhammad Rehan Afzal [N1xR00t] | **Team:** CyberOps

> ⚠️ **Authorized testing only.** Only use on systems you own or have written permission to test. Unauthorized use is illegal.

---

## What It Does

An all-in-one Python automation script that runs a full recon and vulnerability pipeline against a target domain — and **auto-installs any missing tools** before running each module.

---

## Tools Covered

| Module | Tools |
|--------|-------|
| Passive Recon | Subfinder, Amass, crt.sh |
| Port Scanning | Nmap, Masscan |
| OSINT Intel | Shodan CLI, Censys, Project Sonar |
| Live Hosts | Httpx |
| Directory Brute | Dirsearch, Gobuster + SecLists auto-download |
| Screenshots | EyeWitness |
| S3 Buckets | Lazys3, Bucket Stream, AWS CLI, GrayhatWarfare |
| Web Scanning | OWASP ZAP (Docker fallback supported) |
| Vuln Scan | Nuclei (auto template update) |

---

## Requirements

- Python 3.8+
- Linux (Kali / Ubuntu / Arch / Fedora) or macOS
- `sudo` access (needed for Masscan and some installs)

---

## Installation

```bash
git clone https://github.com/rehan-qx/Recon-Suite
cd Recon-Suite
pip3 install -r requirements.txt   # optional helpers
```

---

## Usage

**Interactive mode:**
```bash
python3 Recon_Suite.py
```

**With flags:**
```bash
python3 Recon_Suite.py -t target.com
python3 Recon_Suite.py -t target.com -k YOUR_SHODAN_API_KEY
python3 Recon_Suite.py -t target.com -m 11    # run specific module
python3 Recon_Suite.py --install-all           # pre-install everything
```

| Flag | Description |
|------|-------------|
| `-t` | Target domain |
| `-k` | Shodan API key |
| `-m` | Run module number directly (1–12) |
| `--install-all` | Install all tools and exit |

---

## Auto-Installer

Every module runs a **pre-flight check** before executing. If a tool is missing, it auto-installs using the best available method:

```
⚙  Auto-installing: subfinder
  Priority: Go install → pip3 → apt/pacman/yum → snap → gem → git clone
✓ subfinder installed successfully
```

Wordlists are also auto-downloaded if SecLists is not found on the system.

---

## Output Structure

Each scan creates a timestamped folder:

```
recon_example_com_20250310_143022/
├── passive/        # subdomains, amass, crt.sh, osint links
├── ports/          # nmap, masscan results
├── dirs/           # dirsearch / gobuster output per URL
├── screenshots/    # eyewitness report
├── s3/             # bucket findings, grayhatwarfare link
├── vuln/           # nuclei results, zap report
├── live.txt        # all live HTTP/S hosts
├── config.json     # scan metadata
└── SUMMARY_REPORT.txt
```

---

## Menu Options

```
1.  Passive Recon      (Subfinder + Amass + crt.sh)
2.  Port Scan          (Nmap + Masscan)
3.  Passive OSINT      (Shodan / Censys / Project Sonar)
4.  Live Hosts         (Httpx)
5.  Directory Brute    (Dirsearch / Gobuster)
6.  Screenshots        (EyeWitness)
7.  S3 Buckets         (Lazys3 + BucketStream + AWS CLI)
8.  OWASP ZAP Scan
9.  Nuclei Vuln Scan   (Critical / High / Medium)
10. Summary Report
11. ★ Full Auto        (All modules in sequence)
12. ⚙  Install All Tools
0.  Exit
```

---

## Legal

This tool is intended for **bug bounty hunting and authorized penetration testing only.** The author takes no responsibility for misuse.


---

### 📢 Stay Updated
Join our WhatsApp channel for daily cyber updates, vulnerability write-ups, and security news!

👉 **[Join Our WhatsApp Channel](https://whatsapp.com/channel/0029Vb5n1UC7oQhYnrlUBD26)**

---
*Maintained by **Muhammad Rehan Afzal** | Founder, TeamCyberOps*

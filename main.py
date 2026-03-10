#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║        TEAM CYBEROPS - Advanced Recon & Vuln Suite       ║
║        Author: Muhammad Rehan Afzal [N1xR00t]            ║ 
╚══════════════════════════════════════════════════════════╝

WARNING: Only use on systems you own or have written
         permission to test. Unauthorized scanning is illegal.
"""

import subprocess
import os
import sys
import json
import time
import shutil
import argparse
from datetime import datetime

# ─────────────────────────────────────────────
#  COLORS
# ─────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"

def banner():
    print(f"""
{C.CYAN}{C.BOLD}
 ███╗   ██╗ ██╗██╗  ██╗██████╗  ██████╗  ██████╗ ████████╗
 ████╗  ██║███║╚██╗██╔╝██╔══██╗██╔═══██╗██╔═══██╗╚══██╔══╝
 ██╔██╗ ██║╚██║ ╚███╔╝ ██████╔╝██║   ██║██║   ██║   ██║   
 ██║╚██╗██║ ██║ ██╔██╗ ██╔══██╗██║   ██║██║   ██║   ██║   
 ██║ ╚████║ ██║██╔╝ ██╗██║  ██║╚██████╔╝╚██████╔╝   ██║   
 ╚═╝  ╚═══╝ ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝    ╚═╝   
{C.RESET}
{C.YELLOW}         Advanced Recon & Vuln Suite — N1xR00t{C.RESET}
{C.RED}  ⚠  Authorized testing ONLY. Illegal use is your responsibility.{C.RESET}
""")

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def info(msg):  print(f"{C.GREEN}[*]{C.RESET} {msg}")
def warn(msg):  print(f"{C.YELLOW}[!]{C.RESET} {msg}")
def error(msg): print(f"{C.RED}[-]{C.RESET} {msg}")
def ok(msg):    print(f"{C.CYAN}[+]{C.RESET} {msg}")

def run(cmd, silent=False):
    """Run shell command with real-time output."""
    try:
        proc = subprocess.Popen(
            cmd, shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True
        )
        output_lines = []
        for line in proc.stdout:
            if not silent:
                print(line, end='')
            output_lines.append(line)
        proc.wait()
        return "".join(output_lines)
    except Exception as e:
        error(f"Execution Error: {e}")
        return ""

def tool_exists(tool):
    return shutil.which(tool) is not None

def is_root():
    return os.geteuid() == 0

def detect_os():
    """Detect Linux distro for apt/yum/pacman selection."""
    try:
        with open("/etc/os-release") as f:
            content = f.read().lower()
        if "kali" in content or "debian" in content or "ubuntu" in content:
            return "debian"
        elif "arch" in content or "manjaro" in content:
            return "arch"
        elif "fedora" in content or "centos" in content or "rhel" in content:
            return "rpm"
        elif "darwin" in content:
            return "mac"
    except Exception:
        pass
    plat = sys.platform
    if plat == "darwin":
        return "mac"
    return "debian"  # default fallback

OS_TYPE = detect_os()

# ─────────────────────────────────────────────
#  AUTO-INSTALLER ENGINE
#  Each entry: binary_name → install recipe
# ─────────────────────────────────────────────
TOOL_INSTALL_MAP = {
    # ── Go-based (ProjectDiscovery) ──
    "subfinder": {
        "go":  "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "apt": None,  # no apt package — use go
        "post": "cp ~/go/bin/subfinder /usr/local/bin/ 2>/dev/null || true",
    },
    "httpx": {
        "go":  "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "apt": None,
        "post": "cp ~/go/bin/httpx /usr/local/bin/ 2>/dev/null || true",
    },
    "nuclei": {
        "go":  "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "apt": None,
        "post": "cp ~/go/bin/nuclei /usr/local/bin/ 2>/dev/null || true",
    },
    # ── System packages ──
    "nmap": {
        "debian": "apt-get install -y nmap",
        "arch":   "pacman -S --noconfirm nmap",
        "rpm":    "yum install -y nmap",
        "mac":    "brew install nmap",
    },
    "masscan": {
        "debian": "apt-get install -y masscan",
        "arch":   "pacman -S --noconfirm masscan",
        "rpm":    "yum install -y masscan",
        "mac":    "brew install masscan",
    },
    "amass": {
        "go":  "go install -v github.com/owasp-amass/amass/v4/...@master",
        "debian": "apt-get install -y amass",
        "arch":   "pacman -S --noconfirm amass",
        "post": "cp ~/go/bin/amass /usr/local/bin/ 2>/dev/null || true",
    },
    "gobuster": {
        "go":  "go install github.com/OJ/gobuster/v3@latest",
        "debian": "apt-get install -y gobuster",
        "post": "cp ~/go/bin/gobuster /usr/local/bin/ 2>/dev/null || true",
    },
    "dirsearch": {
        "pip":  "pip3 install dirsearch",
        "git":  "git clone https://github.com/maurosoria/dirsearch.git /opt/dirsearch && "
                "pip3 install -r /opt/dirsearch/requirements.txt && "
                "ln -sf /opt/dirsearch/dirsearch.py /usr/local/bin/dirsearch",
    },
    "eyewitness": {
        "git":  "git clone https://github.com/FortyNorthSecurity/EyeWitness.git /opt/EyeWitness && "
                "cd /opt/EyeWitness/Python && pip3 install -r requirements.txt && "
                "ln -sf /opt/EyeWitness/Python/EyeWitness.py /usr/local/bin/eyewitness",
        "debian": "apt-get install -y eyewitness",
    },
    "shodan": {
        "pip": "pip3 install shodan",
    },
    "aws": {
        "pip": "pip3 install awscli",
        "debian": "apt-get install -y awscli",
    },
    "zaproxy": {
        "snap":   "snap install zaproxy --classic",
        "debian": "apt-get install -y zaproxy",
    },
    "lazys3": {
        "gem": "gem install lazys3",
        "git": "git clone https://github.com/nahamsec/lazys3.git /opt/lazys3 && "
               "echo '#!/bin/bash\nruby /opt/lazys3/lazys3.rb \"$@\"' > /usr/local/bin/lazys3 && "
               "chmod +x /usr/local/bin/lazys3",
    },
    "bucket-stream": {
        "pip": "pip3 install bucket-stream",
        "git": "git clone https://github.com/eth0izzle/bucket-stream.git /opt/bucket-stream && "
               "pip3 install -r /opt/bucket-stream/requirements.txt && "
               "ln -sf /opt/bucket-stream/bucket-stream.py /usr/local/bin/bucket-stream",
    },
    "go": {
        "debian": (
            "wget -q https://go.dev/dl/go1.22.3.linux-amd64.tar.gz -O /tmp/go.tar.gz && "
            "rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tar.gz && "
            "echo 'export PATH=$PATH:/usr/local/go/bin:~/go/bin' >> ~/.bashrc && "
            "export PATH=$PATH:/usr/local/go/bin"
        ),
        "mac":    "brew install go",
        "arch":   "pacman -S --noconfirm go",
    },
    "git": {
        "debian": "apt-get install -y git",
        "arch":   "pacman -S --noconfirm git",
        "rpm":    "yum install -y git",
        "mac":    "brew install git",
    },
    "pip3": {
        "debian": "apt-get install -y python3-pip",
        "arch":   "pacman -S --noconfirm python-pip",
        "rpm":    "yum install -y python3-pip",
        "mac":    "brew install python3",
    },
}

def _run_install_cmd(cmd, tool_name):
    """Run an install command, print progress."""
    print(f"  {C.YELLOW}$ {cmd[:90]}{'...' if len(cmd)>90 else ''}{C.RESET}")
    result = subprocess.run(cmd, shell=True, capture_output=False, text=True)
    return result.returncode == 0

def ensure_go():
    """Make sure Go is in PATH after install."""
    go_paths = ["/usr/local/go/bin", os.path.expanduser("~/go/bin")]
    for p in go_paths:
        if p not in os.environ.get("PATH", "") and os.path.isdir(p):
            os.environ["PATH"] = os.environ["PATH"] + ":" + p

def auto_install(tool_name):
    """
    Auto-install a tool using the best available method.
    Returns True if tool is available after install attempt.
    """
    if tool_exists(tool_name):
        return True  # already installed

    recipe = TOOL_INSTALL_MAP.get(tool_name)
    if not recipe:
        warn(f"No install recipe for '{tool_name}' — please install manually.")
        return False

    print(f"\n{C.BOLD}{C.YELLOW}  ⚙  Auto-installing: {tool_name}{C.RESET}")

    # Determine sudo prefix
    sudo = "" if is_root() else "sudo "
    success = False

    # Priority order: go > pip > apt/pacman/yum > snap > gem > git
    if "go" in recipe and tool_exists("go"):
        ensure_go()
        success = _run_install_cmd(recipe["go"], tool_name)
        if "post" in recipe:
            _run_install_cmd(sudo + recipe["post"], tool_name)

    elif "go" in recipe and not tool_exists("go"):
        warn(f"'{tool_name}' needs Go — installing Go first...")
        auto_install("go")
        ensure_go()
        if tool_exists("go"):
            success = _run_install_cmd(recipe["go"], tool_name)
            if "post" in recipe:
                _run_install_cmd(sudo + recipe["post"], tool_name)

    if not success and "pip" in recipe:
        success = _run_install_cmd(f"pip3 install --upgrade {recipe['pip'].replace('pip3 install ', '')}", tool_name)

    if not success and OS_TYPE in recipe:
        cmd = sudo + recipe[OS_TYPE] if OS_TYPE in ("debian","arch","rpm") else recipe[OS_TYPE]
        success = _run_install_cmd(cmd, tool_name)

    if not success and "snap" in recipe:
        success = _run_install_cmd(sudo + recipe["snap"], tool_name)

    if not success and "gem" in recipe:
        success = _run_install_cmd(sudo + recipe["gem"], tool_name)

    if not success and "git" in recipe:
        if not tool_exists("git"):
            auto_install("git")
        success = _run_install_cmd(sudo + recipe["git"], tool_name)

    # Refresh PATH
    ensure_go()

    if tool_exists(tool_name):
        ok(f"{tool_name} installed successfully ✓")
        return True
    else:
        error(f"Failed to auto-install '{tool_name}'. Install manually.")
        return False

def ensure_tool(tool_name):
    """
    Check if tool exists; if not, auto-install.
    Returns True if tool is ready to use.
    """
    if tool_exists(tool_name):
        return True
    warn(f"'{tool_name}' not found on system.")
    return auto_install(tool_name)

def ensure_tools_batch(tools: list):
    """
    Check & install a list of tools before a module runs.
    Shows a pre-flight status table.
    """
    section(f"PRE-FLIGHT CHECK — {', '.join(tools)}")
    results = {}
    for t in tools:
        status = tool_exists(t)
        tag = f"{C.GREEN}✓ installed{C.RESET}" if status else f"{C.YELLOW}✗ missing  {C.RESET}"
        print(f"  {tag}  {t}")
        results[t] = status

    missing = [t for t, ok_ in results.items() if not ok_]
    if missing:
        print(f"\n{C.BOLD}  Installing {len(missing)} missing tool(s)...{C.RESET}")
        for t in missing:
            auto_install(t)
        # Re-check
        still_missing = [t for t in missing if not tool_exists(t)]
        if still_missing:
            warn(f"Could not install: {', '.join(still_missing)} — those steps will be skipped.")
            return False
    ok("All tools ready.")
    return True

def check_tools(tools):
    return ensure_tools_batch(tools)

def file_has_content(path):
    return os.path.exists(path) and os.path.getsize(path) > 0

def count_lines(path):
    if not file_has_content(path):
        return 0
    with open(path) as f:
        return sum(1 for _ in f)

def section(title):
    print(f"\n{C.BOLD}{C.BLUE}{'─'*55}")
    print(f"  {title}")
    print(f"{'─'*55}{C.RESET}")

# ─────────────────────────────────────────────
#  SETUP OUTPUT DIR
# ─────────────────────────────────────────────
def setup_output(target):
    ts  = datetime.now().strftime("%Y%m%d_%H%M%S")
    out = f"recon_{target.replace('.','_')}_{ts}"
    os.makedirs(out, exist_ok=True)
    # sub-folders
    for sub in ["ports", "dirs", "screenshots", "s3", "vuln", "passive"]:
        os.makedirs(f"{out}/{sub}", exist_ok=True)
    ok(f"Output directory: {C.CYAN}{out}{C.RESET}")
    return out

# ─────────────────────────────────────────────
#  MODULE 1 — PASSIVE RECON
# ─────────────────────────────────────────────
def passive_recon(target, out):
    section("MODULE 1 — Passive Recon (Subdomains, Certs, OSINT)")
    ensure_tools_batch(["subfinder", "amass"])

    subs_file = f"{out}/passive/subdomains.txt"

    # Subfinder
    if tool_exists("subfinder"):
        info("Running Subfinder...")
        run(f"subfinder -d {target} -silent -o {out}/passive/subfinder.txt")
    else:
        warn("subfinder unavailable — skipping")

    # Amass (passive)
    if tool_exists("amass"):
        info("Running Amass (passive)...")
        run(f"amass enum -passive -d {target} -o {out}/passive/amass.txt")
    else:
        warn("amass unavailable — skipping")

    # Merge & deduplicate
    info("Merging & deduplicating subdomains...")
    run(f"cat {out}/passive/subfinder.txt {out}/passive/amass.txt 2>/dev/null | sort -u > {subs_file}")
    count = count_lines(subs_file)
    ok(f"Total unique subdomains found: {C.YELLOW}{count}{C.RESET}")

    # Certificate transparency (curl crt.sh)
    info("Querying crt.sh for certificate transparency logs...")
    crt_cmd = (
        f"curl -s 'https://crt.sh/?q=%25.{target}&output=json' 2>/dev/null"
        f" | python3 -c \""
        f"import sys,json; data=json.load(sys.stdin);"
        f" [print(e['name_value']) for e in data]\""
        f" | sed 's/\\*\\.//g' | sort -u >> {subs_file}"
    )
    run(crt_cmd, silent=True)
    run(f"sort -u {subs_file} -o {subs_file}", silent=True)
    ok(f"Subdomains after crt.sh merge: {count_lines(subs_file)}")

    return subs_file

# ─────────────────────────────────────────────
#  MODULE 2 — PORT SCANNING
# ─────────────────────────────────────────────
def port_scan(target, out):
    section("MODULE 2 — Port Scanning (Nmap + Masscan)")
    ensure_tools_batch(["nmap", "masscan"])

    # ── Masscan — fast sweep
    if tool_exists("masscan"):
        info("Running Masscan — fast all-port sweep (requires root)...")
        masscan_out = f"{out}/ports/masscan.txt"
        run(f"sudo masscan {target} -p1-65535 --rate=1000 -oG {masscan_out}")
        ok(f"Masscan output → {masscan_out}")
    else:
        warn("masscan not found — skipping fast sweep")

    # ── Nmap — detailed service scan
    if tool_exists("nmap"):
        info("Running Nmap — service & version detection...")
        nmap_out = f"{out}/ports/nmap"
        run(f"nmap -sV -sC -T4 -p- --open {target} -oA {nmap_out}")
        ok(f"Nmap output → {nmap_out}.{{nmap,xml,gnmap}}")
    else:
        warn("nmap not found — skipping service scan")

# ─────────────────────────────────────────────
#  MODULE 3 — SHODAN / CENSYS (passive intel)
# ─────────────────────────────────────────────
def shodan_lookup(target, out, shodan_api_key=None):
    section("MODULE 3 — Passive Intelligence (Shodan / Censys CLI)")

    if shodan_api_key:
        ensure_tools_batch(["shodan"])
        if tool_exists("shodan"):
            info("Running Shodan host lookup...")
            run(f"shodan init {shodan_api_key}", silent=True)
            run(f"shodan host {target} | tee {out}/passive/shodan.txt")
        else:
            warn("shodan CLI not installed — run: pip3 install shodan")
    else:
        warn("No Shodan API key provided. Skipping Shodan lookup.")
        info(f"Manual: https://www.shodan.io/search?query={target}")
        info(f"Manual: https://censys.io/ipv4?q={target}")
        info("Project Sonar: https://opendata.rapid7.com/sonar.fdns_v2/")

        # Save reference links to file
        with open(f"{out}/passive/osint_links.txt", "w") as f:
            f.write(f"# OSINT Links for {target}\n")
            f.write(f"Shodan:          https://www.shodan.io/search?query={target}\n")
            f.write(f"Censys:          https://censys.io/ipv4?q={target}\n")
            f.write(f"Project Sonar:   https://opendata.rapid7.com/\n")
            f.write(f"VirusTotal:      https://www.virustotal.com/gui/domain/{target}\n")
            f.write(f"SecurityTrails:  https://securitytrails.com/domain/{target}/dns\n")
        ok(f"OSINT reference links saved → {out}/passive/osint_links.txt")

# ─────────────────────────────────────────────
#  MODULE 4 — LIVE HOST DISCOVERY
# ─────────────────────────────────────────────
def live_hosts(target, out, subs_file=None):
    section("MODULE 4 — Live Host Discovery (Httpx)")
    ensure_tools_batch(["httpx"])

    live_file = f"{out}/live.txt"

    if not tool_exists("httpx"):
        warn("httpx unavailable — skipping live check")
        return None

    if subs_file and file_has_content(subs_file):
        info(f"Probing {count_lines(subs_file)} subdomains with httpx...")
        run(f"httpx -l {subs_file} -title -status-code -tech-detect "
            f"-follow-redirects -o {live_file}")
    else:
        info(f"No subdomains file — probing {target} directly...")
        run(f"echo {target} | httpx -title -status-code -tech-detect "
            f"-follow-redirects -o {live_file}")

    ok(f"Live hosts → {live_file} ({count_lines(live_file)} found)")
    return live_file

# ─────────────────────────────────────────────
#  MODULE 5 — DIRECTORY BRUTE-FORCE
# ─────────────────────────────────────────────
def dir_brute(target, out, live_file=None):
    section("MODULE 5 — Directory Brute-Force (Dirsearch + Gobuster)")
    ensure_tools_batch(["dirsearch", "gobuster"])

    # Determine targets to scan
    targets_to_scan = []
    if live_file and file_has_content(live_file):
        with open(live_file) as f:
            # httpx output has URL as first field
            for line in f:
                parts = line.strip().split()
                if parts:
                    url = parts[0]
                    if url.startswith("http"):
                        targets_to_scan.append(url)
    if not targets_to_scan:
        targets_to_scan = [f"https://{target}", f"http://{target}"]

    # Common wordlist locations
    wordlists = [
        "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
        "/usr/share/seclists/Discovery/Web-Content/common.txt",
        "/usr/share/wordlists/dirb/common.txt",
    ]
    wordlist = next((w for w in wordlists if os.path.exists(w)), None)
    if not wordlist:
        warn("No wordlist found — auto-installing seclists...")
        sudo = "" if is_root() else "sudo "
        _run_install_cmd(f"{sudo}apt-get install -y seclists 2>/dev/null || "
                         f"{sudo}pacman -S --noconfirm seclists 2>/dev/null || true", "seclists")
        wordlist = next((w for w in wordlists if os.path.exists(w)), None)
    if not wordlist:
        warn("Wordlist still not found — downloading minimal fallback...")
        fallback = "/tmp/common.txt"
        _run_install_cmd(
            f"curl -sL https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
            f"Discovery/Web-Content/common.txt -o {fallback}", "wordlist")
        wordlist = fallback if os.path.exists(fallback) else None
    if not wordlist:
        error("Could not obtain a wordlist — skipping dir brute")
        return

    for url in targets_to_scan[:5]:  # limit to first 5 to avoid flooding
        safe_name = url.replace("https://","").replace("http://","").replace("/","_").replace(":","_")

        # ── Dirsearch
        if tool_exists("dirsearch"):
            info(f"Dirsearch → {url}")
            run(f"dirsearch -u {url} -x 400,403,404 --format=plain "
                f"-o {out}/dirs/dirsearch_{safe_name}.txt")

        # ── Gobuster
        elif tool_exists("gobuster"):
            info(f"Gobuster → {url}")
            run(f"gobuster dir -u {url} -w {wordlist} -t 40 "
                f"-x php,html,txt,js,json,bak "
                f"-o {out}/dirs/gobuster_{safe_name}.txt 2>/dev/null")

        else:
            warn("Neither dirsearch nor gobuster found — skipping dir brute")
            break

    ok(f"Directory results → {out}/dirs/")

# ─────────────────────────────────────────────
#  MODULE 6 — SCREENSHOTS
# ─────────────────────────────────────────────
def take_screenshots(out, live_file=None, target=None):
    section("MODULE 6 — Screenshots (EyeWitness)")
    ensure_tools_batch(["eyewitness"])

    if not tool_exists("EyeWitness") and not tool_exists("eyewitness"):
        warn("EyeWitness could not be installed — skipping screenshots")
        return

    ew_cmd = "EyeWitness" if tool_exists("EyeWitness") else "eyewitness"
    input_flag = ""

    if live_file and file_has_content(live_file):
        # Extract just URLs for EyeWitness
        url_list = f"{out}/screenshots/urls.txt"
        run(f"awk '{{print $1}}' {live_file} | grep '^http' > {url_list}", silent=True)
        input_flag = f"-f {url_list}"
    elif target:
        url_list = f"{out}/screenshots/urls.txt"
        with open(url_list, "w") as f:
            f.write(f"https://{target}\nhttp://{target}\n")
        input_flag = f"-f {url_list}"
    else:
        warn("No targets for EyeWitness")
        return

    info("Taking screenshots with EyeWitness...")
    run(f"{ew_cmd} --web {input_flag} --no-prompt "
        f"-d {out}/screenshots/eyewitness_report")
    ok(f"Screenshots → {out}/screenshots/eyewitness_report/")

# ─────────────────────────────────────────────
#  MODULE 7 — S3 BUCKET ENUMERATION
# ─────────────────────────────────────────────
def s3_enum(target, out):
    section("MODULE 7 — S3 Bucket Enumeration (BucketStream + Lazys3 + GrayhatWarfare)")
    ensure_tools_batch(["aws", "lazys3", "bucket-stream"])

    company = target.split(".")[0]  # e.g. "example" from "example.com"

    # ── GrayhatWarfare link (manual — requires browser)
    grayhat_url = f"https://buckets.grayhatwarfare.com/buckets?keywords={company}"
    info(f"GrayhatWarfare (manual check): {C.CYAN}{grayhat_url}{C.RESET}")
    with open(f"{out}/s3/grayhatwarfare_link.txt", "w") as f:
        f.write(f"GrayhatWarfare search for '{company}':\n{grayhat_url}\n")

    # ── Lazys3
    if tool_exists("lazys3"):
        info(f"Running Lazys3 for keyword: {company}")
        run(f"lazys3 {company} | tee {out}/s3/lazys3_results.txt")
    else:
        warn("lazys3 unavailable after install attempt — skipping")

    # ── Bucket Stream
    if tool_exists("bucket-stream") or tool_exists("bucket_stream"):
        cmd = "bucket-stream" if tool_exists("bucket-stream") else "bucket_stream"
        info("Running Bucket Stream...")
        run(f"{cmd} --only-interesting | tee {out}/s3/bucketstream.txt")
    else:
        warn("bucket-stream unavailable after install attempt — skipping")

    # ── AWS CLI quick check (common bucket names)
    if tool_exists("aws"):
        info(f"Testing common S3 bucket names for: {company}")
        common_names = [
            company, f"{company}-backup", f"{company}-dev", f"{company}-prod",
            f"{company}-static", f"{company}-assets", f"{company}-data",
            f"www.{target}", f"files.{target}", f"backup.{target}",
        ]
        s3_results = []
        for bucket in common_names:
            result = run(
                f"aws s3 ls s3://{bucket} --no-sign-request 2>&1 | head -3",
                silent=True
            )
            if "NoSuchBucket" not in result and "AccessDenied" not in result:
                if result.strip():
                    ok(f"FOUND OPEN BUCKET: s3://{bucket}")
                    s3_results.append(f"OPEN: s3://{bucket}\n{result}\n")
            elif "AccessDenied" in result:
                info(f"Exists (Access Denied): s3://{bucket}")
                s3_results.append(f"EXISTS (private): s3://{bucket}\n")

        if s3_results:
            with open(f"{out}/s3/s3_buckets.txt", "w") as f:
                f.writelines(s3_results)
            ok(f"S3 results → {out}/s3/s3_buckets.txt")
    else:
        warn("aws CLI not found — skipping direct S3 checks")
        warn("Install: pip3 install awscli")

# ─────────────────────────────────────────────
#  MODULE 8 — OWASP ZAP SCAN
# ─────────────────────────────────────────────
def zap_scan(target, out):
    section("MODULE 8 — OWASP ZAP Automated Scan")
    ensure_tools_batch(["zaproxy"])

    zap_cmds = ["zap.sh", "zaproxy", "zap-cli"]
    zap_cmd  = next((c for c in zap_cmds if tool_exists(c)), None)

    if not zap_cmd:
        warn("OWASP ZAP unavailable — trying Docker fallback...")
        if tool_exists("docker"):
            info("Attempting ZAP via Docker...")
            url = f"https://{target}"
            run(f"docker run --rm -v $(pwd)/{out}/vuln:/zap/wrk:rw "
                f"ghcr.io/zaproxy/zaproxy:stable zap-baseline.py "
                f"-t {url} -r zap_report.html -J zap_report.json")
            ok(f"ZAP Docker report → {out}/vuln/zap_report.html")
        else:
            warn("Docker not found either — skipping ZAP scan")
        return

    url = f"https://{target}"
    info(f"Running ZAP baseline scan on {url}...")

    if zap_cmd == "zap-cli":
        run(f"zap-cli quick-scan --self-contained --start-options '-config api.disablekey=true' "
            f"{url} | tee {out}/vuln/zap_results.txt")
    else:
        # ZAP headless baseline scan
        run(f"{zap_cmd} -cmd -quickurl {url} "
            f"-quickout {out}/vuln/zap_report.html "
            f"-quickprogress 2>&1 | tee {out}/vuln/zap_log.txt")

    ok(f"ZAP scan complete → {out}/vuln/")

# ─────────────────────────────────────────────
#  MODULE 9 — NUCLEI VULN SCAN
# ─────────────────────────────────────────────
def nuclei_scan(target, out, live_file=None):
    section("MODULE 9 — Nuclei Vulnerability Scan")
    ensure_tools_batch(["nuclei"])

    if not tool_exists("nuclei"):
        warn("nuclei unavailable after install attempt — skipping")
        return

    input_flag = (
        f"-l {live_file}" if live_file and file_has_content(live_file)
        else f"-u https://{target}"
    )

    info("Updating Nuclei templates...")
    run("nuclei -update-templates -silent")

    info("Running Nuclei — Critical / High / Medium...")
    run(f"nuclei {input_flag} -as -severity critical,high,medium "
        f"-stats -o {out}/vuln/nuclei_results.txt")

    ok(f"Nuclei results → {out}/vuln/nuclei_results.txt")

# ─────────────────────────────────────────────
#  MODULE 10 — FULL AUTOMATION
# ─────────────────────────────────────────────
def full_auto(target, out, shodan_key=None):
    section("FULL AUTO — Complete Attack Surface Analysis")
    warn("This will run ALL modules sequentially. May take 30-90 mins.\n")
    confirm = input("[?] Continue? (yes/no): ").strip().lower()
    if confirm != "yes":
        warn("Cancelled.")
        return

    start_time = time.time()

    subs_file = passive_recon(target, out)
    port_scan(target, out)
    shodan_lookup(target, out, shodan_key)
    live_file = live_hosts(target, out, subs_file)
    dir_brute(target, out, live_file)
    take_screenshots(out, live_file, target)
    s3_enum(target, out)
    zap_scan(target, out)
    nuclei_scan(target, out, live_file)

    elapsed = int(time.time() - start_time)
    generate_summary(target, out, elapsed)

# ─────────────────────────────────────────────
#  SUMMARY REPORT
# ─────────────────────────────────────────────
def generate_summary(target, out, elapsed=0):
    section("GENERATING SUMMARY REPORT")

    report_path = f"{out}/SUMMARY_REPORT.txt"
    lines = [
        "=" * 60,
        f"  N1xR00t Recon Suite — Summary Report",
        f"  Target  : {target}",
        f"  Date    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"  Elapsed : {elapsed}s",
        "=" * 60,
    ]

    checks = [
        (f"{out}/passive/subdomains.txt",       "Subdomains Found"),
        (f"{out}/live.txt",                      "Live Hosts"),
        (f"{out}/ports/nmap.nmap",               "Nmap Scan"),
        (f"{out}/ports/masscan.txt",             "Masscan Scan"),
        (f"{out}/passive/shodan.txt",            "Shodan Lookup"),
        (f"{out}/vuln/nuclei_results.txt",       "Nuclei Findings"),
        (f"{out}/vuln/zap_report.html",          "ZAP Report"),
        (f"{out}/s3/s3_buckets.txt",             "S3 Buckets"),
        (f"{out}/passive/osint_links.txt",       "OSINT Links"),
    ]

    for path, label in checks:
        if file_has_content(path):
            count = count_lines(path)
            lines.append(f"  [✓] {label:<30} {count} lines → {path}")
        else:
            lines.append(f"  [·] {label:<30} (not run / empty)")

    # Dir scan files
    dir_files = os.listdir(f"{out}/dirs") if os.path.exists(f"{out}/dirs") else []
    lines.append(f"  [{'✓' if dir_files else '·'}] Dir Brute Files{' '*18} {len(dir_files)} file(s) → {out}/dirs/")

    lines += ["=" * 60, "  Happy Hacking, N1xR00t! 🔥", "=" * 60]

    report = "\n".join(lines)
    print(f"\n{C.CYAN}{report}{C.RESET}")

    with open(report_path, "w") as f:
        f.write(report)
    ok(f"Summary saved → {report_path}")

def install_all_tools():
    """Pre-install every tool in TOOL_INSTALL_MAP."""
    section("INSTALL ALL TOOLS — Auto-installing complete toolkit")
    all_tools = list(TOOL_INSTALL_MAP.keys())
    # Install base deps first
    for base in ["git", "pip3", "go"]:
        if base in all_tools:
            all_tools.remove(base)
    for base in ["git", "pip3", "go"]:
        ensure_tool(base)
    # Now install the rest
    results = {"ok": [], "fail": []}
    for tool in all_tools:
        if auto_install(tool):
            results["ok"].append(tool)
        else:
            results["fail"].append(tool)
    print(f"\n{C.BOLD}{'─'*55}")
    print(f"  Install Complete: {len(results['ok'])} ok / {len(results['fail'])} failed")
    if results["ok"]:
        print(f"  {C.GREEN}✓ {', '.join(results['ok'])}{C.RESET}")
    if results["fail"]:
        print(f"  {C.RED}✗ {', '.join(results['fail'])}{C.RESET}")
    print(f"{C.BOLD}{'─'*55}{C.RESET}")

# ─────────────────────────────────────────────
#  MAIN MENU
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="N1xR00t Recon Suite")
    parser.add_argument("-t", "--target",      help="Target domain")
    parser.add_argument("-k", "--shodan",      help="Shodan API key", default=None)
    parser.add_argument("-m", "--module",      help="Run specific module (1-11) directly", default=None)
    parser.add_argument("--install-all",       help="Pre-install all tools and exit", action="store_true")
    args = parser.parse_args()

    banner()

    # --install-all flag: just install everything and exit
    if args.install_all:
        install_all_tools()
        sys.exit(0)

    # Get target
    target = args.target or input(f"{C.GREEN}[+]{C.RESET} Enter Target Domain: ").strip()
    if not target:
        error("Target cannot be empty!")
        sys.exit(1)

    # Sanitize
    target = target.replace("https://","").replace("http://","").rstrip("/")
    shodan_key = args.shodan

    out = setup_output(target)

    # Save config
    with open(f"{out}/config.json", "w") as f:
        json.dump({"target": target, "started": datetime.now().isoformat()}, f, indent=2)

    # ── MENU
    while True:
        print(f"""
{C.BOLD}┌──────────────────────────────────────────────┐
│  Target: {C.CYAN}{target:<36}{C.RESET}{C.BOLD}│
│  Output: {C.YELLOW}{out:<36}{C.RESET}{C.BOLD}│
├──────────────────────────────────────────────┤
│  1.  Passive Recon      (Subfinder+Amass+crt)│
│  2.  Port Scan          (Nmap + Masscan)      │
│  3.  Passive OSINT      (Shodan/Censys links) │
│  4.  Live Hosts         (Httpx)               │
│  5.  Directory Brute    (Dirsearch/Gobuster)  │
│  6.  Screenshots        (EyeWitness)          │
│  7.  S3 Buckets         (Lazys3+BucketStream) │
│  8.  OWASP ZAP Scan     (Spider + Active)     │
│  9.  Nuclei Vuln Scan   (Critical+High)       │
│  10. Summary Report                           │
│  11. ★ FULL AUTO (All Modules)                │
│  12. ⚙  Install ALL Tools Now                 │
│  0.  Exit                                     │
└──────────────────────────────────────────────┘{C.RESET}""")

        choice = (args.module or input(f"{C.GREEN}[?]{C.RESET} Select Module: ")).strip()
        args.module = None  # only use CLI arg once

        if   choice == '1':  passive_recon(target, out)
        elif choice == '2':  port_scan(target, out)
        elif choice == '3':  shodan_lookup(target, out, shodan_key)
        elif choice == '4':  live_hosts(target, out, f"{out}/passive/subdomains.txt")
        elif choice == '5':  dir_brute(target, out, f"{out}/live.txt" if file_has_content(f"{out}/live.txt") else None)
        elif choice == '6':  take_screenshots(out, f"{out}/live.txt" if file_has_content(f"{out}/live.txt") else None, target)
        elif choice == '7':  s3_enum(target, out)
        elif choice == '8':  zap_scan(target, out)
        elif choice == '9':  nuclei_scan(target, out, f"{out}/live.txt" if file_has_content(f"{out}/live.txt") else None)
        elif choice == '10': generate_summary(target, out)
        elif choice == '11': full_auto(target, out, shodan_key)
        elif choice == '12': install_all_tools()
        elif choice == '0':
            ok(f"Scan session saved → {out}/")
            ok("Happy Hacking, N1xR00t! 🔥")
            break
        else:
            warn("Invalid selection — enter 0-12")

if __name__ == "__main__":
    main()
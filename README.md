# VaultBreak ⚡

> Advanced Web Vulnerability Assessment Framework | Powered by **MAYHACK**

![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)
![Made by](https://img.shields.io/badge/Powered%20by-MAYHACK-red?style=for-the-badge)

---

## What is VaultBreak?

VaultBreak is a powerful CLI-based web vulnerability scanner built for penetration testers, security researchers, and ethical hackers. It combines intelligent crawling, multi-threaded scanning, and comprehensive vulnerability detection to identify security weaknesses in web applications — and generates detailed CSV and PDF reports with CVE linkage.

---

## Features

| Module | Description |
|---|---|
| SQL Injection | Boolean-based + Blind/Timing SQLi detection |
| XSS | Reflected Cross-Site Scripting via payload injection |
| Broken Access Control | Unauthorized access to sensitive endpoints |
| CSRF | Detects missing anti-CSRF tokens in forms |
| Security Headers | Flags missing CSP, HSTS, X-Frame-Options, etc. |
| Open Redirect | Detects unsafe URL redirection |
| SSL/TLS | Validates HTTPS and certificate integrity |
| Technology Detection | Fingerprints CMS, frameworks, and server stack |
| Directory Brute Force | 40+ common paths checked for exposure |
| Sensitive File Check | `.env`, `.git/config`, `wp-config.php`, `id_rsa`, etc. |
| Clickjacking | Detects missing X-Frame-Options header |
| Port Scanning | Nmap-powered port scan (1-1024) |
| Email Harvesting | Extracts emails from crawled pages |
| Reporting | CSV + PDF reports with CVE linkage |

---
<img width="1462" height="536" alt="image" src="https://github.com/user-attachments/assets/4359ec2f-39ed-4a8a-97c3-85b31dfbccf7" />


## Installation

```bash
# Clone the repository
git clone https://github.com/verseofmayank/vaultbreak.git
cd vaultbreak

# Create virtual environment (recommended on Kali/Linux)
python3 -m venv vaultbreak-env
source vaultbreak-env/bin/activate

# Install dependencies
pip install requests python-nmap pandas beautifulsoup4 fpdf2 colorama
```

---

## Usage

**Basic scan:**
```bash
python vaultbreak.py https://target.com
```

**With crawl depth and severity filter:**
```bash
python vaultbreak.py https://target.com --max-depth 3 --severity-threshold 5.0
```

**HTTP Basic Auth:**
```bash
python vaultbreak.py https://target.com --auth-type basic --username admin --password secret
```

**Form-based login:**
```bash
python vaultbreak.py https://target.com --auth-type form --username admin --password secret --login-url https://target.com/login
```

**Custom report names:**
```bash
python vaultbreak.py https://target.com --csv-report my_report.csv --pdf-report my_report.pdf
```

---

## Options

| Flag | Default | Description |
|---|---|---|
| `target_url` | required | Target URL to scan |
| `--max-depth` | 2 | Crawl depth |
| `--severity-threshold` | 0.0 | Minimum severity to report (0.0 - 10.0) |
| `--auth-type` | None | `basic` or `form` |
| `--username` | None | Auth username |
| `--password` | None | Auth password |
| `--login-url` | None | Login URL (for form auth) |
| `--csv-report` | vaultbreak_report.csv | CSV output filename |
| `--pdf-report` | vaultbreak_report.pdf | PDF output filename |

---

## Tech Stack

- **Language:** Python 3
- **Port Scanning:** python-nmap
- **HTML Parsing:** BeautifulSoup4
- **HTTP Requests:** Requests
- **Reporting:** FPDF2, Pandas
- **CVE Lookup:** cve.circl.lu API

---

## Disclaimer

> VaultBreak is intended for **authorized security testing and educational purposes only**.
> Always obtain explicit permission before scanning any target.
> The author is not responsible for any misuse or damage caused by this tool.

---

## Author

**Mayank Kumar Karn**
- GitHub: [@verseofmayank](https://github.com/verseofmayank)
- LinkedIn: [linkedin.com/in/karnmayank07](https://linkedin.com/in/karnmayank07)

---

<p align="center">
  Made with ❤️ by <strong>Mayank Kumar Karn</strong> | Powered by <strong>MAYHACK</strong>
</p>

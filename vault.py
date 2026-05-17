import re
import sys
import socket
import time
import argparse
import urllib.parse
import requests
import nmap
import pandas as pd
import ssl
import socket as sock
import signal
from bs4 import BeautifulSoup
from fpdf import FPDF
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import Fore, Style, init
import difflib
import statistics

init(autoreset=True)

# ─────────────────────────────────────────────
#  SIGNAL HANDLER
# ─────────────────────────────────────────────
def signal_handler(sig, frame):
    print(f"\n{Fore.YELLOW}[!] Scan interrupted. Exiting gracefully...")
    sys.exit(0)

signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)

# ─────────────────────────────────────────────
#  BANNER
# ─────────────────────────────────────────────
def print_banner():
    banner = f"""
{Fore.RED}
 ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗██████╗ ██████╗ ███████╗ █████╗ ██╗  ██╗
 ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║ ██╔╝
 ██║   ██║███████║██║   ██║██║     ██║   ██████╔╝██████╔╝█████╗  ███████║█████╔╝ 
 ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   ██╔══██╗██╔══██╗██╔══╝  ██╔══██║██╔═██╗ 
  ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   ██████╔╝██║  ██║███████╗██║  ██║██║  ██╗
   ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝   ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝
{Style.RESET_ALL}
{Fore.CYAN}  ┌─────────────────────────────────────────────────────────────────────┐
  │        Advanced Web Vulnerability Assessment Framework              │
  │                   Powered by  M A Y H A C K                        │
  └─────────────────────────────────────────────────────────────────────┘{Style.RESET_ALL}

{Fore.YELLOW}  Checks: SQLi | XSS | CSRF | Open Redirect | Broken Access Control
           Security Headers | SSL/TLS | Dir Brute | Tech Detection | Sensitive Files{Style.RESET_ALL}
"""
    print(banner)

# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────
def remove_emoji(text):
    if not text:
        return ''
    emoji_pattern = re.compile(
        "[" +
        u"\U0001F600-\U0001F64F" +
        u"\U0001F300-\U0001F5FF" +
        u"\U0001F680-\U0001F6FF" +
        u"\U0001F700-\U0001F77F" +
        u"\U0001F780-\U0001F7FF" +
        u"\U0001F800-\U0001F8FF" +
        u"\U0001F900-\U0001F9FF" +
        u"\U0001FA00-\U0001FA6F" +
        u"\U0001FA70-\U0001FAFF" +
        u"\U00002702-\U000027B0" +
        u"\U000024C2-\U0001F251" +
        "]+", flags=re.UNICODE)
    return emoji_pattern.sub(r'', text)

def to_latin1(text):
    text = remove_emoji(str(text))
    return text.encode('latin-1', errors='replace').decode('latin-1')

def extract_emails(content):
    pattern = re.compile(r'([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)', re.IGNORECASE)
    excluded = ('.jpeg', '.jpg', '.png', '.gif', '.bmp', '.svg', '.webp', '.tiff', '.ico')
    allowed_tlds = ('com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'info',
                    'biz', 'co', 'io', 'me', 'us', 'uk', 'ca', 'de', 'fr',
                    'jp', 'au', 'ru', 'in', 'tech', 'dev')
    emails = set()
    for email in pattern.findall(content):
        low = email.lower()
        if low.endswith(excluded):
            continue
        if low.count('@') != 1:
            continue
        _, domain = low.split('@')
        parts = domain.split('.')
        if len(parts) < 2 or parts[-1] not in allowed_tlds:
            continue
        emails.add(email)
    return emails

# ─────────────────────────────────────────────
#  SCANNER CLASS
# ─────────────────────────────────────────────
class VaultBreak:

    def __init__(self, target_url, auth_type=None, username=None, password=None,
                 login_url=None, max_depth=2, severity_threshold=0.0):
        self.target_url = target_url if target_url.startswith('http') else 'http://' + target_url
        self.domain = urllib.parse.urlparse(self.target_url).netloc
        self.ip = self._resolve_ip()
        self.open_ports = []
        self.emails = set()
        self.visited_urls = set()
        self.vulnerabilities = []
        self.technologies = []
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'VaultBreak/1.0 (MAYHACK Security Scanner)'})
        self.auth_type = auth_type
        self.username = username
        self.password = password
        self.login_url = login_url
        self.max_depth = max_depth
        self.severity_threshold = severity_threshold

        if self.auth_type == 'basic' and self.username and self.password:
            self.session.auth = (self.username, self.password)
            print(f"{Fore.GREEN}[+] HTTP Basic Auth set.")
        elif self.auth_type == 'form' and self.login_url:
            self._form_login()

    def _resolve_ip(self):
        try:
            ip = socket.gethostbyname(self.domain)
            print(f"{Fore.GREEN}[+] Resolved {self.domain} → {ip}")
            return ip
        except socket.gaierror:
            print(f"{Fore.RED}[!] Cannot resolve {self.domain}")
            sys.exit(1)

    def _form_login(self):
        print(f"{Fore.BLUE}[*] Form login at {self.login_url} ...")
        try:
            r = self.session.post(self.login_url,
                                  data={'username': self.username, 'password': self.password},
                                  timeout=10)
            if r.status_code == 200:
                print(f"{Fore.GREEN}[+] Form login responded OK.")
            else:
                print(f"{Fore.YELLOW}[!] Form login status: {r.status_code}")
        except Exception as e:
            print(f"{Fore.RED}[!] Form login error: {e}")

    # ── PORT SCAN ──────────────────────────────
    def scan_ports(self):
        print(f"\n{Fore.BLUE}[*] Port scanning {self.ip} ...")
        scanner = nmap.PortScanner()
        try:
            scanner.scan(self.ip, '1-1024')
            for proto in scanner[self.ip].all_protocols():
                for port in scanner[self.ip][proto]:
                    if scanner[self.ip][proto][port]['state'] == 'open':
                        self.open_ports.append(port)
            print(f"{Fore.GREEN}[+] Open ports: {self.open_ports if self.open_ports else 'None found'}")
        except Exception as e:
            print(f"{Fore.RED}[!] Port scan error: {e}")

    # ── CRAWL ──────────────────────────────────
    def normalize_url(self, url):
        p = urllib.parse.urlparse(url)
        return f"{p.scheme or 'http'}://{p.netloc or self.domain}{p.path or ''}"

    def crawl_site(self, url=None, depth=0):
        if depth > self.max_depth:
            return
        url = url or self.target_url
        norm = self.normalize_url(url)
        if norm in self.visited_urls:
            return
        self.visited_urls.add(norm)
        print(f"{Fore.CYAN}[*] Crawling: {norm} (depth {depth})")
        try:
            r = self.session.get(norm, timeout=7)
            if r.status_code != 200:
                return
            self.emails.update(extract_emails(r.text))
            soup = BeautifulSoup(r.text, 'html.parser')
            for a in soup.find_all('a', href=True):
                link = urllib.parse.urljoin(norm, a['href'])
                if urllib.parse.urlparse(link).netloc == self.domain:
                    self.crawl_site(link, depth + 1)
        except Exception:
            pass

    # ── REPORT VULN ────────────────────────────
    def report_vuln(self, vuln):
        if vuln['severity'] >= self.severity_threshold and vuln not in self.vulnerabilities:
            color = Fore.RED if vuln['severity'] >= 8 else Fore.YELLOW
            print(f"{color}[VULN][{vuln['severity']}] {vuln['vulnerability']} → {vuln['url']}{Style.RESET_ALL}")
            self.vulnerabilities.append(vuln)

    # ── HELPERS ────────────────────────────────
    def baseline_time(self, url, n=3):
        times = []
        for _ in range(n):
            try:
                t = time.time()
                self.session.get(url, timeout=10).raise_for_status()
                times.append(time.time() - t)
            except:
                pass
        return statistics.median(times) if times else 0

    def append_payload(self, url, payload):
        p = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qsl(p.query)
        if qs:
            k, v = qs[-1]
            qs[-1] = (k, v + payload)
            return p._replace(query=urllib.parse.urlencode(qs)).geturl()
        return p._replace(query='id=1' + payload).geturl()

    def content_diff(self, t1, t2, threshold=0.2):
        if not t1 or not t2:
            return False
        return (1 - difflib.SequenceMatcher(None, t1, t2).ratio()) >= threshold

    # ── SQLi ───────────────────────────────────
    def check_sqli(self, url):
        true_p  = ["' AND 1=1 -- ", "\" AND 1=1 -- "]
        false_p = ["' AND 1=2 -- ", "\" AND 1=2 -- "]
        delay_p = "'; WAITFOR DELAY '00:00:05'--"
        try:
            base = self.session.get(url, timeout=10)
            base.raise_for_status()
            base_text = base.text
            bl_time = self.baseline_time(url)
        except:
            return
        bool_vuln = False
        for tp, fp in zip(true_p, false_p):
            try:
                rt = self.session.get(self.append_payload(url, tp), timeout=10).text
                rf = self.session.get(self.append_payload(url, fp), timeout=10).text
                if self.content_diff(rt, rf) and self.content_diff(rt, base_text):
                    bool_vuln = True
                    break
            except:
                continue
        if not bool_vuln:
            return
        delays = []
        for _ in range(3):
            try:
                t = time.time()
                self.session.get(self.append_payload(url, delay_p), timeout=15).raise_for_status()
                delays.append(time.time() - t)
            except:
                pass
        if delays and (sum(delays)/len(delays)) - bl_time >= 3:
            self.report_vuln({
                "url": url, "vulnerability": "Blind SQL Injection (Confirmed)",
                "severity": 9.5,
                "description": "Boolean + timing-based blind SQLi confirmed.",
                "recommendation": "Use parameterized queries / prepared statements."
            })

    # ── XSS ────────────────────────────────────
    def check_xss(self, url):
        payloads = [
            "<script>alert('XSS')</script>",
            "\"'><img src=x onerror=alert(1)>",
            "'\"><svg/onload=alert(1)>"
        ]
        p = urllib.parse.urlparse(url)
        if not p.query:
            return
        params = urllib.parse.parse_qsl(p.query)
        try:
            base = self.session.get(url, timeout=10).text
        except:
            return
        for payload in payloads:
            for i, (k, v) in enumerate(params):
                tp = params.copy()
                tp[i] = (k, v + payload)
                test_url = p._replace(query=urllib.parse.urlencode(tp)).geturl()
                try:
                    resp = self.session.get(test_url, timeout=10).text
                    if payload in resp and payload not in base:
                        self.report_vuln({
                            "url": test_url, "vulnerability": "Reflected XSS",
                            "severity": 7.5,
                            "description": "User input reflected unescaped in response.",
                            "recommendation": "Sanitize and encode all user inputs."
                        })
                        return
                except:
                    continue

    # ── BROKEN ACCESS CONTROL ──────────────────
    def check_bac(self, url):
        paths = ['/admin', '/administrator', '/login', '/config', '/.env', '/backup.zip', '/dashboard']
        base = f"{urllib.parse.urlparse(url).scheme}://{urllib.parse.urlparse(url).netloc}"
        login_kw = ['login', 'sign in', 'authentication', 'access denied', 'unauthorized']
        for path in paths:
            test = urllib.parse.urljoin(base, path)
            try:
                r = self.session.get(test, timeout=10, allow_redirects=False)
                if r.status_code in (401, 403):
                    continue
                loc = r.headers.get('Location', '').lower()
                if any(kw in loc for kw in login_kw):
                    continue
                if any(kw in r.text.lower() for kw in login_kw):
                    continue
                if r.status_code == 200:
                    self.report_vuln({
                        "url": test, "vulnerability": "Broken Access Control",
                        "severity": 8.0,
                        "description": f"Sensitive path '{path}' accessible without auth.",
                        "recommendation": "Enforce authentication and authorization on all sensitive routes."
                    })
            except:
                continue

    # ── CSRF ───────────────────────────────────
    def check_csrf(self, url):
        try:
            soup = BeautifulSoup(self.session.get(url, timeout=10).text, 'html.parser')
        except:
            return
        forms = soup.find_all('form')
        if not forms:
            return
        for form in forms:
            inputs = form.find_all('input', attrs={'type': 'hidden'})
            if any('csrf' in (i.get('name', '') + i.get('id', '')).lower() for i in inputs):
                return
        self.report_vuln({
            "url": url, "vulnerability": "Missing CSRF Token",
            "severity": 6.5,
            "description": "Forms found without anti-CSRF tokens.",
            "recommendation": "Implement CSRF tokens on all state-changing forms."
        })

    # ── SECURITY HEADERS ───────────────────────
    def check_headers(self, url):
        required = {
            'Content-Security-Policy', 'X-Content-Type-Options',
            'X-Frame-Options', 'Strict-Transport-Security',
            'Referrer-Policy', 'Permissions-Policy'
        }
        try:
            headers = self.session.get(url, timeout=10).headers
        except:
            return
        missing = [h for h in required if h not in headers]
        if missing:
            self.report_vuln({
                "url": url, "vulnerability": "Missing Security Headers",
                "severity": 5.0,
                "description": f"Missing: {', '.join(missing)}",
                "recommendation": "Add these headers to harden HTTP responses."
            })

    # ── OPEN REDIRECT ──────────────────────────
    def check_open_redirect(self, url):
        redirect_params = ['url', 'redirect', 'next', 'dest', 'destination', 'redir']
        payload = "https://evil.com"
        p = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(p.query)
        for param in redirect_params:
            if param in qs:
                qs[param] = [payload]
                test = p._replace(query=urllib.parse.urlencode(qs, doseq=True)).geturl()
                try:
                    r = self.session.get(test, allow_redirects=False, timeout=10)
                    if r.status_code in (301,302,303,307,308) and payload in r.headers.get('Location',''):
                        self.report_vuln({
                            "url": test, "vulnerability": "Open Redirect",
                            "severity": 6.0,
                            "description": f"Unsafe redirect via param '{param}'.",
                            "recommendation": "Whitelist allowed redirect URLs."
                        })
                except:
                    continue

    # ── SSL/TLS ────────────────────────────────
    def check_ssl(self):
        p = urllib.parse.urlparse(self.target_url)
        if p.scheme != 'https':
            self.report_vuln({
                "url": self.target_url, "vulnerability": "No HTTPS",
                "severity": 8.0,
                "description": "Site does not use HTTPS.",
                "recommendation": "Deploy valid TLS certificate and enforce HTTPS."
            })
            return
        hostname = p.netloc.split(':')[0]
        ctx = ssl.create_default_context()
        try:
            with sock.create_connection((hostname, 443), timeout=5) as conn:
                with ctx.wrap_socket(conn, server_hostname=hostname) as s:
                    if not s.getpeercert():
                        raise ssl.SSLError("No cert")
        except Exception as e:
            self.report_vuln({
                "url": self.target_url, "vulnerability": "Invalid TLS Certificate",
                "severity": 8.5,
                "description": str(e),
                "recommendation": "Install a valid TLS certificate."
            })

    # ── [NEW] TECHNOLOGY DETECTION ─────────────
    def detect_technologies(self):
        print(f"\n{Fore.BLUE}[*] Detecting technologies on {self.target_url} ...")
        tech_signatures = {
            'WordPress':   ['wp-content', 'wp-includes', 'wordpress'],
            'Laravel':     ['laravel_session', 'Laravel'],
            'Django':      ['csrfmiddlewaretoken', 'django'],
            'React':       ['react', '__REACT_DEVTOOLS'],
            'Angular':     ['ng-version', 'angular'],
            'Vue.js':      ['vue', '__vue__'],
            'jQuery':      ['jquery'],
            'Bootstrap':   ['bootstrap'],
            'PHP':         ['X-Powered-By: PHP', '.php'],
            'ASP.NET':     ['X-AspNet-Version', 'ASP.NET'],
            'Nginx':       ['nginx'],
            'Apache':      ['Apache'],
            'Cloudflare':  ['cloudflare', 'cf-ray'],
        }
        detected = []
        try:
            r = self.session.get(self.target_url, timeout=10)
            content = r.text.lower()
            headers_str = str(r.headers).lower()
            for tech, sigs in tech_signatures.items():
                for sig in sigs:
                    if sig.lower() in content or sig.lower() in headers_str:
                        detected.append(tech)
                        break
            self.technologies = list(set(detected))
            if self.technologies:
                print(f"{Fore.GREEN}[+] Technologies detected: {', '.join(self.technologies)}")
            else:
                print(f"{Fore.YELLOW}[!] No common technologies fingerprinted.")
        except Exception as e:
            print(f"{Fore.RED}[!] Tech detection error: {e}")

    # ── [NEW] DIRECTORY BRUTE FORCE ────────────
    def dir_bruteforce(self):
        print(f"\n{Fore.BLUE}[*] Directory brute-force on {self.target_url} ...")
        wordlist = [
            'admin', 'administrator', 'login', 'dashboard', 'panel',
            'config', 'backup', 'api', 'api/v1', 'api/v2', 'test',
            'dev', 'staging', 'wp-admin', 'phpmyadmin', 'cpanel',
            'uploads', 'files', 'static', 'assets', 'images',
            'db', 'database', 'sql', 'logs', 'log', 'tmp', 'temp',
            '.git', '.env', '.htaccess', 'robots.txt', 'sitemap.xml',
            'server-status', 'server-info', 'console', 'shell',
            'webadmin', 'manager', 'portal', 'secure', 'private'
        ]
        base = self.target_url.rstrip('/')
        found = []
        for path in wordlist:
            url = f"{base}/{path}"
            try:
                r = self.session.get(url, timeout=5, allow_redirects=False)
                if r.status_code in (200, 301, 302, 403):
                    status_color = Fore.RED if r.status_code == 200 else Fore.YELLOW
                    print(f"{status_color}  [{r.status_code}] {url}{Style.RESET_ALL}")
                    found.append({'path': url, 'status': r.status_code})
                    if r.status_code == 200:
                        self.report_vuln({
                            "url": url,
                            "vulnerability": f"Exposed Directory/File: /{path}",
                            "severity": 6.0,
                            "description": f"/{path} returned HTTP 200 without authentication.",
                            "recommendation": "Restrict access or remove exposed paths."
                        })
            except:
                continue
        if not found:
            print(f"{Fore.GREEN}[+] No common directories exposed.")

    # ── [NEW] SENSITIVE FILE CHECK ─────────────
    def check_sensitive_files(self):
        print(f"\n{Fore.BLUE}[*] Checking sensitive file exposure ...")
        sensitive = {
            '.env':              9.0,
            '.git/config':       9.0,
            '.git/HEAD':         8.5,
            'config.php':        8.5,
            'wp-config.php':     9.0,
            'database.yml':      8.5,
            'settings.py':       8.0,
            'credentials.json':  9.0,
            'id_rsa':            9.5,
            'backup.sql':        8.5,
            'dump.sql':          8.5,
            'error.log':         6.0,
            'access.log':        6.0,
            'phpinfo.php':       7.0,
            'info.php':          7.0,
        }
        base = self.target_url.rstrip('/')
        found_any = False
        for filepath, severity in sensitive.items():
            url = f"{base}/{filepath}"
            try:
                r = self.session.get(url, timeout=5, allow_redirects=False)
                if r.status_code == 200 and len(r.text) > 10:
                    found_any = True
                    print(f"{Fore.RED}  [EXPOSED] {url}{Style.RESET_ALL}")
                    self.report_vuln({
                        "url": url,
                        "vulnerability": f"Sensitive File Exposed: {filepath}",
                        "severity": severity,
                        "description": f"{filepath} is publicly accessible.",
                        "recommendation": "Remove or restrict access to sensitive files immediately."
                    })
            except:
                continue
        if not found_any:
            print(f"{Fore.GREEN}[+] No sensitive files exposed.")

    # ── CLICKJACKING CHECK ─────────────────────
    def check_clickjacking(self):
        try:
            r = self.session.get(self.target_url, timeout=10)
            if 'X-Frame-Options' not in r.headers and 'frame-ancestors' not in r.headers.get('Content-Security-Policy', '').lower():
                self.report_vuln({
                    "url": self.target_url,
                    "vulnerability": "Clickjacking Vulnerability",
                    "severity": 5.5,
                    "description": "X-Frame-Options header missing. Site may be embeddable in iframes.",
                    "recommendation": "Add 'X-Frame-Options: DENY' or CSP frame-ancestors directive."
                })
        except:
            pass

    # ── CVE LOOKUP ─────────────────────────────
    def cve_lookup(self, vuln):
        try:
            query = vuln['vulnerability'].lower().replace(' ', '+')
            r = requests.get(f"https://cve.circl.lu/api/search/{query}", timeout=10)
            if r.status_code == 200:
                data = r.json()
                results = data.get('results', [])
                if results:
                    cve = results[0]
                    vuln = vuln.copy()
                    vuln['cve_id'] = cve.get('id', 'N/A')
                    vuln['cvss_score'] = cve.get('cvss', 'N/A')
                    print(f"{Fore.MAGENTA}  [CVE] Linked: {vuln['cve_id']} (CVSS {vuln['cvss_score']})")
        except:
            pass
        return vuln

    # ── REPORTS ────────────────────────────────
    def save_reports(self, csv_file="vaultbreak_report.csv", pdf_file="vaultbreak_report.pdf"):
        print(f"\n{Fore.BLUE}[*] Generating reports ...")
        enriched = [self.cve_lookup(v) for v in self.vulnerabilities]

        if not enriched:
            print(f"{Fore.YELLOW}[!] No vulnerabilities to report.")
            return

        # CSV
        try:
            pd.DataFrame(enriched).to_csv(csv_file, index=False)
            print(f"{Fore.GREEN}[+] CSV saved → {csv_file}")
        except Exception as e:
            print(f"{Fore.RED}[!] CSV error: {e}")

        # PDF
        try:
            pdf = FPDF()
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 16)
            pdf.cell(0, 10, to_latin1("VaultBreak Security Report"), align='C')
            pdf.ln(4)
            pdf.set_font("Helvetica", "I", 10)
            pdf.cell(0, 8, to_latin1(f"Target: {self.target_url}   |   Powered by MAYHACK"), align='C')
            pdf.ln(8)

            pdf.set_font("Helvetica", "B", 12)
            pdf.cell(0, 8, to_latin1(f"Technologies Detected: {', '.join(self.technologies) if self.technologies else 'N/A'}"))
            pdf.ln(6)
            pdf.cell(0, 8, to_latin1(f"Open Ports: {self.open_ports if self.open_ports else 'None'}"))
            pdf.ln(6)
            pdf.cell(0, 8, to_latin1(f"Emails Found: {', '.join(self.emails) if self.emails else 'None'}"))
            pdf.ln(8)

            pdf.set_font("Helvetica", "B", 13)
            pdf.cell(0, 8, to_latin1(f"Vulnerabilities Found: {len(enriched)}"))
            pdf.ln(6)

            for i, v in enumerate(enriched, 1):
                pdf.set_font("Helvetica", "B", 11)
                pdf.cell(0, 8, to_latin1(f"{i}. {v['vulnerability']}  [Severity: {v['severity']}]"))
                pdf.ln(5)
                pdf.set_font("Helvetica", size=10)
                for key in ['url', 'description', 'recommendation', 'cve_id', 'cvss_score']:
                    if key in v:
                        pdf.cell(0, 7, to_latin1(f"   {key.upper()}: {v[key]}"))
                        pdf.ln(5)
                pdf.ln(3)

            pdf.set_font("Helvetica", "I", 9)
            pdf.cell(0, 8, to_latin1("Generated by VaultBreak | Powered by MAYHACK"), align='C')
            pdf.output(pdf_file)
            print(f"{Fore.GREEN}[+] PDF saved → {pdf_file}")
        except Exception as e:
            print(f"{Fore.RED}[!] PDF error: {e}")

    # ── MAIN RUN ───────────────────────────────
    def run(self):
        print(f"\n{Fore.MAGENTA}[*] Starting VaultBreak scan on {self.target_url}{Style.RESET_ALL}\n")

        self.scan_ports()
        self.detect_technologies()
        self.crawl_site()
        self.check_ssl()
        self.check_sensitive_files()
        self.dir_bruteforce()
        self.check_clickjacking()

        print(f"\n{Fore.BLUE}[*] Running vulnerability checks (multi-threaded) ...")
        with ThreadPoolExecutor(max_workers=10) as ex:
            futures = []
            for url in self.visited_urls:
                futures.append(ex.submit(self.check_sqli, url))
                futures.append(ex.submit(self.check_xss, url))
                futures.append(ex.submit(self.check_bac, url))
                futures.append(ex.submit(self.check_csrf, url))
                futures.append(ex.submit(self.check_headers, url))
                futures.append(ex.submit(self.check_open_redirect, url))
            for f in as_completed(futures):
                try:
                    f.result()
                except Exception as e:
                    print(f"{Fore.RED}[!] Thread error: {e}")

        print(f"\n{Fore.GREEN}{'─'*60}")
        print(f"{Fore.GREEN}  SCAN COMPLETE — VaultBreak by MAYHACK")
        print(f"{Fore.GREEN}{'─'*60}{Style.RESET_ALL}")
        print(f"  URLs crawled      : {len(self.visited_urls)}")
        print(f"  Open ports        : {self.open_ports or 'None'}")
        print(f"  Technologies      : {', '.join(self.technologies) or 'None detected'}")
        print(f"  Emails found      : {', '.join(self.emails) or 'None'}")
        print(f"  Vulnerabilities   : {len(self.vulnerabilities)}")
        print(f"{Fore.GREEN}{'─'*60}{Style.RESET_ALL}\n")

        self.save_reports()
        self.session.close()

# ─────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────
def main():
    print_banner()
    parser = argparse.ArgumentParser(
        description="VaultBreak — Advanced Web Vulnerability Scanner | Powered by MAYHACK"
    )
    parser.add_argument("target_url", help="Target URL (e.g. https://example.com)")
    parser.add_argument("--auth-type", choices=["basic", "form"], help="Auth type")
    parser.add_argument("--username", help="Username for auth")
    parser.add_argument("--password", help="Password for auth")
    parser.add_argument("--login-url", help="Login URL (for form auth)")
    parser.add_argument("--max-depth", type=int, default=2, help="Crawl depth (default: 2)")
    parser.add_argument("--severity-threshold", type=float, default=0.0,
                        help="Min severity to report (default: 0.0)")
    parser.add_argument("--csv-report", default="vaultbreak_report.csv", help="CSV output filename")
    parser.add_argument("--pdf-report", default="vaultbreak_report.pdf", help="PDF output filename")

    args = parser.parse_args()

    scanner = VaultBreak(
        target_url=args.target_url,
        auth_type=args.auth_type,
        username=args.username,
        password=args.password,
        login_url=args.login_url,
        max_depth=args.max_depth,
        severity_threshold=args.severity_threshold,
    )
    scanner.run()

if __name__ == "__main__":
    main()

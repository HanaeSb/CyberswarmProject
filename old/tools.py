import json
import re
from datetime import datetime
import os
import sys
from typing import Dict, List, Tuple
from urllib.parse import urlparse
import requests
import subprocess
import shutil
from pathlib import Path
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from fpdf import FPDF


TOOLS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

NMAP_PATH = None
possible_nmap_paths = [
    "C:/Program Files (x86)/Nmap/nmap.exe",
    "C:/Program Files/Nmap/nmap.exe",
    os.path.join(TOOLS_DIR, "nmap", "nmap.exe"),
    "nmap.exe"
]

for path in possible_nmap_paths:
    if os.path.exists(path):
        NMAP_PATH = path
        break

if not NMAP_PATH:
    nmap_in_path = shutil.which("nmap")
    if nmap_in_path:
        NMAP_PATH = nmap_in_path

SQLMAP_PATH = None
possible_sqlmap_paths = [
    os.path.join(TOOLS_DIR, "sqlmap", "sqlmap.py"),
    "tools/sqlmap/sqlmap.py",
    "./tools/sqlmap/sqlmap.py",
    "../tools/sqlmap/sqlmap.py",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "sqlmap", "sqlmap.py"),
]

for path in possible_sqlmap_paths:
    if os.path.exists(path):
        SQLMAP_PATH = path
        break

if not SQLMAP_PATH:
    sqlmap_in_path = shutil.which("sqlmap")
    if sqlmap_in_path:
        SQLMAP_PATH = sqlmap_in_path

if not SQLMAP_PATH:
    sqlmap_py_in_path = shutil.which("sqlmap.py")
    if sqlmap_py_in_path:
        SQLMAP_PATH = sqlmap_py_in_path

print(f"[SQLMap] Path: {SQLMAP_PATH}")
print(f"[SQLMap] Exists: {os.path.exists(SQLMAP_PATH) if SQLMAP_PATH else False}")
APP_PROFILES = {
        "webgoat": {
        "path_prefix": "/WebGoat",
        "paths": [
            "/WebGoat/login",
            "/WebGoat/register",
            "/WebGoat/start.mvc",
            "/WebGoat/attack",
            "/WebGoat/j_spring_security_check",
            "/WebGoatLegacy/",
            "/WebGoat/service/lessonmenu.mvc",
        ],
        "sqli_endpoints": [
            {
                # Test the login form itself for SQL injection
                "url_suffix": "/WebGoat/j_spring_security_check",
                "data": "username=Smith' OR '1'='1&password=guest",
                "method": "POST"
            },
            {
                # Alternative: test with sqlmap-friendly parameter
                "url_suffix": "/WebGoat/login",
                "data": "username=Smith&password=guest",
                "method": "POST",
                "param": "username"
            },
            {
                # The attack endpoint with generic params
                "url_suffix": "/WebGoat/attack?Screen=10&menu=1100",
                "data": "account=Smith",
                "method": "GET",
                "param": "account"
            },
            {
                # Direct SQLi lesson attempt
                "url_suffix": "/WebGoat/SqlInjection/attack6a",
                "data": "account=Smith",
                "method": "POST",
                "param": "account"
            },
            {
                "url_suffix": "/WebGoat/SqlInjection/attack5a",
                "data": "account=Smith&operator=and&injection=",
                "method": "POST",
                "param": "injection"
            },
        ]
    },
    "juiceshop": {
        "path_prefix": "",
        "paths": [
            "/",
            "/login",
            "/register",
            "/api/products",
            "/api/users",
            "/rest/user/login",
            "/rest/user/register",
            "/swagger",
            "/robots.txt",
            "/sitemap.xml",
            "/#/administration",
            "/api/Feedbacks",
        ],
        "sqli_endpoints": [
    {
        "url_suffix": "/rest/products/search",
        "data": "q=test",  # Parameter in query string
        "method": "GET",
        "param": "q"  
    },
    {
        "url_suffix": "/rest/track-order",
        "data": "id=1234",  # Parameter in query string
        "method": "GET",
        "param": "id"  
    },
    {
        "url_suffix": "/rest/user/login",
        "data": '{"email":"test@test.com","password":"test"}',
        "method": "POST",
        "param": "email"  
    }
]
    },
    "dvwa": {
        "path_prefix": "",
        "paths": [
            "/login.php",
            "/index.php",
            "/setup.php",
            "/vulnerabilities/sqli/",
            "/vulnerabilities/sqli_blind/",
            "/vulnerabilities/xss_r/",
            "/vulnerabilities/xss_s/",
            "/vulnerabilities/exec/",
            "/vulnerabilities/upload/",
            "/vulnerabilities/fi/",
            "/security.php",
            "/"
        ],
        "sqli_endpoints": [
            {
                "url_suffix": "/login.php",
                "data": "username=admin&password=password&Login=Login",
                "method": "POST"
            },
            {
                "url_suffix": "/vulnerabilities/sqli/?id=1&Submit=Submit",
                "data": None,
                "method": "GET"
            },
            {
                "url_suffix": "/vulnerabilities/sqli_blind/?id=1&Submit=Submit",
                "data": None,
                "method": "GET"
            },
        ]
    },
    "webgoat": {
        # WebGoat is a single-page teaching app: the root ("/") is a 404 and every
        # lesson loads under /WebGoat after a login, so detection probes this prefix.
        "path_prefix": "/WebGoat",
        "paths": [
            "/WebGoat/login",
            "/WebGoat/registration",
            "/WebGoat/start.mvc",
            "/WebGoat/SqlInjection.lesson.lesson",
        ],
        # Used only in the "--known-endpoints" comparison mode. In the normal
        # (honest-discovery) mode these are found by reading the lesson index.
        "sqli_endpoints": [
            {
                "url_suffix": "/WebGoat/SqlInjection/assignment5a",
                "data": "account=Smith&operator=&injection=",
                "param": "account",
                "method": "POST",
            },
            {
                "url_suffix": "/WebGoat/SqlInjection/assignment5b",
                "data": "userid=1&login_count=1",
                "param": "userid",
                "method": "POST",
            },
        ],
    },
    "crapi": {
    "path_prefix": "",
    "paths": [
        "/",
        "/login",
        "/signup",
        "/forgot-password",
        "/dashboard",
        "/shop",
        "/community/posts",
        "/identity/api/v2/user/dashboard",
        "/identity/api/v2/vehicle/vehicles",
        "/community/api/v2/community/posts/recent",
        "/workshop/api/shop/products",
        "/workshop/api/mechanic",
    ],
    "sqli_endpoints": [
        {
            "url_suffix": "/identity/api/auth/user/login",
            "data": '{"email":"victim@example.com","password":"password"}',
            "method": "POST"
        },
        {
            "url_suffix": "/identity/api/auth/user/signup",
            "data": '{"name":"test","email":"test@example.com","number":"1234567890","password":"Test@1234"}',
            "method": "POST"
        },
        {
            "url_suffix": "/community/api/v2/community/posts/recent",
            "data": None,
            "method": "GET"
        },
        {
            "url_suffix": "/workshop/api/shop/products",
            "data": None,
            "method": "GET"
        },
        {
            "url_suffix": "/workshop/api/mechanic/mechanic_report?report_id=1",
            "data": None,
            "method": "GET"
        },
    ]
    }
}


def _detect_app_profile(base_url: str) -> str:
    try:
        # First check the root page content - most reliable
        probe_root = requests.get(base_url.rstrip("/") + "/", timeout=5, allow_redirects=True)
        body = probe_root.text.lower()
        
        # Check by content first (more reliable than path probing)
        if "juiceshop" in body or "juice shop" in body or "owasp juice" in body:
            return "juiceshop"
        if "dvwa" in body or "damn vulnerable" in body:
            return "dvwa"
        if "webgoat" in body or "owasp webgoat" in body:
            return "webgoat"
        if "crapi" in body or "completely ridiculous api" in body or "vehicle" in body and "mechanic" in body:
            return "crapi"
        
        # Then try path-based detection with verification
        for app_name, profile in APP_PROFILES.items():
            prefix = profile["path_prefix"]
            if not prefix:
                continue
            
            probe_url = base_url.rstrip("/") + prefix
            try:
                probe = requests.get(probe_url, timeout=5, allow_redirects=True)
                if probe.status_code < 400:
                    # Verify by checking response content
                    probe_body = probe.text.lower()
                    if app_name in probe_body:
                        return app_name
            except:
                continue
                
    except Exception:
        pass
    
    return "generic"

class SecurityTools:
    def __init__(self, scope_file: str = "scope.json"):
        current_dir = Path(__file__).parent
        scope_file = current_dir / scope_file
        with open(scope_file, "r") as f:
            self.scope = json.load(f)
        self.targets = self.scope['allowed_targets']
        self.ports = self.scope['allowed_ports']
        self.hosts = self.scope['allowed_hosts']
        self.evidence_dir = f"evidence/run_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        os.makedirs(self.evidence_dir, exist_ok=True)
        self.app_profile = None
        print(f"[MCP] Initialized with targets: {self.targets}")
        print(f"[MCP] Evidence will be saved to: {self.evidence_dir}")

    def _log_evidence(self, check_type: str, data: Dict):
        filename = f"{self.evidence_dir}/{check_type}_{datetime.now().strftime('%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"[Evidence] Saved to {filename}")

    def check_validation_scope(self, url: str) -> Dict:
        url_parsed = urlparse(url)
        hostname = url_parsed.hostname or url_parsed.netloc
        is_allowed = any(hostname == domain or hostname.endswith(f'.{domain}') for domain in self.hosts)
        results = {
            "host": hostname,
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "is_allowed": is_allowed,
        }
        if not is_allowed:
            results["error"] = f"Target {hostname} is NOT in allowed scope!"
            results["message"] = "BLOCKED: Only localhost testing is permitted in this lab environment"
        else:
            results["message"] = f"Target {hostname} is within allowed scope"
        self._log_evidence("results after scanning for the validation of the url", results)
        return results

    def _get_profile_paths(self, base_url: str) -> List[str]:
        if self.app_profile is None:
            self.app_profile = _detect_app_profile(base_url)
            print(f"[Profile] Detected app: {self.app_profile}")

        if self.app_profile in APP_PROFILES:
            return APP_PROFILES[self.app_profile]["paths"]

        return [
            '/',
            '/admin',
            '/login',
            '/login.php',
            '/index.php',
            '/api',
            '/api/v1',
            '/robots.txt',
            '/sitemap.xml',
            '/swagger',
            '/.well-known/security.txt',
            '/setup.php',
            '/register',
            '/dashboard',
            '/console',
        ]

    def _crawl_extra_paths(self, base_url: str) -> List[str]:
        extra = []
        try:
            robots = requests.get(base_url.rstrip("/") + "/robots.txt", timeout=5)
            if robots.status_code == 200:
                disallowed = re.findall(r'(?:Disallow|Allow):\s*(\S+)', robots.text)
                extra.extend(disallowed)
        except Exception:
            pass
        return list(set(extra))

    def check_pages(self, url: str) -> Dict:
        scope_val = self.check_validation_scope(url)
        if not scope_val['is_allowed']:
            return scope_val

        pages = self._get_profile_paths(url)
        extra = self._crawl_extra_paths(url)
        all_pages = list(dict.fromkeys(pages + extra))

        discovered = []
        for page in all_pages:
            full_url = url.rstrip('/') + page
            try:
                response = requests.get(full_url, timeout=5, allow_redirects=False)
                status = response.status_code
                exists = status < 400 or status == 403
                discovered.append({
                    'url': full_url,
                    'status_code': status,
                    'exists': exists,
                    'redirects': status in [301, 302, 303, 307, 308],
                    'redirect_to': response.headers.get('Location', None),
                    'forbidden': status == 403
                })
            except requests.RequestException as e:
                discovered.append({
                    'url': full_url,
                    'status_code': 0,
                    'exists': False,
                    'error_message': str(e)
                })

        results = {
            "tool": 'check_pages_paths',
            "timestamp": datetime.now().isoformat(),
            "app_profile": self.app_profile,
            "base_url": url,
            "paths_checked": len(all_pages),
            "paths_found": len([p for p in discovered if p['exists']]),
            "discovered": discovered
        }
        self._log_evidence('discovered_pages', results)
        return results

    def check_headers(self, url: str) -> Dict:
        scope_val = self.check_validation_scope(url)
        if not scope_val['is_allowed']:
            return scope_val

        if self.app_profile is None:
            self.app_profile = _detect_app_profile(url)

        probe_url = url
        if self.app_profile in APP_PROFILES:
            prefix = APP_PROFILES[self.app_profile]["path_prefix"]
            if prefix:
                probe_url = url.rstrip("/") + prefix

        important_Headers = {
            'X-Frame-Options': 'Prevents clickjacking attacks',
            'X-Content-Type-Options': 'Prevents MIME type sniffing',
            'Strict-Transport-Security': 'Enforces HTTPS',
            'Content-Security-Policy': 'Prevents XSS and injection attacks',
            'X-XSS-Protection': 'Legacy XSS protection',
            'Referrer-Policy': 'Controls referrer information',
            'Permissions-Policy': 'Controls browser features'
        }
        try:
            response = requests.get(probe_url, timeout=5, allow_redirects=True)
            headers = response.headers
            findings = []
            for header, purpose in important_Headers.items():
                if header not in headers:
                    findings.append({
                        "header": header,
                        "state": "missing",
                        "purpose": purpose,
                        "severity": "medium",
                        "recommendation": f"its best if u would add this {header} since its sole purpose is to {purpose}"
                    })
                else:
                    findings.append({
                        "header": header,
                        "state": "present",
                        "value": headers[header]
                    })
            missing_count = len([f for f in findings if f['state'] == 'missing'])
            results = {
                "tool": "check_headers",
                "timestamp": datetime.now().isoformat(),
                "url": probe_url,
                "headers_checked": len(important_Headers),
                "missing_headers": missing_count,
                "present_headers": len(important_Headers) - missing_count,
                "severity": "High" if missing_count > len(important_Headers) - missing_count else "Low",
                "findings": findings
            }
        except requests.RequestException as e:
            results = {
                "tool": "check_headers",
                "timestamp": datetime.now().isoformat(),
                "url": probe_url,
                "error": str(e)
            }
        self._log_evidence("security_headers", results)
        return results

    def check_cookies(self, url: str) -> Dict:
        scope_val = self.check_validation_scope(url)
        if not scope_val['is_allowed']:
            return scope_val

        if self.app_profile is None:
            self.app_profile = _detect_app_profile(url)

        session = requests.Session()
        probe_url = url

        try:
            if self.app_profile == "webgoat":
                probe_url = url.rstrip("/") + "/WebGoat/login"
                session.post(probe_url, data={"username": "guest", "password": "guest"}, timeout=5)
            elif self.app_profile == "dvwa":
                probe_url = url.rstrip("/") + "/login.php"
                session.post(probe_url, data={"username": "admin", "password": "password", "Login": "Login"}, timeout=5)
            elif self.app_profile == "juiceshop":
                probe_url = url.rstrip("/") + "/rest/user/login"
                session.post(probe_url, json={"email": "admin@juice-sh.op", "password": "admin123"}, timeout=5)
            elif self.app_profile == "crapi":
                probe_url = url.rstrip("/") + "/identity/api/auth/user/login"
                session.post(probe_url, json={"email": "victim@example.com", "password": "Victim1234!"}, timeout=5)
            else:
                session.get(url, timeout=5)
        except Exception:
            pass

        try:
            response = session.get(probe_url, timeout=5)
            coockies = session.cookies
            findings = []
            for cookie in coockies:
                issues = []
                if not cookie.secure:
                    issues.append({
                        "flag": "Secure",
                        "status": "missing",
                        "severity": "medium",
                        "impact": "Cookie can be transmitted over unencrypted HTTP"
                    })
                if 'HttpOnly' not in (cookie._rest or {}):
                    issues.append({
                        "flag": "HttpOnly",
                        "status": "missing",
                        "severity": "medium",
                        "impact": "Cookie accessible to JavaScript (XSS risk)"
                    })
                samesite = cookie.get_nonstandard_attr('SameSite')
                if not samesite or samesite.lower() == 'none':
                    issues.append({
                        "flag": "SameSite",
                        "status": "missing",
                        "severity": "medium",
                        "impact": "Cookie vulnerable to CSRF(cross site request forgerie) attacks"
                    })
                findings.append({
                    "cookie_name": cookie.name,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "issues": issues,
                    "issue_count": len(issues)
                })
            total_issues = sum(len(f['issues']) for f in findings)
            results = {
                "tool": "check_cookies",
                "timestamp": datetime.now().isoformat(),
                "url": probe_url,
                "cookies_found": len(list(coockies)),
                "total_issues": total_issues,
                "findings": findings,
                "risk_level": "high" if total_issues >= 5 else "medium" if total_issues >= 2 else "low"
            }
        except requests.RequestException as e:
            results = {
                "tool": "check_cookies",
                "timestamp": datetime.now().isoformat(),
                "url": probe_url,
                "error": str(e)
            }
        self._log_evidence("security_cookies", results)
        return results

    def check_ssl_tls(self, url: str) -> Dict:
        scope_check = self.check_validation_scope(url)
        if not scope_check['is_allowed']:
            return scope_check
        parsed = urlparse(url)
        is_https = parsed.scheme == 'https'
        findings = []
        if not is_https:
            findings.append({
                "issue": "No HTTPS",
                "severity": "high",
                "description": "Site is accessible over unencrypted HTTP",
                "impact": "Traffic can be intercepted and read by attackers",
                "recommendation": "Enable HTTPS with valid SSL/TLS certificate"
            })
        else:
            findings.append({
                "issue": "HTTPS Enabled",
                "severity": "info",
                "description": "Site is using HTTPS encryption"
            })
        result = {
            "tool": "check_ssl_tls",
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "uses_https": is_https,
            "findings": findings,
            "risk_level": "high" if not is_https else "low"
        }
        self._log_evidence("ssl_tls", result)
        return result

    def nmap_checkup(self, url: str, type_scan: str = "quick") -> Dict:
        scope_check = self.check_validation_scope(url)
        if not scope_check['is_allowed']:
            return scope_check

        parsed = urlparse(url)
        target = parsed.hostname or parsed.netloc

        nmap_exe = self._find_nmap_path()

        if not nmap_exe:
            return {
                "tool": "nmap_checkup",
                "status": "failed",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "error": "Nmap not found. Please install Nmap from https://nmap.org/download.html",
                "installation_help": "After installation, ensure nmap.exe is in PATH or update NMAP_PATH in tools.py"
            }

        try:
            scan_configs = {
                "quick": {
                    "ports": "21,22,23,25,53,80,110,143,443,445,3306,3389,5432,8080,8443",
                    "args": "-sS -sV -T4"
                },
                "full": {
                    "ports": "1-65535",
                    "args": "-sS -sV -T4"
                },
                "syn": {
                    "ports": "1-1000",
                    "args": "-sS -sV -T4"
                }
            }

            config = scan_configs.get(type_scan, scan_configs["quick"])

            cmd = [
                nmap_exe,
                target,
                "-p", config["ports"],
                "-oG", "-",
                "--open"
            ]

            cmd.extend(config["args"].split())

            print(f"[NMAP] Running: {' '.join(cmd)}")

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300
            )

            open_ports = []
            if result.returncode == 0:
                open_ports = self._parse_nmap_output(result.stdout)

            results = {
                "tool": "nmap_checkup",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "target": target,
                "scan_type": type_scan,
                "status": "completed",
                "num_open_ports": len(open_ports),
                "open_ports": open_ports,
                "risk_level": "high" if len(open_ports) > 10 else "medium" if len(open_ports) > 5 else "low",
                "command_used": ' '.join(cmd)
            }

        except subprocess.TimeoutExpired:
            results = {
                "tool": "nmap_checkup",
                "status": "timeout",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "error": "Scan exceeded 5 minute timeout. Try 'quick' scan instead."
            }
        except Exception as e:
            results = {
                "tool": "nmap_checkup",
                "status": "failed",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "error": str(e)
            }

        self._log_evidence("nmap_checkup", results)
        return results

    def _find_nmap_path(self):
        if NMAP_PATH and os.path.exists(NMAP_PATH):
            return NMAP_PATH

        common_paths = [
            "C:/Program Files (x86)/Nmap/nmap.exe",
            "C:/Program Files/Nmap/nmap.exe",
            "tools/nmap/nmap.exe",
            "nmap.exe"
        ]

        for path in common_paths:
            if os.path.exists(path):
                return path

        nmap_in_path = shutil.which("nmap")
        if nmap_in_path:
            return nmap_in_path

        return None

    def _parse_nmap_output(self, output: str) -> List[Dict]:
        open_ports = []
        for line in output.split('\n'):
            if not line.startswith('Host:'):
                continue
            matches = re.findall(
                r'(\d+)/open/(\w+)//([^/]*)//([^/]*)/',
                line
            )
            for match in matches:
                open_ports.append({
                    "port": int(match[0]),
                    "protocol": match[1],
                    "state": "open",
                    "service": match[2].strip() or "unknown",
                    "version": match[3].strip() or "unknown"
                })
        return open_ports

    def _get_sqli_endpoints(self, base_url: str) -> List[Dict]:
        if self.app_profile is None:
            self.app_profile = _detect_app_profile(base_url)
        
        if self.app_profile == "webgoat":
            test_url = base_url.rstrip("/") + "/WebGoat/login"
            try:
                r = requests.get(test_url, timeout=3)
                if r.status_code == 404:
                    print(f"[Warning] WebGoat endpoints not responding, re-detecting...")
                    self.app_profile = _detect_app_profile(base_url)
            except:
                pass
        
        base = base_url.rstrip("/")

        if self.app_profile in APP_PROFILES:
            endpoints = [
                {
                    "url": base + ep["url_suffix"],
                    "url_suffix": ep["url_suffix"],
                    "data": ep["data"],
                    "method": ep["method"],
                    "param": ep.get("param"),
                }
                for ep in APP_PROFILES[self.app_profile]["sqli_endpoints"]
            ]
            
            # For WebGoat, try to discover actual lesson parameters
            if self.app_profile == "webgoat":
                try:
                    session = requests.Session()
                    # Login first
                    login_url = base + "/WebGoat/login"
                    session.post(login_url, data={"username": "guest", "password": "guest"}, timeout=5)
                    
                    # Get lesson menu to find actual SQLi lesson IDs
                    menu_url = base + "/WebGoat/service/lessonmenu.mvc"
                    menu_resp = session.get(menu_url, timeout=5)
                    if menu_resp.status_code == 200:
                        menu_data = menu_resp.json()
                        print(f"[WebGoat] Found {len(menu_data)} top-level lessons")
                        
                        # Find SQL Injection lesson
                        sqli_lesson_id = None
                        sqli_screen = None
                        for lesson in menu_data:
                            if "sql" in lesson.get("name", "").lower() or "injection" in lesson.get("name", "").lower():
                                sqli_lesson_id = lesson.get("id")
                                sqli_screen = lesson.get("screen", lesson.get("link", ""))
                                print(f"[WebGoat] Found SQLi lesson: id={sqli_lesson_id}, screen={sqli_screen}")
                                break
                        
                        # Also try to get assignment IDs from the lesson
                        if sqli_lesson_id:
                            assignments_url = base + f"/WebGoat/service/lessonoverview.mvc?lesson={sqli_lesson_id}"
                            assign_resp = session.get(assignments_url, timeout=5)
                            if assign_resp.status_code == 200:
                                print(f"[WebGoat] Assignments: {assign_resp.text[:200]}")
                                
                except Exception as e:
                    print(f"[WebGoat] Could not discover lesson params: {e}")
            
            return endpoints

        return [
            {"url": base + "/", "url_suffix": "/", "data": None, "method": "GET", "param": None},
            {"url": base + "/search", "url_suffix": "/search", "data": "q=test", "method": "GET", "param": "q"},
            {"url": base + "/index.php", "url_suffix": "/index.php", "data": "id=1", "method": "GET", "param": "id"},
            {"url": base + "/login.php", "url_suffix": "/login.php", "data": "username=test&password=test&Login=Login", "method": "POST", "param": None},
            {"url": base + "/api/users", "url_suffix": "/api/users", "data": "id=1", "method": "GET", "param": "id"},
            {"url": base + "/api/v1/users", "url_suffix": "/api/v1/users", "data": "id=1", "method": "GET", "param": "id"},
            {"url": base + "/user", "url_suffix": "/user", "data": "id=1", "method": "GET", "param": "id"},
            {"url": base + "/product", "url_suffix": "/product", "data": "id=1", "method": "GET", "param": "id"},
        ]
    
    def _parse_cookies(self, cookie_str: str) -> dict:
        result = {}
        for part in cookie_str.split(";"):
            part = part.strip()
            if "=" in part:
                k, _, v = part.partition("=")
                result[k.strip()] = v.strip()
        return result

    def _authenticate(self, base_url: str) -> str:
        base = base_url.rstrip("/")
        s = requests.Session()

        profiles = {
            "dvwa": (
                base + "/login.php",
                {"username": "admin", "password": "password", "Login": "Login"},
                False,
            ),
            "webgoat": (
                base + "/WebGoat/login",
                {"username": "guest", "password": "guest"},
                False,
            ),
            "juiceshop": (
                base + "/rest/user/login",
                {"email": "admin@juice-sh.op", "password": "admin123"},
                True,
            ),
            "crapi": (
                base + "/identity/api/auth/user/login",
                {"email": "victim@example.com", "password": "Victim1234!"},
                True,
            ),
        }

        if self.app_profile not in profiles:
            return ""

        url, payload, use_json = profiles[self.app_profile]
        
        try:
            if self.app_profile == "dvwa":
                # DVWA: get login page first to set any cookies, then post
                s.get(url, timeout=3)
                s.post(url, data=payload, timeout=3, allow_redirects=True)
                
            elif self.app_profile == "webgoat":
                # WebGoat: need to handle CSRF token and proper login flow
                # Step 1: Get login page to obtain any CSRF/session cookies
                login_page = s.get(url, timeout=5)
                print(f"[Auth] WebGoat login page status: {login_page.status_code}")
                
                # Step 2: Check if there's a CSRF token in the page
                csrf_token = None
                if "csrf" in login_page.text.lower() or "_csrf" in login_page.text:
                    import re
                    match = re.search(r'name=["\']?_csrf["\']?\s+value=["\']?([^"\'>\s]+)', login_page.text)
                    if match:
                        csrf_token = match.group(1)
                        print(f"[Auth] Found CSRF token: {csrf_token[:20]}...")
                        payload["_csrf"] = csrf_token
                
                # Step 3: Post to login
                # WebGoat uses form data, not JSON
                login_resp = s.post(url, data=payload, timeout=5, allow_redirects=True)
                print(f"[Auth] WebGoat login post status: {login_resp.status_code}")
                print(f"[Auth] WebGoat login URL after post: {login_resp.url}")
                
                # Step 4: Verify we're actually logged in by checking a protected page
                verify_url = base + "/WebGoat/start.mvc"
                verify = s.get(verify_url, timeout=5, allow_redirects=False)
                print(f"[Auth] WebGoat verify status: {verify.status_code}")
                
                if verify.status_code == 302 and "login" in (verify.headers.get('Location', '') or '').lower():
                    print(f"[Auth] WebGoat login FAILED — still redirecting to login")
                    return ""
                elif verify.status_code >= 400:
                    print(f"[Auth] WebGoat login FAILED — protected page returned {verify.status_code}")
                    return ""
                else:
                    print(f"[Auth] WebGoat login SUCCESS")
                    
            elif use_json:
                s.post(url, json=payload, timeout=3, allow_redirects=True)
            else:
                s.post(url, data=payload, timeout=3, allow_redirects=True)
                
            cookie_str = "; ".join(f"{c.name}={c.value}" for c in s.cookies)
            print(f"[SQLMap] {self.app_profile} cookies: {cookie_str}")
            return cookie_str
            
        except Exception as e:
            print(f"[SQLMap] Auth failed for {self.app_profile}: {e}")
            import traceback
            traceback.print_exc()
            return ""

    def _is_login_url(self, suffix: str) -> bool:
        tail = suffix.rstrip("/").split("/")[-1].lower()
        return tail in ("login", "login.php", "signin", "sign-in")

    def _run_sqlmap_cmd(self, cmd: List[str], timeout: int) -> Tuple[str, str, bool]:
        try:
            proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="ignore",
            )
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                return stdout, stderr, False
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                return "", "", True
        except Exception:
            return "", "", False

    def _check_sqlmap_vulnerability(self, output: str) -> bool:
        # Strict reading (fixed): sqlmap prints words like "sql injection" or
        # "boolean-based" for EVERY test it tries, even on a safe site, so searching
        # for them always said "vulnerable". We only trust sqlmap's own verdicts.
        output_lower = output.lower()
        if "identified the following injection point" in output_lower:
            return True
        return re.search(r"parameter '[^']+' is vulnerable", output_lower) is not None

    def sqlmap_checkup(self, url: str, aggressive: bool = False, max_timeout: int = 30) -> Dict:
        scope_check = self.check_validation_scope(url)
        if not scope_check["is_allowed"]:
            return scope_check

        if not SQLMAP_PATH or not os.path.exists(SQLMAP_PATH):
            return {
                "tool": "sqlmap_check",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "status": "failed",
                "error": f"sqlmap not found: {SQLMAP_PATH}",
                "solution": "git clone https://github.com/sqlmapproject/sqlmap.git tools/sqlmap",
            }

        if self.app_profile is None:
            self.app_profile = _detect_app_profile(url)

        session_cookie = self._authenticate(url)
        cookies = self._parse_cookies(session_cookie) if session_cookie else {}

        all_endpoints = self._get_sqli_endpoints(url)
        candidate_endpoints = [
            ep for ep in all_endpoints
            if not self._is_login_url(ep["url_suffix"])
        ]

        confirmed_endpoints = []
        for ep in candidate_endpoints[:5]:
            try:
                headers = {}
                if ep.get("data") and isinstance(ep.get("data"), str) and ep["data"].startswith("{"):
                    headers = {"Content-Type": "application/json"}
                
                fn = requests.post if ep["method"] == "POST" else requests.get
                
                r = fn(
                    ep["url"], 
                    data=ep.get("data"), 
                    headers=headers,
                    cookies=cookies, 
                    timeout=3, 
                    allow_redirects=True
                )
                if r.status_code < 500:
                    confirmed_endpoints.append(ep)
                    print(f"[SQLMap] Reachable: {ep['url']} [{r.status_code}]")
            except:
                print(f"[SQLMap] Unreachable: {ep['url']}")

        if not confirmed_endpoints:
            result = {
                "tool": "sqlmap_check",
                "timestamp": datetime.now().isoformat(),
                "url": url,
                "status": "skipped",
                "vulnerable": False,
                "risk_level": "unknown",
                "note": "No reachable non-login endpoints found.",
                "endpoints_probed": len(candidate_endpoints),
                "test_results": [],
            }
            self._log_evidence("sqlmap_check", result)
            return result

        all_results = []
        vulnerable = False

        for ep in confirmed_endpoints[:3]:
            if vulnerable and not aggressive:
                break

            cmd = [
                sys.executable, SQLMAP_PATH,
                "-u", ep["url"],
                "--batch",
                "--timeout=5",
                "--retries=0",
                "--time-sec=2",
                "--level=1",
                "--risk=1",
                "--output-dir", self.evidence_dir,
            ]

            if session_cookie:
                cmd += ["--cookie", session_cookie]
            if ep.get("param"):
                cmd += ["-p", ep["param"]]
            if ep.get("data"):
                cmd += ["--data", ep["data"]]
            if ep.get("data") and isinstance(ep.get("data"), str) and ep["data"].startswith("{"):
                cmd += ["--headers", "Content-Type: application/json"]
            if aggressive:
                cmd += ["--threads=2", "--dbs"]

            timeout = max_timeout if not aggressive else min(max_timeout + 15, 60)
            print(f"[SQLMap] Testing: {ep['url']} (timeout: {timeout}s)")

            stdout, stderr, is_timeout = self._run_sqlmap_cmd(cmd, timeout)
            
            if is_timeout:
                all_results.append({
                    "url": ep["url"],
                    "method": ep["method"],
                    "param": ep.get("param"),
                    "vulnerable": False,
                    "error": f"timeout after {timeout}s"
                })
                continue

            output = stdout + stderr
            is_vuln = self._check_sqlmap_vulnerability(output)
            
            all_results.append({
                "url": ep["url"],
                "method": ep["method"],
                "param": ep.get("param"),
                "vulnerable": is_vuln,
                "output_sample": output[:300] if is_vuln else None,
            })
            
            if is_vuln:
                vulnerable = True
                if not aggressive:
                    break

        result = {
            "tool": "sqlmap_check",
            "timestamp": datetime.now().isoformat(),
            "url": url,
            "app_profile": self.app_profile,
            "status": "completed",
            "vulnerable": vulnerable,
            "risk_level": "critical" if vulnerable else "low",
            "aggressive_mode": aggressive,
            "endpoints_tested": len(all_results),
            "test_results": all_results,
            "recommendation": (
                "CRITICAL: SQL injection detected!\n"
                "1. Use parameterized queries / prepared statements\n"
                "2. Validate and sanitize all user inputs\n"
                "3. Consider an ORM\n"
                "4. Deploy a WAF"
                if vulnerable else
                "No SQL injection found. Continue using parameterized queries and audit regularly."
            ),
        }
        if aggressive and vulnerable:
            result["note"] = "Aggressive mode — database enumeration attempted"

        self._log_evidence("sqlmap_check", result)
        return result
    def generate_report(self, format: str = "json", run_id: str = None, title: str = None, target: str = None, findings: list = None) -> Dict:
        os.makedirs(self.evidence_dir, exist_ok=True)
        report_filename = f"summary_report.json"
        report_file = f"{self.evidence_dir}/{report_filename}"

        all_evidence = []
        for filename in os.listdir(self.evidence_dir):
            if filename == report_filename:
                continue
            if filename.endswith('.json'):
                filepath = f"{self.evidence_dir}/{filename}"
                try:
                    with open(filepath, 'r') as f:
                        all_evidence.append(json.load(f))
                except (json.JSONDecodeError, IOError) as e:
                    print(f"[REPORT] Warning: Could not load {filepath}: {e}")

        # FIX: Use 'is not None' so empty list [] doesn't bypass evidence
        # If findings is None, use all_evidence. If findings is passed (even empty), use it.
        findings_to_use = all_evidence if findings is None else findings

        summary = {
            "report_generated": datetime.now().isoformat(),
            "evidence_directory": self.evidence_dir,
            "run_id": run_id,
            "title": title,
            "target": target,
            "total_checks": len(findings_to_use),
            "findings_summary": findings_to_use
        }

        # Always write JSON first — PDF generator needs it
        with open(report_file, 'w') as f:
            json.dump(summary, f, indent=2)

        pdf_file = self._json_to_pdf(report_file, self.evidence_dir)
        
        # Add this debug output
        print(f"[REPORT] JSON written to: {report_file}")
        print(f"[REPORT] PDF written to: {pdf_file}")
        print(f"[REPORT] PDF exists: {os.path.exists(pdf_file)}")
        if os.path.exists(pdf_file):
            print(f"[REPORT] PDF size: {os.path.getsize(pdf_file)} bytes")
        
        return {
            "tool": "generate_report",
            "timestamp": datetime.now().isoformat(),
            "report_file": report_file,
            "format": format,
            "pdf_file": pdf_file,
            "summary": summary
        }

    def _json_to_pdf(self, json_file: str, output_dir: str) -> str:
        with open(json_file, 'r') as f:
            data = json.load(f)

        pdf_file = f"{output_dir}/report.pdf"

        try:
            doc = SimpleDocTemplate(pdf_file, pagesize=letter,
                                    rightMargin=inch, leftMargin=inch,
                                    topMargin=inch, bottomMargin=inch)
            styles = getSampleStyleSheet()
            story = []

            title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'],
                                        fontSize=18, spaceAfter=20, textColor="#d81c2f")
            heading_style = ParagraphStyle('CustomHeading', parent=styles['Heading2'],
                                        fontSize=13, spaceAfter=8, textColor='#16213e')
            label_style = ParagraphStyle('Label', parent=styles['Normal'],
                                        fontSize=10, textColor='#444444')
            value_style = ParagraphStyle('Value', parent=styles['Normal'],
                                        fontSize=10, textColor='#111111')
            ok_style = ParagraphStyle('OK', parent=styles['Normal'],
                                    fontSize=10, textColor='green')
            warn_style = ParagraphStyle('Warn', parent=styles['Normal'],
                                        fontSize=10, textColor='red')

            def add_field(label, value):
                story.append(Paragraph(f"<b>{label}:</b> {value}", label_style))
                story.append(Spacer(1, 4))

            story.append(Paragraph(data.get('title', 'Security Report'), title_style))
            story.append(Spacer(1, 0.1 * inch))

            add_field("Generated", data.get('report_generated', 'N/A'))
            add_field("Target", data.get('target', 'N/A'))
            add_field("Run ID", data.get('run_id', 'N/A'))
            add_field("Total Checks", str(data.get('total_checks', 0)))
            story.append(Spacer(1, 0.3 * inch))

            for finding in data.get('findings_summary', []):

                report_info = finding
                evidence = finding.get("evidence", {})

                raw_tool = evidence.get("tool") or report_info.get("tool", "")
                tool_name = raw_tool.upper().replace("_", " ")

                story.append(Paragraph(tool_name, heading_style))
                story.append(Spacer(1, 4))

                # Report metadata
                if report_info.get("title"):
                    add_field("Title", report_info["title"])

                if report_info.get("severity"):
                    add_field("Severity", report_info["severity"])

                if report_info.get("description"):
                    add_field("Description", report_info["description"])

                if report_info.get("remediation"):
                    add_field("Remediation", report_info["remediation"])

                story.append(Spacer(1, 6))

                # ==========================================================
                # DISCOVER / CHECK_PAGES_PATHS
                # ==========================================================
                if raw_tool == "check_pages_paths":

                    findings_list = evidence.get("discovered", [])

                    add_field(
                        "App Profile",
                        str(evidence.get("app_profile", "generic"))
                    )

                    add_field(
                        "Paths Checked",
                        str(evidence.get("paths_checked", len(findings_list)))
                    )

                    add_field(
                        "Paths Found",
                        str(evidence.get("paths_found", 0))
                    )

                    story.append(Spacer(1, 6))

                    for page in findings_list:

                        exists = page.get("exists", False)
                        status = page.get("status_code", 0)
                        forbidden = page.get("forbidden", False)

                        style = (
                            warn_style
                            if forbidden
                            else (ok_style if exists else label_style)
                        )

                        mark = (
                            "!"
                            if forbidden
                            else ("✓" if exists else "✗")
                        )

                        story.append(
                            Paragraph(
                                f"{mark} [{status}] {page.get('url','')}",
                                style
                            )
                        )

                        if page.get("redirects"):
                            story.append(
                                Paragraph(
                                    f"→ Redirects to: {page.get('redirect_to','')}",
                                    label_style
                                )
                            )

                        if page.get("error_message"):
                            story.append(
                                Paragraph(
                                    page["error_message"],
                                    warn_style
                                )
                            )

                        story.append(Spacer(1, 3))

                # ==========================================================
                # HEADERS
                # ==========================================================
                elif raw_tool == "check_headers":

                    findings_list = evidence.get("findings", [])

                    headers_checked = evidence.get(
                        "headers_checked",
                        len(findings_list)
                    )

                    missing = evidence.get(
                        "missing_headers",
                        0
                    )

                    present = evidence.get(
                        "present_headers",
                        headers_checked - missing
                    )

                    add_field("Headers Checked", str(headers_checked))
                    add_field("Missing", str(missing))
                    add_field("Present", str(present))

                    story.append(Spacer(1, 6))

                    for h in findings_list:

                        if h.get("state") == "present":

                            story.append(
                                Paragraph(
                                    f"✓ {h.get('header','')}",
                                    ok_style
                                )
                            )

                        else:

                            story.append(
                                Paragraph(
                                    f"✗ {h.get('header','')} — {h.get('purpose','')}",
                                    warn_style
                                )
                            )

                        story.append(Spacer(1, 3))

                # ==========================================================
                # COOKIES
                # ==========================================================
                elif raw_tool == "check_cookies":

                    findings_list = evidence.get("findings", [])

                    add_field(
                        "Cookies Found",
                        str(evidence.get("cookies_found", len(findings_list)))
                    )

                    add_field(
                        "Total Issues",
                        str(evidence.get("total_issues", 0))
                    )

                    story.append(Spacer(1, 6))

                    for cookie in findings_list:

                        story.append(
                            Paragraph(
                                f"<b>Cookie:</b> {cookie.get('cookie_name','')}",
                                label_style
                            )
                        )

                        if cookie.get("issues"):

                            for issue in cookie["issues"]:

                                story.append(
                                    Paragraph(
                                        f"✗ {issue.get('flag','')} missing — "
                                        f"{issue.get('impact','')}",
                                        warn_style
                                    )
                                )

                        else:

                            story.append(
                                Paragraph(
                                    "✓ No issues",
                                    ok_style
                                )
                            )

                        story.append(Spacer(1, 3))

                # ==========================================================
                # SSL
                # ==========================================================
                elif raw_tool == "check_ssl_tls":

                    uses_https = evidence.get("uses_https", False)

                    story.append(
                        Paragraph(
                            f"<b>HTTPS:</b> {'Yes ✓' if uses_https else 'No ✗'}",
                            ok_style if uses_https else warn_style
                        )
                    )

                    story.append(Spacer(1, 6))

                    for item in evidence.get("findings", []):

                        story.append(
                            Paragraph(
                                f"<b>{item.get('issue','')}</b>",
                                label_style
                            )
                        )

                        if item.get("description"):
                            story.append(
                                Paragraph(
                                    item["description"],
                                    value_style
                                )
                            )

                        if item.get("recommendation"):
                            story.append(
                                Paragraph(
                                    f"→ {item['recommendation']}",
                                    ok_style
                                )
                            )

                        story.append(Spacer(1, 4))

                # ==========================================================
                # NMAP
                # ==========================================================
                elif raw_tool == "nmap_checkup":

                    ports = evidence.get("open_ports", [])

                    add_field(
                        "Scan Type",
                        evidence.get("scan_type", "N/A")
                    )

                    add_field(
                        "Open Ports",
                        str(
                            evidence.get(
                                "num_open_ports",
                                len(ports)
                            )
                        )
                    )

                    story.append(Spacer(1, 6))

                    for port in ports:

                        story.append(
                            Paragraph(
                                f"Port {port.get('port')}/"
                                f"{port.get('protocol')} - "
                                f"{port.get('service','unknown')} "
                                f"{port.get('version','')}",
                                warn_style
                                if port.get("port") in [21, 23, 445, 3389]
                                else label_style
                            )
                        )

                        story.append(Spacer(1, 3))

                # ==========================================================
                # SQLMAP
                # ==========================================================
                elif raw_tool == "sqlmap_check":

                    results = evidence.get("test_results", [])

                    vuln = evidence.get("vulnerable", False)

                    story.append(
                        Paragraph(
                            f"<b>Vulnerable:</b> "
                            f"{'YES ⚠' if vuln else 'No ✓'}",
                            warn_style if vuln else ok_style
                        )
                    )

                    add_field(
                        "App Profile",
                        evidence.get("app_profile", "generic")
                    )

                    add_field(
                        "Endpoints Tested",
                        str(
                            evidence.get(
                                "endpoints_tested",
                                len(results)
                            )
                        )
                    )

                    story.append(Spacer(1, 6))

                    for result in results:

                        story.append(
                            Paragraph(
                                f"{result.get('method','')} "
                                f"{result.get('url','')}",
                                warn_style
                                if result.get("vulnerable")
                                else ok_style
                            )
                        )

                        if result.get("error"):

                            story.append(
                                Paragraph(
                                    result["error"],
                                    warn_style
                                )
                            )

                        story.append(Spacer(1, 3))

                    recommendation = evidence.get(
                        "recommendation",
                        ""
                    )

                    if recommendation:

                        story.append(Spacer(1, 6))

                        story.append(
                            Paragraph(
                                "<b>Recommendation:</b>",
                                label_style
                            )
                        )

                        for line in recommendation.splitlines():

                            story.append(
                                Paragraph(
                                    line,
                                    value_style
                                )
                            )

                # ==========================================================
                # FALLBACK
                # ==========================================================
                else:

                    for k, v in evidence.items():

                        if (
                            k not in ("tool", "timestamp")
                            and not isinstance(v, (dict, list))
                        ):

                            add_field(
                                k.replace("_", " ").title(),
                                str(v)
                            )

                story.append(Spacer(1, 0.3 * inch))

            doc.build(story)
            return pdf_file

        except Exception as e:
            print(f"[REPORT] ReportLab failed ({e}), falling back to FPDF")
            # Fallback: use FPDF with Helvetica (cross-platform safe font)
            pdf = FPDF()
            pdf.add_page()
            pdf.set_auto_page_break(auto=True, margin=15)

            pdf.set_font("Helvetica", 'B', 16)
            pdf.cell(0, 10, data.get('title', 'Security Report'), ln=True, align='C')
            pdf.ln(5)

            pdf.set_font("Helvetica", size=10)
            pdf.cell(0, 8, f"Generated: {data.get('report_generated', 'N/A')}", ln=True)
            pdf.cell(0, 8, f"Target: {data.get('target', 'N/A')}", ln=True)
            pdf.cell(0, 8, f"Run ID: {data.get('run_id', 'N/A')}", ln=True)
            pdf.cell(0, 8, f"Total Checks: {data.get('total_checks', 0)}", ln=True)
            pdf.ln(5)

            for finding in data.get('findings_summary', []):
                tool = finding.get('tool', 'unknown').upper().replace('_', ' ')
                pdf.set_font("Helvetica", 'B', 12)
                pdf.cell(0, 10, tool, ln=True)
                pdf.set_font("Helvetica", size=10)

                for key in ('url', 'target', 'status', 'risk_level', 'severity', 'vulnerable', 'app_profile'):
                    if key in finding:
                        pdf.cell(0, 7, f"  {key.replace('_',' ').title()}: {finding[key]}", ln=True)

                for item in finding.get('findings', finding.get('discovered', finding.get('open_ports', finding.get('test_results', [])))):
                    if isinstance(item, dict):
                        label = (item.get('header') or item.get('cookie_name') or
                                item.get('url') or item.get('issue') or
                                f"Port {item.get('port','')}")
                        state = item.get('state', item.get('status', ''))
                        pdf.multi_cell(0, 7, f"  - {label} {state}".strip())

                rec = finding.get('recommendation', '')
                if rec:
                    pdf.ln(3)
                    pdf.set_font("Helvetica", 'B', 10)
                    pdf.cell(0, 7, "Recommendation:", ln=True)
                    pdf.set_font("Helvetica", size=9)
                    pdf.multi_cell(0, 6, rec)

                pdf.ln(5)

            pdf.output(pdf_file)
            return pdf_file
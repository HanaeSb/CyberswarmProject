import asyncio
import json
import re
import subprocess
import sys
import uuid
import tempfile
from pathlib import Path
from urllib.parse import urlparse, urljoin, parse_qs

import requests

OLD_DIR = Path(__file__).resolve().parent.parent / "old"
KNOWN_VULNS = Path(__file__).resolve().parent.parent / "data" / "known_vulns.json"

# These tools build their own test URLs from the SITE ROOT (e.g. sqlmap_checkup adds
# /rest/products/search itself). If an LLM passes a deeper URL like
# http://localhost:3000/rest/products/search, they would test
# .../rest/products/search/rest/products/search and find nothing.
ROOT_URL_TOOLS = {"sqlmap_checkup", "discover"}

# sqlmap is first run with its lightest settings; if it finds nothing, it is run again
# with more payloads. Juice Shop's search needs level 3: the query is
# ((name LIKE '%q%' ...)), so the payload must close  ')  which level 1 never tries.
# risk stays <= 2: risk 3 adds OR payloads that can change data.
SQLMAP_LEVELS = [(1, 1), (3, 2)]
# Techniques: B = boolean-based, E = error-based, U = UNION. We leave out
# T (time-based) and S (stacked queries): on SQLite, time-based tests run very heavy
# queries; Juice Shop (one Node.js process) freezes on them and every next request
# times out, so sqlmap gives up before it can confirm anything.
SQLMAP_TECHNIQUES = "BEU"

# Phase 6: tools added here (not in old/MCPServer.py)
# Ports the Network agent scans by default: common services + our lab apps
# (3000 = Juice Shop, 8081 = DVWA, 8080 = WebGoat).
LAB_PORTS = "21,22,23,25,53,80,443,445,3000,3306,5432,6379,8080,8081,8443,27017"

# Phase 7, Remediation: fixes are tried on a THROWAWAY COPY of the lab app, never on
# the lab itself. The copy runs from the same Docker image, on its own port.
LAB_CONTAINER = "cyberswarm-juiceshop-1"
SANDBOX_NAME = "cyberswarm-sandbox"
SANDBOX_PORT = 3001
SANDBOX_URL = f"http://localhost:{SANDBOX_PORT}"
SEARCH_JS = "/juice-shop/build/routes/search.js"   # compiled search route inside the image

# The vulnerable line of Juice Shop's search (routes/search.ts): the user's text is
# pasted INTO the SQL string.
VULN_SEARCH_SQL = ("`SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR "
                   "description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`")
# The fixes the Remediation agent may apply. The LLM can only CHOOSE one of these:
# it never writes code or commands that we would run.
FIXES = {
    # Good fix: parameterized query. The SQL has a placeholder :crit and the user's
    # text is sent separately as a VALUE, so it can never change the SQL.
    "parameterize_search": ("`SELECT * FROM Products WHERE ((name LIKE :crit OR "
                            "description LIKE :crit) AND deletedAt IS NULL) ORDER BY name`, "
                            "{ replacements: { crit: '%' + criteria + '%' } }"),
    # Bad fix (kept on purpose): the injection disappears, but so does the search.
    # The health check must catch this.
    "disable_search": "`SELECT * FROM Products WHERE 1=0`",
}


def _docker(*args, timeout=120):
    """Run a docker command. Returns (exit code, output)."""
    try:
        r = subprocess.run(["docker", *args], capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL)
        return r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return 1, "docker not found"
    except subprocess.TimeoutExpired:
        return 1, f"docker {args[0]} took more than {timeout}s"


def _wait_until_up(url, seconds=120):
    """Juice Shop needs a few seconds to start: wait until its home page answers."""
    import time
    end = time.time() + seconds
    while time.time() < end:
        try:
            if requests.get(url, timeout=3).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(2)
    return False


EXTRA_TOOLS = [{
    "name": "cve_lookup",
    "description": ("Look up a product and its version in the offline list of known "
                    "vulnerabilities (CVEs). "
                    'params: {"product": "<e.g. OpenSSH>", "version": "<e.g. 9.6p1>"}'),
    "parameters": {"product": "string", "version": "string"},
}, {
    "name": "nmap_ports",
    "description": ("Scan the target host's ports with nmap and report open ports, the "
                    "service and its version. "
                    'params: {"url": "<target>", "ports": "<optional, e.g. 22,3306>"}'),
    "parameters": {"url": "string", "ports": "string"},
}, {
    "name": "crawl",
    "description": ("Explore the web app like a visitor (logging in first if needed) and "
                    "list the pages, forms and URL parameters found, i.e. the inputs that "
                    'could be tested. params: {"url": "<target>"}'),
    "parameters": {"url": "string"},
}, {
    "name": "sqlmap_endpoint",
    "description": ("Run sqlmap on ONE exact endpoint and parameter, to re-test a claim. "
                    'params: {"url": "<full endpoint url>", "param": "<parameter name>"}'),
    "parameters": {"url": "string", "param": "string"},
}, {
    "name": "sandbox_create",
    "description": "Start a throwaway copy of the lab app (same Docker image) to test a fix on.",
    "parameters": {},
}, {
    "name": "sandbox_apply",
    "description": ("Apply one fix from the list of allowed fixes to the throwaway copy. "
                    'params: {"fix": "parameterize_search|disable_search"}'),
    "parameters": {"fix": "string"},
}, {
    "name": "health_check",
    "description": ("Check that the app still works: home page answers and a normal "
                    'search returns products. params: {"url": "<app url>"}'),
    "parameters": {"url": "string"},
}]


def version_key(v: str) -> tuple:
    """'9.6p1' -> (9, 6, 1); '4.2.2' -> (4, 2, 2): numbers we can compare."""
    return tuple(int(n) for n in re.findall(r"\d+", str(v)))


def cve_lookup(product: str, version: str) -> dict:
    """Phase 7: which known CVEs affect this product at this version? (offline)"""
    result = {"tool": "cve_lookup", "product": product, "version": version}
    m = re.search(r"\d+(?:\.\d+)+(?:p\d+)?", str(version))   # "OpenSSH 9.6p1 Ubuntu" -> 9.6p1
    if not m:
        return {**result, "status": "failed", "error": "no version number found"}
    v = version_key(m.group())
    entries = json.loads(KNOWN_VULNS.read_text())["vulns"]
    matches = []
    for e in entries:
        if e["product"] not in str(product).lower():
            continue
        for r in e["affected"]:
            low = version_key(r["introduced"]) if r["introduced"] else ()
            if low <= v < version_key(r["fixed"]):
                matches.append({k: e[k] for k in ("cve", "name", "severity", "source")}
                               | {"affected_range": f"{r['introduced'] or 'any'} <= v < {r['fixed']}"})
    return {**result, "status": "completed", "version_checked": m.group(),
            "vulnerable": bool(matches), "cves": matches}


def site_root(url: str) -> str:
    """http://localhost:3000/rest/x?q=1 -> http://localhost:3000"""
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else url


def sqlmap_found_injection(output: str) -> bool:
    """Strict reading of sqlmap's output.

    sqlmap prints lines like "testing for SQL injection on GET parameter 'q'" for
    EVERY test, so searching the output for "sql injection" or "boolean-based"
    says yes even when nothing is injectable. We only trust sqlmap's own verdicts.
    """
    low = output.lower()
    if "identified the following injection point" in low:
        return True
    return bool(re.search(r"parameter '[^']+' is vulnerable", low))


class ToolGateway:
    """Async wrapper around the old MCPServer (tools.py). Reuses all its tools,
    and adds sqlmap_endpoint (Phase 6) so a validator can re-test one exact claim."""

    def __init__(self):
        if str(OLD_DIR) not in sys.path:
            sys.path.insert(0, str(OLD_DIR))
        from MCPServer import MCPServer  # old/MCPServer.py
        self.server = MCPServer()
        self.old_tools = sys.modules["tools"]   # old/tools.py, for SQLMAP_PATH
        self._sandbox_id = None
        self._sandbox_name = SANDBOX_NAME + "-" + uuid.uuid4().hex[:10]
        self._auth_cache = {}   # host -> cookie_str: DVWA/WebGoat login
        self._scan_cache = {}   # (root, discovery) -> full-scan result, reused in a run
        self.discovery = "crawl"   # "crawl" (find inputs) or "known" (profile list)

    async def call(self, tool: str, params: dict) -> dict:
        params = dict(params)
        if tool == "cve_lookup":   # offline: no network, no scope needed
            return cve_lookup(params.get("product", ""), params.get("version", ""))
        if tool == "nmap_ports":
            return await asyncio.to_thread(self.nmap_ports, params.get("url", ""),
                                           params.get("ports") or LAB_PORTS)
        if tool == "sqlmap_endpoint":
            return await asyncio.to_thread(self.sqlmap_endpoint, params.get("url", ""),
                                           params.get("param"))
        if tool == "sandbox_create":
            return await asyncio.to_thread(self.sandbox_create)
        if tool == "sandbox_apply":
            return await asyncio.to_thread(self.sandbox_apply, params.get("fix", ""))
        if tool == "health_check":
            return await asyncio.to_thread(self.health_check, params.get("url", SANDBOX_URL))
        if tool == "sqlmap_checkup":   # fixed version, see sqlmap_scan below
            return await asyncio.to_thread(self.sqlmap_scan, params.get("url", ""))
        if tool == "crawl":
            return await asyncio.to_thread(self.crawl, params.get("url", ""))
        if tool in ROOT_URL_TOOLS and "url" in params:
            asked = params["url"]
            params["url"] = site_root(asked)
            if params["url"] != asked:
                print(f"[Gateway] {tool}: {asked} -> {params['url']} (tool needs the site root)")
        # tools are blocking (requests, nmap, sqlmap) -> run in a thread
        return await asyncio.to_thread(self.server.call_tool, tool, params)

    def describe(self, names: list) -> list:
        tools = self.server.list_tools() + EXTRA_TOOLS
        return [t for t in tools if t["name"] in names]

    # ---------- Phase 7: port scan for the Network agent ----------

    def nmap_ports(self, url: str, ports: str = LAB_PORTS, timeout: int = 300) -> dict:
        """Like the old nmap_checkup, with two changes:
        - it scans the ports we ask for (the old "quick" list missed 3000 and 8081);
        - it uses -sT (normal TCP connection) instead of -sS, which needs
          administrator rights on Windows."""
        result = {"tool": "nmap_ports", "url": url, "ports_scanned": ports}
        scope = self.server.tools.check_validation_scope(url)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        nmap = self.server.tools._find_nmap_path()
        if not nmap:
            return {**result, "status": "failed",
                    "error": "nmap not found: install it from https://nmap.org/download.html"}
        host = urlparse(url).hostname or url
        cmd = [nmap, host, "-p", ports, "-sT", "-sV", "-T4", "--open", "-oG", "-"]
        print(f"[Gateway] nmap_ports: {' '.join(cmd)}")
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                 stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return {**result, "status": "timeout", "error": f"nmap took more than {timeout}s"}
        open_ports = self.server.tools._parse_nmap_output(out.stdout)
        result.update(status="completed" if out.returncode == 0 else "failed",
                      host=host, num_open_ports=len(open_ports), open_ports=open_ports)
        if out.returncode != 0:
            result["error"] = (out.stderr or "").strip()[-300:]
        self.server.tools._log_evidence("nmap_ports", result)
        return result

    # ---------- Step 1 (final runs): a sqlmap_checkup that really tests ----------

    SCAN_MAX_ENDPOINTS = 12  # cap on how many discovered inputs sqlmap tests in one scan

    def sqlmap_scan(self, url: str) -> dict:
        """Replaces the old sqlmap_checkup for the agents. The old tool had two bugs:
        - it said "vulnerable" whenever sqlmap's log contained words like
          "sql injection", which sqlmap prints for every test (even on a safe site);
        - it sent the search parameter as a POST body (--data "q=test"), so the real
          GET search was never tested.
        Here: the same candidate endpoints (from the app profile), each tested with
        sqlmap_endpoint, which reads sqlmap's verdict strictly."""
        root = site_root(url)
        result = {"tool": "sqlmap_check", "url": root}
        scope = self.server.tools.check_validation_scope(root)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        # Several agents (web, then the validator) ask for this full scan on the same
        # target in one run. sqlmap is deterministic, so the first scan's result is
        # reused instead of re-testing every endpoint again. This does NOT touch the
        # validator's per-endpoint re-test (sqlmap_endpoint), nor the remediation
        # re-test (a different target, the :3001 sandbox copy). Huge time saver on
        # WebGoat, which has ~12 POST endpoints to test.
        cache_key = (root, self.discovery)
        if cache_key in self._scan_cache:
            return {**self._scan_cache[cache_key], "cached": True}
        # Re-detect the app for THIS target: the old tools cache app_profile, so a
        # second target in the same process would otherwise reuse the first one's.
        from tools import _detect_app_profile
        try:
            self.server.tools.app_profile = _detect_app_profile(root)
        except Exception:
            self.server.tools.app_profile = None
        # A target that does not answer is NOT "not vulnerable": say the test failed
        try:
            requests.get(root, timeout=5)
        except requests.RequestException as e:
            return {**result, "status": "failed", "vulnerable": None,
                    "error": f"target not reachable ({type(e).__name__}): is the app running?"}
        # the GET inputs to test: discovered by the crawler, or the profile list when
        # discovery == "known" (kept only for the "told where to look" comparison)
        endpoints = self._scan_candidates(root)
        tests = []
        for cand in endpoints[:self.SCAN_MAX_ENDPOINTS]:
            r = self.sqlmap_endpoint(root + cand["path"], cand["param"],
                                     method=cand.get("method", "GET"), data=cand.get("data"))
            tests.append({k: r.get(k) for k in ("url", "param", "method", "status", "vulnerable",
                                                "verdict_line", "payloads", "note")
                          if r.get(k) not in (None, "", [])})
        vulnerable = any(t.get("vulnerable") for t in tests)
        result["endpoints_found"] = len(endpoints)
        result["discovery"] = self.discovery
        if len(endpoints) > self.SCAN_MAX_ENDPOINTS:
            result["note_limit"] = (f"{len(endpoints)} inputs found, only the first "
                                    f"{self.SCAN_MAX_ENDPOINTS} were tested (budget)")
        # Short list first, so the LLM cannot overlook the second or third endpoint
        result["vulnerable_endpoints"] = [
            f"{urlparse(t['url']).path} (parameter {t.get('param')})"
            for t in tests if t.get("vulnerable")]
        result.update(status="completed", vulnerable=vulnerable,
                      app_profile=self.server.tools.app_profile,
                      risk_level="critical" if vulnerable else "low",
                      endpoints_tested=len(tests), test_results=tests,
                      note="GET query parameters and POST form fields are both tested")
        self.server.tools._log_evidence("sqlmap_check", result)
        self._scan_cache[cache_key] = result
        return result

    # ---------- Phase 6: re-test one exact endpoint ----------

    # ---------- Discovery (spec 7): find inputs instead of using a built-in list ----------

    # pages that must never be requested while crawling: they log us out, reset the
    # database, or change a password/setting, which would break the run.
    CRAWL_SKIP = ("logout", "setup.php", "/security.php", "password", "/reset",
                  "signout", "sign-out", "/api/feedbacks", "phpinfo")
    CRAWL_MAX_PAGES = 40
    CRAWL_MAX_DEPTH = 3

    def _session(self, url: str):
        """A requests session carrying the app's login cookies (empty for Juice Shop)."""
        sess = requests.Session()
        cookie = self._auth(url)
        for part in cookie.split("; "):
            if "=" in part:
                k, _, v = part.partition("=")
                sess.cookies.set(k, v)
        return sess

    def _same_host(self, a: str, b: str) -> bool:
        pa, pb = urlparse(a), urlparse(b)
        return (pa.scheme, pa.netloc) == (pb.scheme, pb.netloc)

    def _candidates_from(self, page_url: str, html: str) -> list:
        """Injectable inputs on one page: URL query parameters and form fields.
        Returns [{"path", "param", "method"}]."""
        from html.parser import HTMLParser
        out = []
        base = site_root(page_url)

        # 1. links that carry query parameters: .../x?id=1&Submit=Submit
        for href in re.findall(r'href=["\']([^"\']+)', html):
            full = urljoin(page_url, href)
            if not self._same_host(base, full):
                continue
            q = parse_qs(urlparse(full).query)
            for param in q:
                if param.lower() not in ("submit", "login", "token", "user_token"):
                    out.append({"path": urlparse(full).path, "param": param, "method": "GET"})

        # 2. forms and their text inputs
        class Forms(HTMLParser):
            def __init__(self): super().__init__(); self.forms=[]; self.cur=None
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self.cur = {"action": a.get("action", ""),
                                "method": (a.get("method") or "GET").upper(), "inputs": []}
                elif tag in ("input", "textarea") and self.cur is not None:
                    if a.get("type", "text").lower() not in ("submit", "hidden", "button") and a.get("name"):
                        self.cur["inputs"].append(a["name"])
                elif tag == "form" and self.cur:
                    pass
            def handle_endtag(self, tag):
                if tag == "form" and self.cur is not None:
                    self.forms.append(self.cur); self.cur = None
        fp = Forms(); fp.feed(html)
        for form in fp.forms:
            action = urljoin(page_url, form["action"] or page_url)
            if not self._same_host(base, action):
                continue
            for name in form["inputs"]:
                if name.lower() not in ("token", "user_token"):
                    out.append({"path": urlparse(action).path, "param": name,
                                "method": form["method"]})
        return out

    def _candidates_from_js(self, base: str, html: str, sess) -> list:
        """Juice Shop builds pages in the browser, so its API paths live in the JS
        bundles, not the HTML. Read each script and pull out /rest/.. and /api/.. paths."""
        out = []
        for src in re.findall(r'<script[^>]+src=["\']([^"\']+)', html):
            js_url = urljoin(base + "/", src)
            if not self._same_host(base, js_url):
                continue
            try:
                js = sess.get(js_url, timeout=10).text
            except requests.RequestException:
                continue
            for path in set(re.findall(r'(/(?:rest|api)/[A-Za-z0-9/_-]+)', js)):
                if "search" in path.lower():
                    out.append({"path": path, "param": "q", "method": "GET"})
        return out

    def crawl(self, url: str) -> dict:
        """Explore the app (after login) and list the inputs that could be tested.
        Bounded: at most CRAWL_MAX_PAGES pages, depth CRAWL_MAX_DEPTH, same host only."""
        root = site_root(url)
        result = {"tool": "crawl", "url": root}
        scope = self.server.tools.check_validation_scope(root)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        # WebGoat is a single-page app: its 45 lessons load their HTML through a JS
        # router, so a normal link-following crawl sees almost nothing. It exposes a
        # lesson index instead, which we read and mine for forms.
        from tools import _detect_app_profile
        try:
            if _detect_app_profile(root) == "webgoat":
                result.update(self._webgoat_discover(root))
                result["status"] = "completed"
                self.server.tools._log_evidence("crawl", result)
                return result
        except Exception:
            pass
        sess = self._session(root)
        seen, queue, pages, candidates = set(), [(root + "/", 0)], [], []
        while queue and len(pages) < self.CRAWL_MAX_PAGES:
            page_url, depth = queue.pop(0)
            key = page_url.split("#")[0]
            if key in seen or any(s in key.lower() for s in self.CRAWL_SKIP):
                continue
            seen.add(key)
            try:
                r = sess.get(page_url, timeout=10)
            except requests.RequestException:
                continue
            if r.status_code >= 400 or "text/html" not in r.headers.get("content-type", ""):
                # still mine non-HTML (e.g. JSON) for nothing; just skip
                if "javascript" not in r.headers.get("content-type", ""):
                    continue
            pages.append({"url": page_url, "status": r.status_code})
            html = r.text
            candidates += self._candidates_from(page_url, html)
            if page_url.rstrip("/") == root:
                candidates += self._candidates_from_js(root, html, sess)
            if depth < self.CRAWL_MAX_DEPTH:
                for href in re.findall(r'href=["\']([^"\']+)', html):
                    full = urljoin(page_url, href).split("#")[0]
                    if self._same_host(root, full) and full not in seen:
                        queue.append((full, depth + 1))
        # de-duplicate candidates on (path, param, method)
        uniq = {(c["path"], c["param"], c["method"]): c for c in candidates}
        result.update(status="completed", pages_crawled=len(pages),
                      inputs_found=len(uniq), candidates=list(uniq.values()),
                      pages=[p["url"] for p in pages])
        self.server.tools._log_evidence("crawl", result)
        return result

    def _webgoat_discover(self, root: str) -> dict:
        """Discovery for WebGoat: read the lesson index, open each lesson's HTML, and
        pull the forms out of it. Testing all 143 forms with sqlmap is infeasible, so a
        SQL-injection scanner focuses on the injection-category lessons; the exact
        endpoint and parameter still come from parsing the live form, not a built-in
        list. Returns candidates [{path, param, method:"POST", data}] plus the full
        scope (lessons_seen, forms_total) for an honest write-up."""
        from html.parser import HTMLParser
        base = root.rstrip("/") + "/WebGoat"
        sess = self._session(root)   # carries the WebGoat login cookie
        try:
            menu = sess.get(base + "/service/lessonmenu.mvc", timeout=10).json()
        except Exception as e:
            return {"candidates": [], "lessons_seen": 0, "forms_total": 0,
                    "note": f"lesson index unreadable: {e}"}
        links = []
        def walk(nodes):
            for n in nodes:
                if n.get("link"):
                    links.append(n["link"])
                if n.get("children"):
                    walk(n["children"])
        walk(menu)
        lessons = [m.group(1) for link in links
                   if (m := re.search(r'lesson/([A-Za-z0-9]+)\.lesson', link or ""))]

        from urllib.parse import quote

        class Forms(HTMLParser):
            """Collect each form's action, its field names, and a seed value per field.
            A seed must make the base query RETURN DATA (like DVWA's id=1 vs id=a): a
            <select>'s first real option (assignment5a's "Smith"), else blank."""
            def __init__(self):
                super().__init__(); self.forms = []; self.cur = None
                self.sel = None; self.grab = False
            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "form":
                    self.cur = {"action": a.get("action", ""), "fields": [],
                                "seed": {}, "selects": set()}
                elif self.cur is None:
                    return
                elif tag in ("input", "textarea", "select") and a.get("name"):
                    if a.get("type", "text").lower() not in ("submit", "button"):
                        self.cur["fields"].append(a["name"])
                        # "1" makes a numeric lookup (userid) return a row.
                        self.cur["seed"].setdefault(a["name"], "1")
                        if tag == "select":
                            self.sel = a["name"]
                            self.cur["selects"].add(a["name"])
                            self.cur["seed"][a["name"]] = ""   # fill from its options
                elif tag == "option" and self.sel:
                    if a.get("value"):
                        self.cur["seed"][self.sel] = self.cur["seed"][self.sel] or a["value"]
                    else:
                        self.grab = True
            def handle_data(self, data):
                if self.grab and self.sel and not self.cur["seed"].get(self.sel):
                    if data.strip():
                        self.cur["seed"][self.sel] = data.strip()
                self.grab = False
            def handle_endtag(self, tag):
                if tag == "select":
                    self.sel = None
                elif tag == "form" and self.cur is not None:
                    self.forms.append(self.cur); self.cur = None

        candidates, forms_total = [], 0
        for name in lessons:
            try:
                html = sess.get(base + f"/{name}.lesson.lesson", timeout=10).text
            except requests.RequestException:
                continue
            fp = Forms(); fp.feed(html)
            forms_total += len(fp.forms)
            if "sql" not in name.lower() and "injection" not in name.lower():
                continue   # a SQLi scanner focuses on the injection-category lessons
            for form in fp.forms:
                action = form["action"] or ""
                if "sqlinjection" not in action.lower():
                    continue   # the lesson's own attack/assignment endpoints only
                path = urlparse(urljoin(base + "/", action)).path
                selects = form["selects"]
                for p in form["fields"]:
                    if p.lower() in ("token", "user_token"):
                        continue
                    # Build the POST body so the base query RETURNS DATA (sqlmap needs a
                    # true/false difference). The field under test gets a real value
                    # (a <select>'s first option, else "1"); other text fields get "1"
                    # (e.g. 5b's login_count), other <select>s stay blank because their
                    # first option is often a SQL operator that poisons the query (5a).
                    def seed_for(f):
                        if f == p:
                            return quote(form["seed"].get(f, "1"))
                        return "" if f in selects else "1"
                    body = "&".join(f"{f}={seed_for(f)}" for f in form["fields"]) or None
                    candidates.append({"path": path, "param": p,
                                       "method": "POST", "data": body})
        uniq = {(c["path"], c["param"]): c for c in candidates}
        # Also expose the endpoints as "discovered" so the coordinator's tool_facts
        # (which reads recon's discovered endpoints) selects the web agent on WebGoat.
        discovered = [{"url": root.rstrip("/") + p, "exists": True}
                      for p in dict.fromkeys(c["path"] for c in uniq.values())]
        return {"candidates": list(uniq.values()), "inputs_found": len(uniq),
                "discovered": discovered,
                "lessons_seen": len(lessons), "forms_total": forms_total,
                "note": (f"{forms_total} forms across {len(lessons)} lessons; a SQLi scan "
                         "focuses on the injection-category lessons")}

    def _scan_candidates(self, root: str) -> list:
        """The inputs to hand to sqlmap, as dicts {path, param, method, data}: from the
        crawler (default) or, when discovery == "known", from the app profile's list.
        GET for DVWA/Juice Shop; POST (with a form body) for WebGoat's SQL lessons."""
        if self.discovery == "known":
            from urllib.parse import parse_qs as _pq
            out = []
            for ep in self.server.tools._get_sqli_endpoints(root):
                param = ep.get("param")
                if ep["method"] == "GET":
                    if not param:
                        q = [k for k in _pq(urlparse(ep["url_suffix"]).query)
                             if k.lower() not in ("submit", "login")]
                        param = q[0] if q else None
                    if param:
                        out.append({"path": urlparse(ep["url_suffix"]).path,
                                    "param": param, "method": "GET", "data": None})
                elif ep["method"] == "POST" and param:
                    out.append({"path": urlparse(ep["url_suffix"]).path, "param": param,
                                "method": "POST", "data": ep.get("data")})
            return out
        found = self.crawl(root).get("candidates", [])
        from tools import _detect_app_profile
        try:
            webgoat = _detect_app_profile(root) == "webgoat"
        except Exception:
            webgoat = False
        if webgoat:   # WebGoat's SQL inputs are POST forms
            return [{"path": c["path"], "param": c["param"],
                     "method": c.get("method", "POST"), "data": c.get("data")}
                    for c in found if c.get("param")]
        # DVWA / Juice Shop: GET inputs only (unchanged from before)
        return [{"path": c["path"], "param": c["param"], "method": "GET", "data": None}
                for c in found if c["method"] == "GET"]

    # ---------- Cyber-range (spec 7): some apps need a login before any scan ----------

    def _auth(self, url: str):
        """Return (cookie_str, extra_params) for an app that needs a login.

        DVWA and WebGoat show nothing until you log in, and DVWA's SQLi is only
        reachable at security level "low". Without this, sqlmap would see a login
        page and report "not vulnerable" on an app that really is vulnerable.
        Cached per host. Juice Shop needs nothing, so it returns ""."""
        from tools import _detect_app_profile
        host = urlparse(url).netloc
        if host in self._auth_cache:
            return self._auth_cache[host]
        root = site_root(url)
        try:
            profile = _detect_app_profile(root)
        except Exception:
            profile = None
        cookie = ""
        if profile == "dvwa":
            cookie = self._dvwa_login(root)
        elif profile == "webgoat":
            cookie = self._webgoat_login(root)
        self._auth_cache[host] = cookie
        return cookie

    def _webgoat_login(self, root: str) -> str:
        """Register a throwaway user on WebGoat and log in. WebGoat shows nothing and
        serves no lesson until you have a session, so without this every scan would see
        the login page and report "not vulnerable". Returns "JSESSIONID=...".
        `root` is the server root (e.g. http://localhost:8080); WebGoat lives under /WebGoat."""
        base = root.rstrip("/") + "/WebGoat"
        # WebGoat requires a username of 6+ characters and rejects non-alphanumerics
        # (an underscore makes registration fail silently), so keep it plain.
        user = "scan" + uuid.uuid4().hex[:10]
        pw = "Scan123!"
        try:
            sess = requests.Session()
            sess.post(base + "/register.mvc",
                      data={"username": user, "password": pw,
                            "matchingPassword": pw, "agree": "agree"}, timeout=8)
            r = sess.post(base + "/login", data={"username": user, "password": pw}, timeout=8)
            jsess = sess.cookies.get("JSESSIONID", "")
            # a failed login redirects to .../login?error; a real one lands on start.mvc
            ok = jsess and "error" not in r.url and "login" not in urlparse(r.url).path
            cookie = f"JSESSIONID={jsess}" if ok else ""
            print(f"[Gateway] WebGoat login: {'ok' if ok else 'FAILED'} (user {user}, {r.url})")
            return cookie
        except requests.RequestException as e:
            print(f"[Gateway] WebGoat login failed: {e}")
            return ""

    def _dvwa_login(self, root: str) -> str:
        """Log in to DVWA (admin/password), make sure its database exists, and set the
        security level to "low" (a cookie). Returns "PHPSESSID=...; security=low"."""
        def token(path):
            m = re.search(r"user_token'?\s*value='([0-9a-f]+)'", sess.get(root + path, timeout=5).text)
            return m.group(1) if m else None
        creds = {"username": "admin", "password": "password", "Login": "Login"}
        try:
            sess = requests.Session()
            sess.post(root + "/login.php", data={**creds, "user_token": token("/login.php")}, timeout=5)
            # create/reset the DB (harmless if it already exists)
            sess.post(root + "/setup.php",
                      data={"create_db": "Create / Reset Database", "user_token": token("/setup.php")},
                      timeout=10)
            # the DB reset can drop the session, so log in once more
            sess.post(root + "/login.php", data={**creds, "user_token": token("/login.php")}, timeout=5)
            # Recent DVWA versions send several PHPSESSID cookies (one per page setting),
            # and only one of them is logged in: keep the one that opens the home page
            # instead of being sent back to the login page.
            phpsessid = ""
            for value in dict.fromkeys(c.value for c in sess.cookies if c.name == "PHPSESSID"):
                home = requests.get(root + "/index.php", timeout=5,
                                    cookies={"PHPSESSID": value, "security": "low"})
                if home.status_code == 200 and "login.php" not in home.url:
                    phpsessid = value
            cookie = f"PHPSESSID={phpsessid}; security=low" if phpsessid else ""
            print(f"[Gateway] DVWA login: {'ok' if phpsessid else 'FAILED'} ({cookie})")
            return cookie
        except requests.RequestException as e:
            print(f"[Gateway] DVWA login failed: {e}")
            return ""

    def _documented(self, url: str, param: str):
        """If (app, path, param) is a documented injectable endpoint of the detected
        app, return (test_value, extra_params) from the profile, so we test with real
        values (DVWA's id is numeric) and trust the parameter instead of guessing.
        Returns (None, {}) for an endpoint we do not have on file."""
        from tools import _detect_app_profile, APP_PROFILES
        from urllib.parse import parse_qs
        root = site_root(url)
        path = urlparse(url).path.rstrip("/")
        try:
            profile = _detect_app_profile(root)
        except Exception:
            return None, {}
        for ep in APP_PROFILES.get(profile, {}).get("sqli_endpoints", []):
            sp = urlparse(ep.get("url_suffix", ""))
            if sp.path.rstrip("/") != path:
                continue
            q = {k: v[0] for k, v in parse_qs(sp.query).items()}
            if param in q:
                return q[param], {k: v for k, v in q.items() if k != param}
        return None, {}

    def _profile_post_data(self, url: str, param: str):
        """If (app, path, param) is a documented POST sqli_endpoint of the detected app,
        return its request body (e.g. "account=Smith&operator=&injection="), else None.
        Lets a GET-style re-test of a WebGoat lesson be run correctly as POST."""
        from tools import _detect_app_profile, APP_PROFILES
        root = site_root(url)
        path = urlparse(url).path.rstrip("/")
        try:
            profile = _detect_app_profile(root)
        except Exception:
            return None
        for ep in APP_PROFILES.get(profile, {}).get("sqli_endpoints", []):
            if ep.get("method") != "POST":
                continue
            if urlparse(ep.get("url_suffix", "")).path.rstrip("/") != path:
                continue
            if ep.get("param") and ep["param"] != param:
                continue
            return ep.get("data") or f"{param}=1"
        return None

    def sqlmap_endpoint(self, url: str, param: str = None, timeout: int = 300,
                        method: str = "GET", data: str = None) -> dict:
        result = {"tool": "sqlmap_endpoint", "url": url, "param": param,
                  "method": (method or "GET").upper()}
        # 1. same safety lock as every other tool
        scope = self.server.tools.check_validation_scope(url)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        port = self.server._check_port_in_scope(url)
        if port:
            return {**result, "status": "refused", **port}

        cookie = self._auth(url)   # "" for apps that need no login
        cookies = {k: v for k, v in (p.split("=", 1) for p in cookie.split("; ") if "=" in p)}

        # POST forms (e.g. WebGoat's SQL-injection lessons) take their input in the
        # request body, not the query string, so they go through a separate path.
        # The validator re-tests a claimed SQLi with the default GET and only a param
        # name; if the app profile documents this exact path as a POST endpoint, switch
        # to POST with the documented body so a true WebGoat finding is not rejected.
        if ((method or "GET").upper() != "POST" and data is None and param):
            prof_data = self._profile_post_data(url, param)
            if prof_data is not None:
                method, data = "POST", prof_data
        if (method or "GET").upper() == "POST" or data is not None:
            result["method"] = "POST"
            return self._sqlmap_post(url, param, data, cookie, cookies, timeout, result)
        documented_value, extra = self._documented(url, param) if param else (None, {})
        known_param = documented_value is not None
        test_value = documented_value or "a"
        extra_q = "".join(f"&{k}={v}" for k, v in extra.items())

        # The test value must RETURN DATA: sqlmap compares the page for a "true" and a
        # "false" payload. q=1 matches no product, so both pages are empty and look
        # the same. "a" appears in almost every product name.
        if param:   # keep only the endpoint: an LLM may add "?q=" or "?q=test" itself
            url = url.split("?", 1)[0]
        test_url = (f"{url}?{param}={test_value}{extra_q}" if param else url)

        # 2. does the endpoint even exist? (Juice Shop answers unknown API paths with an error)
        try:
            r = requests.get(test_url, timeout=5, cookies=cookies)
            result["http_status"] = r.status_code
            if r.status_code >= 400:
                result.update(status="completed", vulnerable=False,
                              note=f"endpoint answers HTTP {r.status_code}: not found or not "
                                   "reachable, so the claim cannot be reproduced")
                self.server.tools._log_evidence("sqlmap_endpoint", result)
                return result
        except requests.RequestException as e:
            result.update(status="failed", vulnerable=False, error=str(e))
            return result

        # 3. is it a REAL parameter of this endpoint? If changing its value does not
        # change the page, the app ignores it (e.g. a guessed name like "query"
        # instead of "q"): testing it proves nothing either way.
        if param and "?" not in url and not known_param:
            try:
                other = requests.get(f"{url}?{param}=zq9xw{extra_q}", timeout=5, cookies=cookies)
                if other.status_code == r.status_code and other.text == r.text:
                    result.update(status="inconclusive", vulnerable=False,
                                  note=f"parameter '{param}' does not change the response: "
                                       "it is probably not a parameter of this endpoint, "
                                       "so this test cannot confirm or reject the claim")
                    self.server.tools._log_evidence("sqlmap_endpoint", result)
                    return result
            except requests.RequestException:
                pass

        # 4. run sqlmap on exactly this endpoint / parameter (GET)
        return self._run_sqlmap(result, test_url, param, cookie, timeout)

    def _run_sqlmap(self, result: dict, test_url: str, param: str, cookie: str,
                    timeout: int, data: str = None) -> dict:
        """Run sqlmap with the level/risk escalation and read its verdict strictly.
        Shared by the GET path (no data) and the POST path (data = request body)."""
        sqlmap = getattr(self.old_tools, "SQLMAP_PATH", None)
        if not sqlmap or not Path(sqlmap).exists():
            return {**result, "status": "failed", "error": f"sqlmap not found: {sqlmap}"}
        for level, risk in SQLMAP_LEVELS:
            cmd = [sys.executable, sqlmap, "-u", test_url, "--batch", "--timeout=15",
                   "--retries=2", f"--technique={SQLMAP_TECHNIQUES}",
                   f"--level={level}", f"--risk={risk}",
                   "--flush-session", "--output-dir", self.server.tools.evidence_dir]
            if data is not None:
                cmd += ["--data", data]
            if param:
                cmd += ["-p", param]
            if cookie:
                cmd += ["--cookie", cookie]
            print(f"[Gateway] sqlmap_endpoint: testing {test_url} param={param} "
                  f"{'POST' if data is not None else 'GET'} (level {level}, risk {risk})")
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                                     errors="ignore", timeout=timeout, stdin=subprocess.DEVNULL)
                output = out.stdout + out.stderr
            except subprocess.TimeoutExpired:
                result.update(status="timeout", vulnerable=False, level=level, risk=risk,
                              note=f"sqlmap did not finish in {timeout}s: inconclusive")
                self.server.tools._log_evidence("sqlmap_endpoint", result)
                return result
            vuln = sqlmap_found_injection(output)
            if vuln:
                break

        lines = output.splitlines()
        result.update(status="completed", vulnerable=vuln, level=level, risk=risk,
                      verdict_line=next((l.strip() for l in lines
                                         if "identified the following injection point" in l.lower()
                                         or "do not appear to be injectable" in l.lower()), ""),
                      payloads=[l.strip() for l in lines
                                if l.strip().startswith(("Type:", "Payload:"))][:6])
        if not result["verdict_line"]:   # sqlmap ended in an unexpected way: keep its last words
            result["output_tail"] = [l.strip() for l in lines if l.strip()][-12:]
        self.server.tools._log_evidence("sqlmap_endpoint", result)
        return result

    def _sqlmap_post(self, url: str, param: str, data: str, cookie: str,
                     cookies: dict, timeout: int, result: dict) -> dict:
        """Test a POST form (the body carries the input). `data` is the full form
        body, e.g. "account=1&operator=&injection="; `param` is the field to inject."""
        url = url.split("?", 1)[0]
        if not data:
            data = f"{param}=1" if param else ""
        body = {k: v for k, v in (p.split("=", 1) for p in data.split("&") if "=" in p)}
        # does the form endpoint even answer?
        try:
            r = requests.post(url, data=body, cookies=cookies, timeout=5)
            result["http_status"] = r.status_code
            if r.status_code >= 400:
                result.update(status="completed", vulnerable=False,
                              note=f"endpoint answers HTTP {r.status_code}: not reachable, "
                                   "so the claim cannot be reproduced")
                self.server.tools._log_evidence("sqlmap_endpoint", result)
                return result
        except requests.RequestException as e:
            result.update(status="failed", vulnerable=False, error=str(e))
            return result
        return self._run_sqlmap(result, url, param, cookie, timeout, data=data)

    # ---------- Phase 7: Remediation on a throwaway copy ----------

    def sandbox_create(self) -> dict:
        """Start an owned, loopback-only disposable copy; never delete unrelated containers."""
        result = {"tool": "sandbox_create", "sandbox_url": SANDBOX_URL}
        scope = self.server.call_tool("validate_scope", {"url": SANDBOX_URL})
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", "error": "sandbox is outside allowed scope"}
        if self._sandbox_id:
            return {**result, "status": "refused", "error": "an owned copy already exists"}
        code, image = _docker("inspect", "-f", "{{.Image}}", LAB_CONTAINER)
        if code or not image.startswith("sha256:"):
            return {**result, "status": "failed", "error": "configured Juice Shop container/image unavailable"}
        code, out = _docker("run", "-d", "--name", self._sandbox_name,
                            "--label", "cyberswarm.disposable=true",
                            "-p", f"127.0.0.1:{SANDBOX_PORT}:3000", image)
        if code:
            return {**result, "status": "failed", "error": out[-300:]}
        self._sandbox_id = out.splitlines()[-1].strip()
        if not re.fullmatch(r"[0-9a-f]{12,64}", self._sandbox_id):
            self._sandbox_id = None
            return {**result, "status": "failed", "error": "could not establish ownership"}
        up = _wait_until_up(SANDBOX_URL)
        result.update(status="completed" if up else "failed", image=image, sandbox_id=self._sandbox_id)
        if not up:
            result["error"] = "copy did not start"
        self.server.tools._log_evidence("sandbox_create", result)
        return result

    def sandbox_apply(self, fix: str) -> dict:
        """Apply a catalogued defensive patch only to the owned disposable copy."""
        result = {"tool": "sandbox_apply", "fix": fix, "sandbox_url": SANDBOX_URL}
        if fix not in FIXES or not self._sandbox_id:
            return {**result, "status": "refused", "error": "unknown fix or no owned sandbox"}
        with tempfile.TemporaryDirectory(prefix="cyberswarm-") as temp:
            local = Path(temp) / "search.js"
            code, out = _docker("cp", f"{self._sandbox_id}:{SEARCH_JS}", str(local))
            if code:
                return {**result, "status": "failed", "error": "cannot read copy source"}
            source = local.read_text(encoding="utf-8")
            if source.count(VULN_SEARCH_SQL) != 1:
                return {**result, "status": "failed", "error": "expected source pattern not unique or absent; no patch applied"}
            local.write_text(source.replace(VULN_SEARCH_SQL, FIXES[fix], 1), encoding="utf-8")
            code, out = _docker("cp", str(local), f"{self._sandbox_id}:{SEARCH_JS}")
            if code:
                return {**result, "status": "failed", "error": "cannot write copy source"}
        code, out = _docker("restart", self._sandbox_id)
        up = code == 0 and _wait_until_up(SANDBOX_URL)
        result.update(status="completed" if up else "failed")
        if not up:
            result["error"] = "copy restart failed"
        self.server.tools._log_evidence("sandbox_apply", result)
        return result

    async def cleanup_sandbox(self):
        """Remove only the container created by this gateway instance."""
        if not self._sandbox_id:
            return {"status": "not needed"}
        code, output = await asyncio.to_thread(_docker, "rm", "-f", self._sandbox_id)
        if code:
            return {"status": "failed", "error": output[-300:]}
        self._sandbox_id = None
        return {"status": "completed"}

    def health_check(self, url: str) -> dict:
        """Does the app still do its job? Home page + a normal search for 'apple'."""
        result = {"tool": "health_check", "url": url}
        scope = self.server.tools.check_validation_scope(url)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        url = site_root(url)
        checks = []
        try:
            home = requests.get(url, timeout=10)
            checks.append({"check": "home page answers", "ok": home.status_code == 200,
                           "http_status": home.status_code})
            s = requests.get(f"{url}/rest/products/search?q=apple", timeout=10)
            n = len(s.json().get("data", [])) if s.status_code == 200 else 0
            checks.append({"check": "search 'apple' returns products", "ok": n > 0,
                           "http_status": s.status_code, "products": n})
        except (requests.RequestException, ValueError) as e:
            checks.append({"check": "app reachable", "ok": False, "error": str(e)})
        result.update(status="completed", checks=checks,
                      app_ok=all(c["ok"] for c in checks))
        self.server.tools._log_evidence("health_check", result)
        return result

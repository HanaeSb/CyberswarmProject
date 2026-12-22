import asyncio
import json
import re
import subprocess
import sys
import uuid
import tempfile
from pathlib import Path
from urllib.parse import urlparse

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

    # ---------- Phase 6: re-test one exact endpoint ----------

    def sqlmap_endpoint(self, url: str, param: str = None, timeout: int = 180) -> dict:
        result = {"tool": "sqlmap_endpoint", "url": url, "param": param}
        # 1. same safety lock as every other tool
        scope = self.server.tools.check_validation_scope(url)
        if not scope.get("is_allowed"):
            return {**result, "status": "refused", **scope}
        port = self.server._check_port_in_scope(url)
        if port:
            return {**result, "status": "refused", **port}

        # The test value must RETURN DATA: sqlmap compares the page for a "true" and a
        # "false" payload. q=1 matches no product, so both pages are empty and look
        # the same. "a" appears in almost every product name.
        if param:   # keep only the endpoint: an LLM may add "?q=" or "?q=test" itself
            url = url.split("?", 1)[0]
        test_url = f"{url}?{param}=a" if param else url

        # 2. does the endpoint even exist? (Juice Shop answers unknown API paths with an error)
        try:
            r = requests.get(test_url, timeout=5)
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
        if param and "?" not in url:
            try:
                other = requests.get(f"{url}?{param}=zq9xw", timeout=5)
                if other.status_code == r.status_code and other.text == r.text:
                    result.update(status="inconclusive", vulnerable=False,
                                  note=f"parameter '{param}' does not change the response: "
                                       "it is probably not a parameter of this endpoint, "
                                       "so this test cannot confirm or reject the claim")
                    self.server.tools._log_evidence("sqlmap_endpoint", result)
                    return result
            except requests.RequestException:
                pass

        # 4. run sqlmap on exactly this endpoint / parameter
        sqlmap = getattr(self.old_tools, "SQLMAP_PATH", None)
        if not sqlmap or not Path(sqlmap).exists():
            return {**result, "status": "failed", "error": f"sqlmap not found: {sqlmap}"}
        for level, risk in SQLMAP_LEVELS:
            cmd = [sys.executable, sqlmap, "-u", test_url, "--batch", "--timeout=15",
                   "--retries=2", f"--technique={SQLMAP_TECHNIQUES}",
                   f"--level={level}", f"--risk={risk}",
                   "--flush-session", "--output-dir", self.server.tools.evidence_dir]
            if param:
                cmd += ["-p", param]
            print(f"[Gateway] sqlmap_endpoint: testing {test_url} param={param} "
                  f"(level {level}, risk {risk})")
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

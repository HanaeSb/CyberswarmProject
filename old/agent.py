import json
from pathlib import Path
import re
import httpx
from fastapi import WebSocket, FastAPI
import uuid
from datetime import datetime, timezone
from MCPServer import MCPServer

MANDATORY_PIPELINE = [
    ("discover",        lambda url, scan_type: {"url": url}),
    ("check_headers",   lambda url, scan_type: {"url": url}),
    ("check_cookies",   lambda url, scan_type: {"url": url}),
    ("check_ssl",       lambda url, scan_type: {"url": url}),
    ("nmap_checkup",    lambda url, scan_type: {"url": url, "type_scan": scan_type}),
    ("sqlmap_checkup",  lambda url, scan_type: {"url": url}),
]

class AgentIA:
    def __init__(self, model="qwen2.5:7b"):
        self.model = model
        self.server = MCPServer()
        self.history = []
        self.max_steps = 5
        self.findings = []
        self.run_id = None
        self.scan_type = "quick"
        self.app = FastAPI()
        self.web_soc_registry = {}
        self.setup()

    async def mcp_call_tool(self, server: MCPServer, tool_name: str, params: dict):
        print(f"[AGENT] calling {tool_name} with {params}")
        try:
            result = server.call_tool(tool_name, params)
            self.history.append({
                "tool": tool_name,
                "params": params,
                "result": result,
                "status": "completed",
            })
            await self.event_catcher(self.run_id, {
                "type": "tool_called",
                "tool": tool_name,
                "params": params,
                "result": result,
            })
            return result
        except Exception as e:
            self.history.append({
                "tool": tool_name,
                "params": params,
                "result": {"error": str(e)},
                "status": "error",
            })
            print(f"[Agent] Error calling tool {tool_name}: {e}")
            await self.event_catcher(self.run_id, {
                "type": "tool_called_error",
                "tool": tool_name,
                "params": params,
                "message": str(e),
            })
            return {"error": str(e)}

    async def run_pentest(self, server: MCPServer, target: str, scan_type: str = "quick"):
        print(f"Starting pentest on {target}")
        self.run_id = str(uuid.uuid4())
        self.history = []
        self.findings = []
        self.scan_type = scan_type
        started = datetime.now(timezone.utc)

        await self.event_catcher(self.run_id, {
            "type": "started",
            "run_id": self.run_id,
            "target": target,
            "timestamp": started.isoformat(),
        })

        print(f"[AGENT] calling validate_scope with {{'url': {target!r}}}")
        try:
            scope_result = server.call_tool("validate_scope", {"url": target})
            self.history.append({
                "tool": "validate_scope",
                "params": {"url": target},
                "result": scope_result,
                "status": "completed",
            })
        except Exception as e:
            scope_result = {"is_allowed": False, "message": str(e)}

        if not scope_result.get("is_allowed"):
            await self.event_catcher(self.run_id, {
                "type": "out_of_scope_prob",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "message": scope_result.get("message", f"{target} is not in scope. Aborting."),
            })
            return {
                "run_id": self.run_id,
                "report_path": None,
                "findings": [],
                "status": "out_of_scope",
                "duration_s": 0,
                "steps_taken": 0,
            }

        await self.event_catcher(self.run_id, {
            "type": "scope_inborder",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "message": f"{target} is within scope. Starting scan...",
        })

        try:
            tool_results = {}
            for tool_name, build_params in MANDATORY_PIPELINE:
                params = build_params(target, scan_type)
                print(f"[Pipeline] Running mandatory tool: {tool_name}")
                result = await self.mcp_call_tool(server, tool_name, params)
                tool_results[tool_name] = result
                finding = self.draft_finding(result, {"tool": tool_name, "step": len(self.findings)})
                self.findings.append(finding)

            tools = server.list_tools()
            current_dir = Path(__file__).parent
            scope_file = current_dir / "scope.json"
            system_prompt = self.build_system_prompt(scope_file, tools, self.run_id)
            loop_result = await self.react_loop(
                server, system_prompt, self.model, self.run_id,
                target, self.findings, self.history,
                tool_results=tool_results
            )

            report = await self.mcp_call_tool(server, "generate_report", {
                "run_id": self.run_id,
                "title": f"Automated Pentest report on {target}",
                "target": target,
                "findings": self.findings,
            })

        except Exception as e:
            await self.event_catcher(self.run_id, {
                "type": "error",
                "message": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
            return {
                "run_id": self.run_id,
                "report_path": None,
                "findings": self.findings,
                "status": "error",
                "error": str(e),
                "duration_s": round((datetime.now(timezone.utc) - started).total_seconds(), 1),
                "steps_taken": 0,
            }

        duration = (datetime.now(timezone.utc) - started).total_seconds()
        print(f"Pentest completed in {duration:.1f} s.")
        await self.event_catcher(self.run_id, {
            "type": "report_generated_succ",
            "status": "success",
            "report_path": report.get("report_file"),
            "findings_count": len(self.findings),
            "duration_s": round(duration, 1),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        return {
            "run_id": self.run_id,
            "report_path": report.get("report_file"),
            "findings": self.findings,
            "status": "success",
            "duration_s": round(duration, 1),
            "steps_taken": loop_result.get("steps_count", 0),
        }

    def get_history(self):
        return self.history

    def setup(self):
        @self.app.websocket("/ws/{run_id}")
        async def websocket_endpoint(websocket: WebSocket, run_id: str):
            await websocket.accept()
            self.web_soc_registry[run_id] = websocket
            try:
                while True:
                    await websocket.receive_text()
            except Exception as e:
                print(f"websocket ferme pour erreur {e} dans {run_id}")
            finally:
                if run_id in self.web_soc_registry:
                    del self.web_soc_registry[run_id]

    async def event_catcher(self, run_id, event):
        socket = self.web_soc_registry.get(run_id)
        if socket:
            try:
                await socket.send_json(event)
            except Exception as e:
                print(f"[WS] Erreur envoi event: {e}")

    def parse_llm_output(self, raw_output: str) -> dict:
        text = raw_output.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        block_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if block_match:
            try:
                return json.loads(block_match.group(1))
            except json.JSONDecodeError:
                pass
        obj_match = re.search(r"\{.*\}", text, re.DOTALL)
        if obj_match:
            try:
                return json.loads(obj_match.group())
            except json.JSONDecodeError:
                pass
        print(f"[parse_llm_output] Cannot parse: {raw_output[:120]}...")
        return {
            "action": "done",
            "summary": f"LLM response not parsable: {raw_output[:100]}",
        }

    def draft_finding(self, tool_output: dict, context: dict) -> dict:
        tool = context.get("tool", tool_output.get("tool", "unknown"))
        step = context.get("step", 0)

        if tool_output.get("error"):
            return {
                "step": step,
                "tool": tool,
                "title": f"Error running '{tool}'",
                "severity": "Info",
                "description": f"Tool returned an error: {tool_output['error']}",
                "evidence": tool_output,
                "remediation": "Check connectivity to target and tool configuration.",
            }

        if tool == "check_headers":
            missing = tool_output.get("missing_headers", 0)
            total = tool_output.get("headers_checked", 7)
            severity = tool_output.get("severity") or ("High" if missing > total / 2 else "Medium")
            missing_names = [
                f["header"]
                for f in tool_output.get("findings", [])
                if f.get("state") == "missing"
            ]
            return {
                "step": step,
                "tool": tool,
                "title": f"Missing security headers ({missing}/{total})",
                "severity": severity,
                "description": (
                    f"{missing} security header(s) missing out of {total} checked.\n"
                    f"Missing: {', '.join(missing_names) or 'none'}."
                ),
                "evidence": tool_output,
                "remediation": (
                    "Add missing headers in your web server config "
                    "(nginx.conf, Apache .htaccess or app middleware). "
                    "Reference: OWASP Secure Headers Project."
                ),
            }

        if tool == "check_cookies":
            total_issues = tool_output.get("total_issues", 0)
            cookies_found = tool_output.get("cookies_found", 0)
            risk = tool_output.get("risk_level", "low")
            severity_map = {"high": "High", "medium": "Medium", "low": "Low"}
            severity = severity_map.get(risk, "Low")
            return {
                "step": step,
                "tool": tool,
                "title": f"Cookie security issues ({total_issues} issues)",
                "severity": severity,
                "description": (
                    f"{cookies_found} cookie(s) analysed, {total_issues} issue(s) found.\n"
                    f"Overall risk level: {risk}."
                ),
                "evidence": tool_output,
                "remediation": (
                    "Set Secure, HttpOnly and SameSite=Strict (or Lax) "
                    "on all session cookies. "
                    "Reference: OWASP Testing Guide – OTG-SESS-002."
                ),
            }

        if tool in ("check_ssl", "check_ssl_tls"):
            uses_https = tool_output.get("uses_https", False)
            severity = "High" if not uses_https else "Low"
            return {
                "step": step,
                "tool": tool,
                "title": "HTTPS not enabled" if not uses_https else "SSL/TLS configuration",
                "severity": severity,
                "description": (
                    "Site is accessible over unencrypted HTTP. "
                    "Traffic can be intercepted."
                    if not uses_https else
                    "Site uses HTTPS. No major issue detected."
                ),
                "evidence": tool_output,
                "remediation": (
                    "Enable HTTPS with a valid TLS certificate (e.g. Let's Encrypt) "
                    "and add a permanent HTTP → HTTPS redirect (301). "
                    "Reference: OWASP Top 10 A02:2021."
                    if not uses_https else
                    "Regularly check certificate expiry and cipher suites."
                ),
            }

        if tool == "discover":
            found = tool_output.get("paths_found", 0)
            checked = tool_output.get("paths_checked", 0)
            sensitive = ["/admin", "/api", "/swagger"]
            exposed = [
                p["url"]
                for p in tool_output.get("discovered", [])
                if p.get("exists") and any(s in p.get("url", "") for s in sensitive)
            ]
            severity = "Medium" if exposed else "Info"
            return {
                "step": step,
                "tool": tool,
                "title": f"Endpoint discovery ({found}/{checked} accessible)",
                "severity": severity,
                "description": (
                    f"{found} path(s) accessible out of {checked} tested.\n"
                    + (f"Sensitive endpoints exposed: {', '.join(exposed)}." if exposed else
                       "No sensitive endpoints exposed.")
                ),
                "evidence": tool_output,
                "remediation": (
                    "Restrict access to sensitive endpoints (/admin, /swagger) "
                    "via authentication or firewall rules. "
                    "Reference: OWASP Top 10 A01:2021 – Broken Access Control."
                    if exposed else
                    "No action required for this check."
                ),
            }

        if tool == "nmap_checkup":
            open_ports = tool_output.get("open_ports", [])
            num_ports = tool_output.get("num_open_ports", 0)
            risk = tool_output.get("risk_level", "low")
            severity_map = {"high": "High", "medium": "Medium", "low": "Low"}
            severity = severity_map.get(risk, "Low")
            dangerous = [p for p in open_ports if p["port"] in (21, 23, 445, 3389, 9229)]
            port_list = ", ".join(f"{p['port']}/{p.get('service','?')}" for p in open_ports)
            return {
                "step": step,
                "tool": tool,
                "title": f"Open ports detected ({num_ports} open)",
                "severity": severity,
                "description": (
                    f"{num_ports} open port(s) found: {port_list or 'none'}.\n"
                    + (f"Dangerous ports: {', '.join(str(p['port']) for p in dangerous)}."
                       if dangerous else "No obviously dangerous ports.")
                ),
                "evidence": tool_output,
                "remediation": (
                    "Close or firewall unused ports. "
                    "Restrict dangerous services (FTP:21, Telnet:23, SMB:445, RDP:3389). "
                    "Reference: OWASP Top 10 A05:2021 – Security Misconfiguration."
                ),
            }

        if tool == "sqlmap_checkup":
            vulnerable = tool_output.get("vulnerable", False)
            severity = "Critical" if vulnerable else "Low"
            return {
                "step": step,
                "tool": tool,
                "title": "SQL injection detected" if vulnerable else "No SQL injection found",
                "severity": severity,
                "description": (
                    "Injectable parameters found. Immediate remediation required."
                    if vulnerable else
                    "No SQLi found at this scan level."
                ),
                "evidence": tool_output,
                "remediation": (
                    "Use parameterised queries/prepared statements. "
                    "Sanitise all user inputs. Deploy a WAF. "
                    "Reference: OWASP Top 10 A03:2021 – Injection."
                    if vulnerable else
                    "Continue using parameterised queries and schedule regular audits."
                ),
            }

        return {
            "step": step,
            "tool": tool,
            "title": f"Result of '{tool}'",
            "severity": "Info",
            "description": json.dumps(tool_output, ensure_ascii=False)[:300],
            "evidence": tool_output,
            "remediation": "Consult OWASP recommendations for this check type.",
        }

    async def call_llm(self, messages: list) -> str:
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    "http://localhost:11434/api/chat",
                    json={
                        "model": self.model,
                        "messages": messages,
                        "stream": False,
                        "options": {"temperature": 0.1},
                    },
                    timeout=120,
                )
                response.raise_for_status()
                return response.json()["message"]["content"]
        except Exception as e:
            print(f"[LLM] Ollama error: {e}")
            return json.dumps({
                "action": "done",
                "summary": f"LLM unavailable: {e}",
            })

    async def react_loop(
        self, server, system_prompt, model, run_id,
        target, findings, history,
        tool_results: dict = None, max_steps=3
    ):
        steps = 0
        already_done = json.dumps(
            {k: {"risk_level": v.get("risk_level"), "status": v.get("status")}
             for k, v in (tool_results or {}).items()},
            indent=2
        )
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": (
                f"Target: {target}\n\n"
                f"The following tools have already run automatically:\n{already_done}\n\n"
                f"Current findings: {json.dumps(findings[-3:] if findings else [], indent=2)}\n\n"
                "If you see anything requiring a follow-up tool call, do it now. "
                "Otherwise output: Final Answer: no additional steps needed."
            )},
        ]

        while steps < max_steps:
            print(f"\n[LLM Step {steps + 1}]")
            response = await self.call_llm(messages)
            print(response)

            parsed = self.parse_llm_output(response)
            if parsed.get("action") == "done":
                print("[react_loop] LLM signals done.")
                break

            if "Final Answer" in response:
                break

            action_match = re.search(r"Action:\s*(\w+)", response)
            input_match = re.search(r"Action Input:\s*(\{.*\})", response, re.DOTALL)

            if not action_match:
                print("[react_loop] No action found, stopping LLM loop.")
                break

            tool_name = action_match.group(1)
            mandatory_names = {t for t, _ in MANDATORY_PIPELINE}
            if tool_name in mandatory_names:
                print(f"[react_loop] LLM tried to re-run mandatory tool {tool_name} — skipped.")
                messages.append({"role": "assistant", "content": response})
                messages.append({"role": "user", "content": f"Observation: {tool_name} already ran. See results above."})
                steps += 1
                continue

            try:
                params = json.loads(input_match.group(1)) if input_match else {}
            except Exception:
                params = {}

            result = await self.mcp_call_tool(server, tool_name, params)

            if result.get("vulnerability") or result.get("error"):
                finding = self.draft_finding(result, {"tool": tool_name, "step": len(findings)})
                findings.append(finding)

            messages.append({"role": "assistant", "content": response})
            messages.append({"role": "user", "content": f"Observation: {json.dumps(result)}"})
            steps += 1

        return {"steps_count": steps}

    def build_system_prompt(self, scope_file, tools, run_id):
        with open(scope_file, "r", encoding="utf-8") as f:
            scope = json.load(f)
        tool_descriptions = "\n".join([
            f"- {tool['name']}: {tool.get('description', '')}"
            for tool in tools
        ])
        prompt = f"""
You are an autonomous cybersecurity pentesting agent.

Run ID: {run_id}

Scope:
{json.dumps(scope, indent=2)}

Available Tools:
{tool_descriptions}

Rules:
- Only test targets within scope.
- The main pipeline (discover, check_headers, check_cookies, check_ssl, nmap_checkup, sqlmap_checkup)
  has already run automatically before you were called.
- Your job is to analyse results and call ADDITIONAL tools only if genuinely needed.
- Do NOT re-call tools that already ran.
- Think step by step.

Output format (STRICT):
Thought: your reasoning
Action: tool_name
Action Input: JSON parameters

When finished:
Final Answer: summary of findings
"""
        return prompt
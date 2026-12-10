from tools import SecurityTools
from urllib.parse import urlparse
from typing import Dict, List


class MCPServer:
    def __init__(self, file: str = "scope.json"):
        self.tools = SecurityTools(file)

    def call_tool(self, tool_name: str, args: Dict) -> Dict:
        tools_names = {
            'validate_scope': self.tools.check_validation_scope,
            'discover': self.tools.check_pages,
            'check_headers': self.tools.check_headers,
            'check_cookies': self.tools.check_cookies,
            'check_ssl': self.tools.check_ssl_tls,
            'nmap_checkup': self.tools.nmap_checkup,
            'sqlmap_checkup': self.tools.sqlmap_checkup,
            'generate_report': self.tools.generate_report,
        }

        if tool_name not in tools_names:
            return {"error": f"Outil '{tool_name}' inconnu. Disponibles : {list(tools_names.keys())}"}

        if tool_name == "validate_scope":
            port_check = self._check_port_in_scope(args.get("url", ""))
            if port_check is not None:
                return port_check

        try:
            return tools_names[tool_name](**args)
        except Exception as e:
            return {"error": str(e), "tool": tool_name}

    def _check_port_in_scope(self, url: str) -> dict | None:
        try:
            parsed = urlparse(url)
            port = parsed.port
            if port is None:
                return None
            allowed_ports = self.tools.scope.get("allowed_ports", [])
            if allowed_ports and port not in allowed_ports:
                return {
                    "is_allowed": False,
                    "message": f"Port {port} is not in allowed_ports {allowed_ports}. Aborting.",
                }
            return None
        except Exception:
            return None

    def list_tools(self) -> List[Dict]:
        return [
            {
                "name": "validate_scope",
                "description": "Validate that a URL is within allowed scope (localhost only)",
                "parameters": {"url": "string"}
            },
            {
                "name": "discover",
                "description": "Discover pages and endpoints on the target",
                "parameters": {"url": "string"}
            },
            {
                "name": "check_headers",
                "description": "Check for missing security headers",
                "parameters": {"url": "string"}
            },
            {
                "name": "check_cookies",
                "description": "Check cookie security settings",
                "parameters": {"url": "string"}
            },
            {
                "name": "check_ssl",
                "description": "Check SSL/TLS configuration",
                "parameters": {"url": "string"}
            },
            {
                "name": "nmap_checkup",
                "description": "Scan open ports on a target",
                "parameters": {
                    "url": "string — full URL e.g. http://localhost:3000",
                    "type_scan": "string — quick | full | syn (default: quick)"
                }
            },
            {
                "name": "sqlmap_checkup",
                "description": "Check basic sqli injections",
                "parameters": {"url": "string"}
            },
            {
                "name": "generate_report",
                "description": "Generation of the Report",
                "parameters": {"url": "string"}
            }
        ]


if __name__ == "__main__":
    print("="*60)
    print("MCP SERVER DEMO")
    print("="*60)

    server = MCPServer()

    print("\nAvailable Tools:")
    for tool in server.list_tools():
        print(f"  - {tool['name']}: {tool['description']}")

    print("\n" + "="*60)
    print("Running sample checks on http://localhost:3000")
    print("="*60)

    target = "http://localhost:3000"

    print("\n1. Validating scope...")
    result = server.call_tool("validate_scope", {"url": target})
    print(f"   {result.get('message', 'Done')}")

    print("\n2. Discovering pages...")
    result = server.call_tool("discover", {"url": target})
    print(f"   Found {result.get('paths_found', 0)} pages")

    print("\n3. Checking security headers...")
    result = server.call_tool("check_headers", {"url": target})
    print(f"   Missing {result.get('missing_headers', 0)} important headers")

    print("\n4. Checking cookies...")
    result = server.call_tool("check_cookies", {"url": target})
    print(f"   Found {result.get('total_issues', 0)} cookie issues")

    print("\n5. Checking SSL/TLS...")
    result = server.call_tool("check_ssl", {"url": target})
    print(f"   Risk level: {result.get('risk_level', 'unknown')}")

    print("\n6. Running Nmap scan (quick)...")
    result = server.call_tool("nmap_checkup", {"url": target, "type_scan": "quick"})
    if result.get('status') == 'completed':
        print(f"   Open ports found: {result.get('num_open_ports', 0)}")
        for port in result.get('open_ports', []):
            print(f"     - Port {port['port']}/{port['protocol']}: {port.get('service', 'unknown')}")
        print(f"   Risk level: {result.get('risk_level', 'unknown')}")
    else:
        print(f"   Error: {result.get('error', 'Unknown error')}")
        if 'installation_help' in result:
            print(f"   Help: {result['installation_help']}")

    print("\n7. Running SQLMap check...")
    result = server.call_tool("sqlmap_checkup", {"url": target})
    if result.get('status') == 'completed':
        print(f"   SQLi Vulnerable: {result.get('vulnerable', False)}")
        print(f"   Risk level: {result.get('risk_level', 'unknown')}")
        print(f"   Recommendation: {result.get('recommendation', 'None')}")
    else:
        print(f"   Error: {result.get('error', 'Unknown error')}")

    print("\n" + "="*60)
    print(f"Evidence saved to: {server.tools.evidence_dir}")
    print("="*60)
from agents.base import Agent

WEB_TOOLS = ["check_headers", "check_cookies", "sqlmap_checkup"]


class WebSecurityAgent(Agent):

    def __init__(self, bus, store, gateway, llm, name="web", max_steps=6):
        role = ("Investigate the web application for vulnerabilities "
                "(SQL injection, missing security headers, insecure cookies). "
                "Each claim must name the vulnerability type, the endpoint AND the "
                "parameter, exactly as your tool results show them, "
                "e.g. 'SQL injection on /rest/products/search (parameter q)'. "
                "Call each tool at most once, then give your final answer.")
        super().__init__(name, role, WEB_TOOLS, bus, store, gateway, llm, max_steps)

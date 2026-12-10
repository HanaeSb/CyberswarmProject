from agents.base import Agent

WEB_TOOLS = ["check_headers", "check_cookies", "sqlmap_checkup"]


class WebSecurityAgent(Agent):

    def __init__(self, bus, store, gateway, llm, name="web", max_steps=4):
        role = ("Investigate the web application for vulnerabilities "
                "(SQL injection, missing security headers, insecure cookies). "
                "Each claim must name the vulnerability type and the endpoint, "
                "e.g. 'SQL injection on /rest/products/search'.")
        super().__init__(name, role, WEB_TOOLS, bus, store, gateway, llm, max_steps)

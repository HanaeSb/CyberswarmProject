from agents.base import Agent

NETWORK_TOOLS = ["nmap_ports"]


class NetworkAgent(Agent):

    def __init__(self, bus, store, gateway, llm, name="network", max_steps=4):
        role = ("Investigate the target host's network exposure: open ports, the "
                "services behind them and their versions. Report each exposed service "
                "that should not be reachable, or that runs a risky/outdated version. "
                "Each claim must name the port, the service and the version, "
                "e.g. 'Port 3306 (mysql, MySQL 5.7.31) is open'. "
                "Call each tool at most once, then give your final answer.")
        super().__init__(name, role, NETWORK_TOOLS, bus, store, gateway, llm, max_steps)

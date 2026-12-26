"""Short check of the Step 2 fixes with the real LLM (a few minutes, not 30).

1. the web agent alone on DVWA           -> must claim BOTH SQL injections
2. the validator alone, on four claims   -> true, true, true, false

Needs DVWA (8081), Juice Shop (3000) and Ollama.   Usage: python test_step2_fixes.py
       python test_step2_fixes.py validator   (only part 2, about 2 minutes)
"""
import asyncio
import sys

from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.gateway import ToolGateway
from core.llm import OllamaLLM
from core.messages import Message
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent

DVWA, JUICE = "http://localhost:8081", "http://localhost:3000"
CLAIMS = [  # (target, claim, expected verdict)
    (DVWA, "Missing security header X-Frame-Options on /", "confirmed"),   # really missing
    (DVWA, "Missing security header X-Content-Type-Options on /", "confirmed"),
    (DVWA, "Missing cookie flag HttpOnly on PHPSESSID for /login.php", "confirmed"),
    (JUICE, "Missing security header X-Frame-Options on /", "rejected"),   # it IS there
]


async def main(make_llm=OllamaLLM):
    only_validator = "validator" in sys.argv[1:]
    bus, store, gw = MessageBus(), EvidenceStore(), ToolGateway()
    lines = []
    if not only_validator:
        web = WebSecurityAgent(bus, store, gw, make_llm())
        result = await web.react(f"Target: {DVWA}\nLook for web vulnerabilities, "
                                 "especially SQL injection.")
        text = " | ".join(str(c) for c in result["claims"])
        lines = [f"{'OK ' if f'{p} ' in text + ' ' else 'BAD'} web claims {p}"
                 for p in ("/vulnerabilities/sqli/", "/vulnerabilities/sqli_blind/")]

    validator = ValidatorAgent(bus, store, gw, make_llm())
    for target, claim, expected in CLAIMS:
        f = store.add_hypothesis(claim, "web", [])
        await validator.handle(Message("coordinator", "validator", "verify_request",
                                       {"finding_id": f.id, "claim": claim, "target": target}))
        got = bus.log[-1].content.get("verdict")
        llm = bus.log[-1].content.get("llm_verdict")
        lines.append(f"{'OK ' if got == expected else 'BAD'} {claim} [{target}]: "
                     f"{got} (expected {expected}; the LLM said {llm})")
    print("\n=== results ===")
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())

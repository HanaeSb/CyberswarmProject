import asyncio

from core.messages import Message
from core.bus import MessageBus
from core.evidence import EvidenceStore


async def main():
    bus = MessageBus()
    store = EvidenceStore()

    # 1. Web agent observes something and makes a claim (hypothesis)
    obs = store.add_observation("web", "sqlmap_checkup", {"vulnerable": True})
    finding = store.add_hypothesis("SQL injection on /rest/products/search", "web", [obs])
    print("Created:", finding.id, finding.state)

    # 2. Web agent asks the validator to verify (A2A message)
    await bus.send(Message("web", "validator", "verify_request",
                           {"finding_id": finding.id}, [obs], confidence=0.8))

    # 3. Validator receives it and gives a verdict
    req = await bus.receive("validator", timeout=1)
    store.add_verdict(req.content["finding_id"], "validator", "confirmed",
                      "reproduced independently")
    print("After verdict:", store.findings[finding.id].state)

    # 4. An agent trying to validate its own claim must fail
    try:
        store.add_verdict(finding.id, "web", "confirmed", "trust me")
    except ValueError as e:
        print("Blocked:", e)

    print("Bus stats:", bus.stats())


asyncio.run(main())

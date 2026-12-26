"""Step 1, Part A: check that sqlmap_checkup now tells the truth.

1. the lab (port 3000) is vulnerable          -> must say True
2. a FIXED copy (port 3001, parameterized query) -> must say False
   (the old tool said True here too: a false positive)
The copy is created and removed by the gateway (only its own container).

Usage:  python test_sqlmap_fix.py      (Docker + Juice Shop running, about 1 minute)
"""
import asyncio

from core.gateway import ToolGateway


def show(name, r):
    print(f"\n{name}: vulnerable = {r.get('vulnerable')}  ({r.get('status')})")
    for t in r.get("test_results", []):
        print(f"   {t.get('url')} param={t.get('param')}: {t.get('vulnerable')}")
        print(f"      {(t.get('verdict_line') or t.get('note') or '')[:110]}")


async def main():
    g = ToolGateway()
    show("LAB (port 3000)", await g.call("sqlmap_checkup", {"url": "http://localhost:3000"}))
    sandbox = await g.call("sandbox_create", {})
    if sandbox.get("status") != "completed":
        print("could not start the copy:", sandbox.get("error"))
        return
    try:
        applied = await g.call("sandbox_apply", {"fix": "parameterize_search"})
        print("\nfix applied to the copy:", applied.get("status"))
        show("FIXED COPY (port 3001)",
             await g.call("sqlmap_checkup", {"url": "http://localhost:3001"}))
    finally:
        print("\ncleanup of the copy:", (await g.cleanup_sandbox())["status"])


if __name__ == "__main__":
    asyncio.run(main())

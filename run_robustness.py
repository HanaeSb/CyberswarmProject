"""Phase 6, step 3: robustness table  -  every fault, every setup, fake mode.

For each fault we run the 5 fake scenarios with the 3 setups and keep
precision and recall. This answers spec section 11:
"Can the system remain reliable when one specialist provides incorrect information?"
and "Which agent roles provide the greatest practical benefit?"

Usage:
    python run_robustness.py
"""
import asyncio
import json
from datetime import datetime
from pathlib import Path

import run_experiment as rx
from core.metrics import evaluate, summarize

FAULT_CASES = [None, "hallucinate", "silent", "misread", "silent@validator",
               "rubberstamp@validator"]


async def main():
    table = []
    for fault in FAULT_CASES:
        rx.FAULT = fault
        for setup in rx.SETUPS:
            results = []
            for scenario, truth in rx.SCENARIO_TRUTH.items():
                decisions, _ = await rx.run(setup, scenario)
                results.append(evaluate(decisions, truth))
            t = summarize(results)
            table.append({"fault": fault or "none", "setup": setup, **t})

    print(f"{'fault':<23}{'setup':<9}{'TP':>4}{'FP':>4}{'TN':>4}{'FN':>4}{'unc':>5}"
          f"{'precision':>11}{'recall':>8}")
    last = None
    for row in table:
        if last and row["fault"] != last:
            print()
        last = row["fault"]
        print(f"{row['fault']:<23}{row['setup']:<9}{row['tp']:>4}{row['fp']:>4}{row['tn']:>4}"
              f"{row['fn']:>4}{row['uncertain']:>5}{str(row['precision']):>11}{str(row['recall']):>8}")

    Path("results").mkdir(exist_ok=True)
    path = Path("results") / f"robustness_{datetime.now():%Y%m%d_%H%M%S}.json"
    path.write_text(json.dumps({"mode": "fake", "rows": table}, indent=2))
    print(f"\nsaved: {path}")


if __name__ == "__main__":
    asyncio.run(main())

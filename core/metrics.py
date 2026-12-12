"""Scoring an investigation against the ground truth  -  Phase 5, step 1.

Spec, section 7: experiments need ground-truth scenarios, so we can measure
how often the team is RIGHT, not only what it says.

For each scenario we know the real vulnerabilities (the "truth"), e.g.
    {"sql injection on /rest/products/search"}
Each final decision of the coordinator is then classified:

    decision   | claim is true      | claim is false
    -----------+--------------------+---------------------
    confirmed  | TP (true positive) | FP (false positive)
    rejected   | FN (missed)        | TN (true negative)
    uncertain  | counted apart: the team did not commit either way

A real vulnerability that nobody even claimed is also a miss (FN).

    precision = TP / (TP + FP)   "when we confirm, are we right?"
    recall    = TP / (TP + FN + uncertain-on-true)   "how many real ones did we confirm?"
"""


def _matches(claim: str, vuln: str) -> bool:
    """A claim matches a real vulnerability if it names the same type AND endpoint."""
    kind, _, endpoint = vuln.lower().partition(" on ")
    c = claim.lower()
    return kind in c and endpoint in c


def evaluate(decisions: list, truth: set) -> dict:
    """decisions: report["findings"] from Coordinator.investigate(); truth: real vulns."""
    r = {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "uncertain": 0}
    found = set()
    for d in decisions:
        real = [v for v in truth if _matches(d["claim"], v)]
        found.update(real)
        if d["decision"] == "confirmed":
            r["tp" if real else "fp"] += 1
        elif d["decision"] == "rejected":
            r["fn" if real else "tn"] += 1
        else:
            r["uncertain"] += 1
            if real:
                r["fn"] += 1          # a real vuln left uncertain is not found
    r["fn"] += len(set(truth) - found)  # real vulns nobody claimed
    return r


def summarize(results: list) -> dict:
    """Add up several evaluate() results and compute precision / recall."""
    total = {k: sum(r[k] for r in results) for k in ("tp", "fp", "tn", "fn", "uncertain")}
    tp, fp, fn = total["tp"], total["fp"], total["fn"]
    total["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
    total["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
    return total


if __name__ == "__main__":
    truth = {"sql injection on /rest/products/search"}
    good = [{"claim": "SQL injection on /rest/products/search (parameter q)", "decision": "confirmed"}]
    fp = [{"claim": "SQL injection on /rest/user/login", "decision": "confirmed"}]
    caught = [{"claim": "SQL injection on /rest/user/login", "decision": "rejected"}]
    print("right confirm  :", evaluate(good, truth))
    print("false positive :", evaluate(fp, truth))
    print("caught the lie :", evaluate(caught, set()))
    print("nothing claimed:", evaluate([], truth))
    print("summary        :", summarize([evaluate(good, truth), evaluate(fp, truth)]))

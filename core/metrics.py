ALIASES = {"sqli": "sql injection", "sql-injection": "sql injection",
           "sql injectable": "sql injection", "injectable": "sql injection"}


def normalize(claim: str) -> str:
    c = claim.lower()
    for alias, name in ALIASES.items():
        if name not in c:
            c = c.replace(alias, name)
    return c


def _matches(claim: str, vuln: str) -> bool:
    kind, _, endpoint = vuln.lower().partition(" on ")
    c = normalize(claim)
    return kind in c and endpoint in c


def evaluate(decisions: list, truth: set) -> dict:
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

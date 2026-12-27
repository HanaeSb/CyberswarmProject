"""Step 2 scorer: compare a run's CONFIRMED findings with an app's answer key.

The answer key (scenarios/real/<app>.json) is the hidden ground truth. The agents
never read it; only this script does, AFTER the run. It scores ONLY the vulnerability
classes listed in the key ("scored_classes", e.g. sql injection), because headers and
open ports depend on the machine and are checked by hand.

Usage:
    python score_range.py scenarios/real/dvwa.json                  # newest run
    python score_range.py scenarios/real/dvwa.json results/full_20261226_120000.json
"""
import glob
import json
import sys

from core.metrics import normalize, evaluate, summarize


def endpoint_of(finding: str) -> str:
    """'SQL injection on /vulnerabilities/sqli/ (parameter id)' -> '/vulnerabilities/sqli/'"""
    after = finding.lower().partition(" on ")[2]
    return after.split(" (")[0].strip()


def kind_of(finding: str) -> str:
    return finding.lower().partition(" on ")[0].strip()


def in_scope(claim: str, classes) -> bool:
    return any(c in normalize(claim) for c in classes)


def matches(claim: str, expected: str) -> bool:
    c = normalize(claim)
    return kind_of(expected) in c and endpoint_of(expected) in c


def main(key_path, run_path):
    key = json.loads(open(key_path).read())
    run = json.loads(open(run_path).read())
    classes = [c.lower() for c in key["scored_classes"]]
    expected = key["expected_findings"]

    # only decisions in a scored class (e.g. SQL injection); headers/ports are set aside
    scored = [d for d in run["decisions"] if in_scope(d["claim"], classes)]
    aside = [d for d in run["decisions"] if not in_scope(d["claim"], classes)]

    # Teaching apps (WebGoat) make many lessons injectable on purpose, so the key
    # scores only the listed endpoints; SQLi found on any OTHER endpoint is set aside
    # rather than counted as a false positive.
    if key.get("score_endpoints") == "listed":
        key_eps = [endpoint_of(e) for e in expected]
        on_listed = lambda d: any(ep in normalize(d["claim"]) for ep in key_eps)
        aside += [d for d in scored if not on_listed(d)]
        scored = [d for d in scored if on_listed(d)]

    # build a truth set in the matcher's "kind on endpoint" form
    truth = {f"{kind_of(e)} on {endpoint_of(e)}" for e in expected}
    r = evaluate(scored, truth)
    s = summarize([r])

    print(f"\n=== {key['app'].upper()}  ({key['target']}) ===")
    print(f"ground truth ({len(expected)} {'/'.join(classes)}):")
    for e in expected:
        hit = any(matches(d["claim"], e) and d["decision"] == "confirmed" for d in scored)
        print(f"  {'FOUND ' if hit else 'MISSED'} {e}")
    extra = [d for d in scored if d["decision"] == "confirmed"
             and not any(matches(d["claim"], e) for e in expected)]
    for d in extra:
        print(f"  FALSE+ {d['claim']} (confirmed but not in the answer key)")
    print(f"\nscored: TP={r['tp']} FP={r['fp']} FN={r['fn']} "
          f"uncertain={r['uncertain']}  |  precision={s['precision']} recall={s['recall']}")
    if aside:
        print(f"\nset aside (checked by hand, not scored): {len(aside)}")
        for d in aside:
            print(f"  [{d['decision']}] {d['claim']}")
    return s


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    key_path = sys.argv[1]
    if len(sys.argv) > 2:
        run_path = sys.argv[2]
    else:
        runs = sorted(glob.glob("results/full_*.json"))
        if not runs:
            sys.exit("no results/full_*.json found; run run_full.py first")
        run_path = runs[-1]
        print(f"(newest run: {run_path})")
    main(key_path, run_path)

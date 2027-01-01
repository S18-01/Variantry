"""Score taint-based rules on cross-function cases (bench/interproc/cases.json)."""
import json
import sys

from .detector import match_source


def run(path="bench/interproc/cases.json"):
    d = json.load(open(path))
    rows, right = [], 0
    tp = fp = fn = tn = 0
    for c in d["cases"]:
        hit = bool(match_source(d["rules"][c["rule"]], c["code"], c["id"] + ".py"))
        ok = hit == c["vulnerable"]
        right += ok
        tp += hit and c["vulnerable"]; fp += hit and not c["vulnerable"]
        fn += (not hit) and c["vulnerable"]; tn += (not hit) and not c["vulnerable"]
        rows.append({"id": c["id"], "vulnerable": c["vulnerable"], "flagged": hit, "ok": ok, "why": c["why"]})
    return {"cases": len(rows), "correct": right, "tp": tp, "fp": fp, "fn": fn, "tn": tn, "rows": rows}


if __name__ == "__main__":
    r = run(*sys.argv[1:])
    print(f"{r['correct']}/{r['cases']} correct  (tp {r['tp']} fp {r['fp']} fn {r['fn']} tn {r['tn']})")
    for x in r["rows"]:
        if not x["ok"]:
            print("  wrong:", x["id"], "flagged" if x["flagged"] else "missed", "-", x["why"])

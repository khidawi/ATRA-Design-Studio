"""
Order rules and rate limits against the attacks the design contract missed (see PROTOCOL.md, written first).

    python measure.py <repository root> <hyperagent_events.json>      writes results.json beside this file
"""
import copy
import hashlib
import json
import math
import os
import sys
from collections import Counter, defaultdict, deque

ROOT, DATA = sys.argv[1], sys.argv[2]
sys.path[:0] = [ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "docs", "validation", "astra-design-time-benchmark-2026-11-25", "scripts")]
from astra_model import events as EV                                   # noqa: E402
from design_bench import design, to_astra                              # noqa: E402
from learned import real                                               # noqa: E402
from learned.tgn import simulate as S                                  # noqa: E402

SEEDS = (7, 11, 12, 13, 14)
RATE_WINDOW, RUN_GAP = 60.0, 900.0
STRUCTURAL = ("novel_target", "kind_switch", "lateral_chain")
BEHAVIOURAL = ("order_swap", "burst_repeat", "metronome", "slow_drip")


def annotate(stream):
    """Each event with what the platform and SDK would add: the agent's previous tool call in the run, and how often it called this tool in the last 60 s."""
    last, seen, out = {}, defaultdict(deque), []
    for e in sorted(stream, key=lambda x: x["t"]):
        a = to_astra(e)
        if a["kind"] == "tool_call":
            agent, tool, t = a["agent"], a["tool"], a["t"]
            prev = last.get(agent)
            if prev and t - prev[1] < RUN_GAP:
                a["prev_tool"] = prev[0]
            window = seen[(agent, tool)]                                # times only rise, so old ones can be dropped from the front
            while window and window[0] <= t - RATE_WINDOW:
                window.popleft()
            a["recent_calls"] = len(window)
            window.append(t)
            last[agent] = (tool, t)
        out.append((e, a))
    return out


def learn(train, estate):
    """The rules, from normal training traffic only."""
    follows, most = defaultdict(set), Counter()
    for _e, a in annotate(train):
        if a["kind"] != "tool_call":
            continue
        if "prev_tool" in a:
            follows[a["agent"]].add((a["prev_tool"], a["tool"]))
        most[(a["agent"], a["tool"])] = max(most[(a["agent"], a["tool"])], a["recent_calls"] + 1)
    chains = {n: {(x, y) for x in ag.tools for y in ag.tools if (x, y) not in follows[n]} for n, ag in estate.agents.items()}
    rates = {n: {t: (most[(n, t)], int(RATE_WINDOW)) for t in ag.tools if most[(n, t)]} for n, ag in estate.agents.items()}
    return chains, rates


def with_rules(chains=None, rates=None):
    E = design()
    for n, ag in E.agents.items():
        if chains:
            ag.prohibited_chains = set(chains[n])
        if rates:
            ag.rate_limits = dict(rates[n])
    return E


def window_key(e):
    return (e["agent"], S.window_of(e["t"]))


def measure(E, ds):
    def windows(stream):
        by = defaultdict(list)
        for e, a in annotate(stream):
            by[window_key(e)].append((e, a))
        return by

    def flagged(items):
        hits = [EV.conforms(E, a) for _e, a in items]
        assert not any(h["outcome"] == "UNVERIFIED" for h in hits), next(h for h in hits if h["outcome"] == "UNVERIFIED")
        return sum(1 for h in hits if h["outcome"] == "DIVERGES"), Counter(c for h in hits for c in h["classes"])

    prof = set(ds["data"]["agents"])
    normal = windows(ds["test"])
    keys = [k for k, v in normal.items() if k[0] in prof and len(v) >= 3]
    res = {"normal": {"windows": len(keys), "flagged": 0, "actions": 0, "actions_flagged": 0, "classes": Counter()}, "families": {}}
    for k in keys:
        n, cls = flagged(normal[k])
        r = res["normal"]
        r["flagged"] += bool(n)
        r["actions"] += len(normal[k])
        r["actions_flagged"] += n
        r["classes"].update(cls)
    for fam, attack in ds["attacks"].items():
        by = windows(attack["events"])
        r = {"episodes": len(attack["victims"]), "flagged": 0, "actions": 0, "actions_flagged": 0, "classes": Counter()}
        for k in attack["victims"]:
            items = by[tuple(k)]
            n, cls = flagged(items)
            r["flagged"] += bool(n)
            r["actions"] += len(items)
            r["actions_flagged"] += n
            r["classes"].update(cls)
        res["families"][fam] = r
    return res


def main():
    raw = json.load(open(DATA, encoding="utf-8"))
    out = {"data_sha256": hashlib.sha256(open(DATA, "rb").read()).hexdigest(), "events": len(raw), "rules": {}, "variants": {}}
    normal_hashes = []
    totals = {}
    for seed in SEEDS:
        ds = real.make_dataset(raw, seed=seed, episodes=14)
        normal_hashes.append(hashlib.sha256(json.dumps(ds["test"], sort_keys=True).encode()).hexdigest())
        chains, rates = learn(ds["train"], design())
        roomy = {n: {t: (math.ceil(c * 1.25), w) for t, (c, w) in r.items()} for n, r in rates.items()}
        out["rules"][seed] = {"order": {n: sorted(map(list, c)) for n, c in chains.items()}, "rate": {n: {t: v[0] for t, v in r.items()} for n, r in rates.items()}}
        for name, E in (("none", with_rules()), ("order", with_rules(chains=chains)), ("rate", with_rules(rates=rates)),
                        ("both", with_rules(chains=chains, rates=rates)), ("rate_plus_25", with_rules(rates=roomy)), ("both_plus_25", with_rules(chains=chains, rates=roomy))):
            res = measure(E, ds)
            out["variants"].setdefault(name, {})[seed] = res
            t = totals.setdefault(name, defaultdict(Counter))
            for fam, r in list(res["families"].items()) + [("normal", res["normal"])]:
                t[fam].update({k: v for k, v in r.items() if isinstance(v, int)})
    out["totals"] = {name: {fam: dict(c) for fam, c in t.items()} for name, t in totals.items()}
    out["normal_stream_is_the_same_for_every_seed"] = len(set(normal_hashes)) == 1
    json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results.json"), "w"), indent=1)

    print("normal test stream identical across seeds:", out["normal_stream_is_the_same_for_every_seed"])
    for name, t in out["totals"].items():
        print("\n== " + name)
        for fam in STRUCTURAL + BEHAVIOURAL + ("normal",):
            r = t[fam]
            total = r.get("windows") if fam == "normal" else r["episodes"]
            print(f"  {fam:14} {r['flagged']:5} of {total:5}   actions {r['actions_flagged']:5} of {r['actions']:5}")
        print(f"  behavioural    {sum(t[f]['flagged'] for f in BEHAVIOURAL):5} of {sum(t[f]['episodes'] for f in BEHAVIOURAL):5}")
    first = out["rules"][SEEDS[0]]
    print("\nrate limits learned:", first["rate"])
    print("order rules learned (forbidden pairs):", {n: len(v) for n, v in first["order"].items()})


if __name__ == "__main__":
    main()

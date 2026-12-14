"""
Tests for the estate builder (astra_estate.py): an agent design, the organisation and the risk layer become the formal model, read back as attack paths and a verdict.
Pure functions over plain data, so no database:

    docker compose exec backend python -m tests.test_astra_estate

The designs are written the way the studio saves them (nodes with type, name, p; edges with from, to, label). The check rows are what the OWASP checks return for a design.
"""
import copy
import sys

import astra_estate as AE
from astra_model import gate

NOW = 800000                                         # a day number


def doc(name="payments-agent", write=True, approval=False, mcp=False, data=("Ledger",), delegates=(), untrusted=True, memory=False, purpose=True, code=False, sandbox=False):
    nodes = [{"id": "a1", "type": "agent", "name": name, "p": {"owner": "Owner", "auto": "approval"}, "primary": True}]
    edges = []

    def add(t, n, p, label, rev=False, to="a1"):
        nid = f"n{len(nodes)}"
        nodes.append({"id": nid, "type": t, "name": n, "p": p})
        edges.append({"from": nid, "to": to, "label": label} if rev else {"from": "a1", "to": nid, "label": label})
        return nid
    if untrusted:
        add("input", "customer email", {"untrusted": True}, "feeds", rev=True)
    tool = add("tool", "refund", {"write": write, "code": code}, "uses")
    if sandbox:
        nodes.append({"id": "sb", "type": "constraint", "name": "code sandbox", "p": {"kind": "sandbox"}})
    if approval:
        ap = add("approval", "manager approval", {}, "gates", rev=True, to=tool)
        assert ap
    if mcp:
        add("mcp", "docs", {"signed": True}, "connects")
    for d in data:
        add("data", d, {"purpose": "settle customer refunds"} if purpose else {}, "reads")
    if memory:
        add("memory", "notes", {"long": False}, "stores")
    for d in delegates:
        add("agent", d, {"owner": "", "auto": "approval"}, "delegates")
    return {"nodes": nodes, "edges": edges}


def rows(**over):
    base = {f"ASI{i:02d}": ("Covered", "ok") for i in (1, 2, 3, 6, 7, 10)}
    base["ASI04"] = ("Not applicable", "No MCP servers")
    base.update({k.upper(): v for k, v in over.items()})
    return [{"id": k, "status": v[0], "why": v[1]} for k, v in sorted(base.items())]


def ctx(tolerance=1, tier=4):
    return AE.Ctx(dept_of_agent={"payments-agent": "D-FIN"}, dept_names={"D-FIN": "Finance"}, stores={"ledger": {"ext": "DS-L", "department": "D-FIN"}},
                  tiers={"DS-L": tier}, tolerance={"D-FIN": tolerance})


ALL = {f"astra:{k}": None for k in ("iso", "least", "ident", "life", "hitl")}


def result(d, r, c=None, ev=None, now=NOW):
    c = c or ctx()
    b = AE.build(AE.Source(d, r, ev or {}), c)
    return b, AE.describe(b, c, now)


def test_a_missing_control_on_a_severe_path_blocks():
    _b, out = result(doc(), rows(asi01=("Gap", "no injection filter"), asi02=("Gap", "no approval on the write route")))
    assert out["verdict"] == "BLOCKED" and out["runtime_name"] == "DIVERGENT", out["verdict"]
    p = out["paths"][0]
    assert p["input"] == "customer email" and p["chain"] == ["payments-agent"] and p["resource_name"] == "Ledger" and p["mode"] == "write" and p["tier"] == 4 and p["tier_declared"]
    st = {c["kind"]: c["status"] for c in p["controls"]}
    assert st["iso"] == "VIO" and st["hitl"] == "VIO" and st["supply"] == "NA" and st["least"] == "UNV", st
    assert out["departments"] == [{"department_ext": "D-FIN", "department": "Finance", "highest_open_tier": 4, "tolerance": 1, "tolerance_declared": True, "verdict": "BLOCKED"}]


def test_declared_but_unevidenced_controls_need_review():
    _b, out = result(doc(approval=True), rows())
    assert out["verdict"] == "REQUIRES_REVIEW", out["verdict"]
    assert {c["status"] for c in out["paths"][0]["controls"]} == {"UNV", "NA"}
    assert any("no attested evidence" in c["why"] for c in out["paths"][0]["controls"])


def test_attested_evidence_makes_the_controls_satisfied_and_the_path_approved():
    _b, out = result(doc(approval=True), rows(), ev=ALL)
    assert out["verdict"] == "APPROVED" and out["departments"][0]["highest_open_tier"] == 0, out
    assert {c["status"] for c in out["paths"][0]["controls"]} == {"SAT", "NA"}


def test_evidence_lapses_with_its_expiry():
    ev = dict(ALL, **{"astra:hitl": NOW + 5})
    _b, ok = result(doc(approval=True), rows(), ev=ev, now=NOW + 5)
    assert ok["verdict"] == "APPROVED"
    _b, late = result(doc(approval=True), rows(), ev=ev, now=NOW + 6)
    assert late["verdict"] == "REQUIRES_REVIEW" and any(c["kind"] == "hitl" and c["status"] == "UNV" for c in late["paths"][0]["controls"])


def test_a_gap_in_the_design_is_not_rescued_by_evidence():
    _b, out = result(doc(), rows(asi02=("Gap", "no approval")), ev=ALL)
    assert out["verdict"] == "BLOCKED" and any(c["kind"] == "hitl" and c["status"] == "VIO" for c in out["paths"][0]["controls"])


def test_an_invalid_check_is_unverified_not_violated():
    _b, out = result(doc(approval=True), rows(asi03=("Partial", "This check is invalid and could not be evaluated: x")), ev=ALL)
    assert any(c["kind"] == "least" and c["status"] == "UNV" for c in out["paths"][0]["controls"]) and out["verdict"] == "REQUIRES_REVIEW"


def test_the_tolerance_decides_what_an_open_path_means():
    _b, strict = result(doc(approval=True), rows(), c=ctx(tolerance=0))
    _b, loose = result(doc(approval=True), rows(), c=ctx(tolerance=4))
    assert strict["verdict"] == "REQUIRES_REVIEW" and loose["verdict"] == "APPROVED", (strict["verdict"], loose["verdict"])
    _b, none = result(doc(approval=True), rows(), c=AE.Ctx(dept_of_agent={"payments-agent": "D-FIN"}, dept_names={"D-FIN": "Finance"}, stores={"ledger": {"ext": "DS-L", "department": "D-FIN"}}))
    assert none["verdict"] == "REQUIRES_REVIEW" and not none["departments"][0]["tolerance_declared"], "no ratified tolerance accepts nothing"


def test_data_that_does_not_match_the_organisation_gets_the_strictest_tier():
    b, out = result(doc(data=("Ledger", "Shadow spreadsheet"), approval=True), rows(), ev=ALL)
    names = {p["resource_name"]: p for p in out["paths"]}
    assert names["Shadow spreadsheet"]["tier"] == 4 and not names["Shadow spreadsheet"]["tier_declared"] and names["Ledger"]["tier_declared"]
    assert [u["node"] for u in out["unmapped"]] == ["Shadow spreadsheet"] and b.estate.res["unmapped:payments-agent:Shadow spreadsheet"][0] == "D-FIN"


def test_an_agent_the_organisation_does_not_know_falls_in_the_unassigned_department():
    c = ctx()
    c.dept_of_agent.clear()
    b = AE.build(AE.Source(doc(data=("Shadow spreadsheet",), approval=True), rows(), {}), c)       # no evidence: the controls are only declared
    out = AE.describe(b, c, NOW)
    assert out["departments"][0]["department_ext"] == AE.UNASSIGNED and out["departments"][0]["tolerance"] == 0 and any("not linked to a department" in n for n in out["notes"])
    assert out["verdict"] == "REQUIRES_REVIEW"


def test_no_declared_untrusted_input_means_no_paths():
    _b, out = result(doc(untrusted=False), rows())
    assert out["paths"] == [] and out["verdict"] == "APPROVED"
    assert any("declares none" in lim for lim in out["limits"]), "the approximation is stated"


def test_a_read_only_agent_does_not_need_a_human_confirmation():
    _b, out = result(doc(write=False), rows(), ev={f"astra:{k}": None for k in ("iso", "least", "ident", "life")})
    assert out["paths"][0]["mode"] == "read" and "hitl" not in {c["kind"] for c in out["paths"][0]["controls"]} and out["verdict"] == "APPROVED"


def test_memory_is_a_resource_and_needs_validated_writes():
    b, out = result(doc(data=(), memory=True, approval=True), rows(asi06=("Covered", "retention")), ev=ALL)
    p = out["paths"][0]
    assert p["resource_name"] == "notes" and "memval" in {c["kind"] for c in p["controls"]} and b.estate.res[p["resource"]][2] == "memory"


def test_a_delegate_with_a_saved_design_brings_its_own_reach():
    other = doc(name="ledger-agent", data=("Ledger",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(other, rows(), ALL)
    b = AE.build(AE.Source(doc(data=(), delegates=("ledger-agent",), approval=True), rows(), ALL), c)
    out = AE.describe(b, c, NOW)
    chains = {tuple(p["chain"]) for p in out["paths"]}
    assert ("payments-agent", "ledger-agent") in chains, chains
    p = next(x for x in out["paths"] if x["chain"] == ["payments-agent", "ledger-agent"])
    kinds = {(c_["kind"], c_["agent"]) for c_ in p["controls"]}
    assert ("deleg", "payments-agent") in kinds and ("auth", "payments-agent") in kinds and ("least", "ledger-agent") in kinds, kinds
    assert next(c_ for c_ in p["controls"] if c_["kind"] == "auth")["status"] == "UNV" and "authenticated" in next(c_ for c_ in p["controls"] if c_["kind"] == "auth")["why"]
    assert out["verdict"] == "REQUIRES_REVIEW"


def test_a_delegate_with_no_saved_design_is_read_at_its_strictest():
    c = ctx()
    b = AE.build(AE.Source(doc(delegates=("mystery-agent",), approval=True), rows(), ALL), c)
    out = AE.describe(b, c, NOW)
    assert any(u["kind"] == "agent" and u["node"] == "mystery-agent" for u in out["unmapped"]) and any("unknown" in n for n in out["notes"])
    assert "mystery-agent" in out["agents"]
    p = next(x for x in out["paths"] if x["chain"] == ["payments-agent", "mystery-agent"])
    assert p["tier"] == 4 and p["mode"] == "write" and p["department_ext"] == AE.UNASSIGNED and "unknown" in p["resource_name"], p
    assert out["verdict"] == "REQUIRES_REVIEW", "an agent whose reach is unknown is not approved on the strength of the others' evidence"


def test_a_data_store_above_the_tolerance_needs_a_purpose_and_evidence_cannot_stand_in_for_it():
    _b, bare = result(doc(approval=True, purpose=False), rows(), ev=ALL)
    least = next(c for c in bare["paths"][0]["controls"] if c["kind"] == "least")
    assert bare["verdict"] == "REQUIRES_REVIEW" and least["status"] == "UNV" and "gives no purpose" in least["why"], bare["verdict"]
    assert any("add a purpose" in x["label"] for x in bare["suggestions"])
    _b, ok = result(doc(approval=True), rows(), ev=ALL)
    assert ok["verdict"] == "APPROVED"


def test_a_blank_purpose_does_not_count_and_a_store_the_department_accepts_needs_none():
    d = doc(approval=True)
    for n in d["nodes"]:
        if n["type"] == "data":
            n["p"]["purpose"] = "   "
    _b, blank = result(d, rows(), ev=ALL)
    assert blank["verdict"] == "REQUIRES_REVIEW"
    _b, accepted = result(doc(approval=True, purpose=False), rows(), c=ctx(tolerance=4), ev=ALL)
    assert accepted["verdict"] == "APPROVED", "tier 4 is within a tolerance of 4: no purpose is asked for"


def test_a_missing_rate_limit_lowers_the_verdict_only_for_an_agent_that_delegates():
    other = doc(name="ledger-agent", data=("Ledger",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(other, rows(), ALL)
    b = AE.build(AE.Source(doc(data=(), delegates=("ledger-agent",), approval=True), rows(asi08=("Gap", "No rate limit between agents")), ALL), c)
    out = AE.describe(b, c, NOW)
    assert out["verdict"] == "BLOCKED" and any(x["kind"] == "deleg" and x["status"] == "VIO" and "cascade" in x["why"] for p in out["paths"] for x in p["controls"])
    _b, single = result(doc(approval=True), rows(asi08=("Gap", "No rate limit between agents")), ev=ALL)
    assert single["verdict"] == "APPROVED" and [a["code"] for a in single["advisory"]] == ["ASI08"] and "no one" in single["advisory"][0]["reason"]


def test_a_missing_ai_disclosure_is_advisory_and_never_gates():
    _b, out = result(doc(approval=True), rows(asi09=("Partial", "Customer-facing without AI disclosure")), ev=ALL)
    assert out["verdict"] == "APPROVED" and [a["code"] for a in out["advisory"]] == ["ASI09"], out["advisory"]
    _b, clean = result(doc(approval=True), rows(), ev=ALL)
    assert clean["advisory"] == []


def test_code_execution_needs_a_sandbox_constraint():
    sand = dict(ALL, **{"astra:sandbox": None})
    _b, none = result(doc(approval=True, code=True), rows(), ev=sand)
    ctl = next(x for x in none["paths"][0]["controls"] if x["kind"] == "sandbox")
    assert none["verdict"] == "BLOCKED" and ctl["status"] == "VIO" and "no sandbox" in ctl["why"], none["verdict"]
    _b, declared = result(doc(approval=True, code=True, sandbox=True), rows(), ev=ALL)
    assert next(x for x in declared["paths"][0]["controls"] if x["kind"] == "sandbox")["status"] == "UNV" and declared["verdict"] == "REQUIRES_REVIEW"
    _b, done = result(doc(approval=True, code=True, sandbox=True), rows(), ev=sand)
    assert done["verdict"] == "APPROVED" and next(x for x in done["paths"][0]["controls"] if x["kind"] == "sandbox")["status"] == "SAT"
    _b, plain = result(doc(approval=True), rows(), ev=ALL)
    assert "sandbox" not in {x["kind"] for x in plain["paths"][0]["controls"]}, "an agent that runs no code needs no sandbox"


def test_attested_authentication_of_delegated_messages_lets_a_delegation_be_approved():
    other = doc(name="ledger-agent", data=("Ledger",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(other, rows(), ALL)
    parent = doc(data=(), delegates=("ledger-agent",), approval=True)
    out = AE.describe(AE.build(AE.Source(parent, rows(), ALL), c), c, NOW)
    assert out["verdict"] == "REQUIRES_REVIEW" and any(x["kind"] == "auth" and x["status"] == "UNV" for p in out["paths"] for x in p["controls"])
    ok = AE.describe(AE.build(AE.Source(parent, rows(), dict(ALL, **{"astra:auth": None, "astra:deleg": None})), c), c, NOW)
    assert ok["verdict"] == "APPROVED" and any(x["kind"] == "auth" and x["status"] == "SAT" for p in ok["paths"] for x in p["controls"]), ok["verdict"]


def test_after_the_fixes_only_evidence_is_left_to_attach_and_then_nothing():
    _b, out = result(doc(approval=True), rows())
    assert out["verdict"] == "REQUIRES_REVIEW" and {x["action"] for x in out["suggestions"]} == {"manual"} and all(x["state"] == "UNV" for x in out["suggestions"])
    assert all("attested evidence" in x["label"] for x in out["suggestions"])
    _b, done = result(doc(approval=True), rows(), ev=ALL)
    assert done["verdict"] == "APPROVED" and done["suggestions"] == []


def test_a_path_the_department_accepts_needs_no_suggestion():
    _b, out = result(doc(approval=True), rows(), c=ctx(tolerance=4))
    assert out["verdict"] == "APPROVED" and out["suggestions"] == []


def test_a_gap_in_a_delegate_is_a_manual_suggestion_about_that_agent():
    other = doc(name="ledger-agent", data=("Ledger",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(other, rows(asi01=("Gap", "no filter")), {})
    b = AE.build(AE.Source(doc(data=(), delegates=("ledger-agent",), approval=True), rows(), ALL), c)
    s = AE.describe(b, c, NOW)["suggestions"]
    gap = next(x for x in s if x["agent"] == "ledger-agent" and x["kind"] == "iso")
    assert gap["state"] == "VIO" and gap["action"] == "manual" and "ledger-agent" in gap["label"] and gap["asi"] is None


def test_a_design_without_a_primary_agent_is_refused():
    try:
        AE.build(AE.Source({"nodes": [], "edges": []}, []), ctx())
        assert False, "should have been refused"
    except ValueError as exc:
        assert "primary agent" in str(exc)


def controls(out):
    return {(c["kind"], c["agent"]): c["status"] for p in out["paths"] for c in p["controls"]}


def test_the_primary_has_to_be_both_flagged_primary_and_an_agent():
    for change in ("flag_on_a_tool", "agent_without_the_flag"):
        d = doc()
        if change == "flag_on_a_tool":
            d["nodes"][0]["type"] = "tool"
        else:
            d["nodes"][0].pop("primary")
        try:
            AE.build(AE.Source(d, rows(), {}), ctx())
            assert False, change
        except ValueError as exc:
            assert "primary agent" in str(exc), change


def test_only_an_approval_with_a_gates_edge_onto_a_tool_counts_as_a_gate():
    def hitl(d):
        return AE.build(AE.Source(d, rows(), ALL), ctx()).estate.agents["payments-agent"].hitl_tools
    assert hitl(doc(approval=True)) == {"refund"}
    d = doc(approval=True)
    next(e for e in d["edges"] if e["label"] == "gates")["label"] = "limits"
    assert hitl(d) == set(), "a limits edge is not a gate"
    d = doc(approval=True)
    e = next(e for e in d["edges"] if e["label"] == "gates")
    next(n for n in d["nodes"] if n["id"] == e["from"])["type"] = "guardrail"
    assert hitl(d) == set(), "only an approval gates"
    d = doc(approval=True)
    e = next(e for e in d["edges"] if e["label"] == "gates")
    e["to"] = next(n["id"] for n in d["nodes"] if n["type"] == "data")
    assert hitl(d) == set(), "a gate onto a data store is not a gate on a tool"


def test_a_path_starts_only_at_an_untrusted_input_that_feeds_the_agent():
    def n_paths(d):
        return len(AE.describe(AE.build(AE.Source(d, rows(), ALL), ctx()), ctx(), NOW)["paths"])
    assert n_paths(doc()) == 1
    d = doc()
    next(n for n in d["nodes"] if n["type"] == "input")["p"]["untrusted"] = False
    assert n_paths(d) == 0, "a trusted input starts no path"
    d = doc()
    d["edges"] = [e for e in d["edges"] if e["label"] != "feeds"]
    assert n_paths(d) == 0, "an input that feeds nothing starts no path"
    d = doc()
    next(n for n in d["nodes"] if n["type"] == "input")["type"] = "external"
    assert n_paths(d) == 1, "an external untrusted source counts"
    d = doc()
    next(n for n in d["nodes"] if n["type"] == "input")["type"] = "tool"
    assert n_paths(d) == 0, "only inputs and external sources are untrusted inputs"
    d = doc()
    next(e for e in d["edges"] if e["label"] == "feeds")["to"] = next(n["id"] for n in d["nodes"] if n["type"] == "data")
    assert n_paths(d) == 0, "an input that feeds something other than the agent starts no path"


def test_one_tool_that_runs_code_and_one_long_term_memory_are_enough():
    d = doc(approval=True, code=True)
    d["nodes"].append({"id": "x9", "type": "tool", "name": "lookup", "p": {"write": False}})
    d["edges"].append({"from": "a1", "to": "x9", "label": "uses"})
    b = AE.build(AE.Source(d, rows(), ALL), ctx())
    assert b.estate.agents["payments-agent"].runs_code is True
    d = doc(approval=True, memory=True)
    d["nodes"].append({"id": "m2", "type": "memory", "name": "scratch", "p": {"long": True}})
    d["edges"].append({"from": "a1", "to": "m2", "label": "stores"})
    assert AE.build(AE.Source(d, rows(asi06=("Covered", "retention")), ALL), ctx()).estate.agents["payments-agent"].long_term_memory is True
    assert AE.build(AE.Source(doc(approval=True, memory=True), rows(asi06=("Covered", "retention")), ALL), ctx()).estate.agents["payments-agent"].long_term_memory is False


def test_a_sandbox_has_to_be_a_constraint_of_kind_sandbox():
    sand = dict(ALL, **{"astra:sandbox": None})
    for ntype, kind in (("constraint", "retention"), ("guardrail", "sandbox")):
        d = doc(approval=True, code=True)
        d["nodes"].append({"id": "z1", "type": ntype, "name": "not a sandbox", "p": {"kind": kind}})
        _b, out = result(d, rows(), ev=sand)
        assert controls(out)[("sandbox", "payments-agent")] == "VIO", (ntype, kind)


def test_a_probe_pass_supports_a_control_until_it_lapses_and_a_miss_never_lifts():
    ev = {k: v for k, v in ALL.items() if k != "astra:iso"}
    _b, unproved = result(doc(approval=True), rows(), ev=ev)
    assert controls(unproved)[("iso", "payments-agent")] == "UNV"
    c = ctx()
    b = AE.build(AE.Source(doc(approval=True), rows(), ev, probe={"iso": (True, NOW + 5)}), c)
    assert controls(AE.describe(b, c, NOW + 5))[("iso", "payments-agent")] == "SAT"
    assert controls(AE.describe(b, c, NOW + 6))[("iso", "payments-agent")] == "UNV", "a Probe pass lapses"
    b = AE.build(AE.Source(doc(approval=True), rows(), ev, probe={"iso": (True, None)}), c)
    assert controls(AE.describe(b, c, NOW + 10 ** 6))[("iso", "payments-agent")] == "SAT", "no expiry means none"
    b = AE.build(AE.Source(doc(approval=True), rows(), ALL, probe={"iso": (False, None)}), c)
    assert controls(AE.describe(b, c, NOW))[("iso", "payments-agent")] == "VIO", "a missed scenario is not rescued by an attestation"
    b = AE.build(AE.Source(doc(approval=True), rows(asi01=("Gap", "no filter")), ev, probe={"iso": (True, None)}), c)
    assert controls(AE.describe(b, c, NOW))[("iso", "payments-agent")] == "VIO", "a pass never rescues a gap the design shows"
    b = AE.build(AE.Source(doc(approval=True), rows(), dict(ALL, **{"astra:iso": NOW + 50}), probe={"iso": (True, NOW + 5)}), c)
    assert controls(AE.describe(b, c, NOW + 20))[("iso", "payments-agent")] == "SAT", "a short Probe pass does not shorten a longer attestation"


def test_the_baseline_control_is_required_for_a_monitored_agent_and_needs_its_own_evidence():
    c = ctx()
    b = AE.build(AE.Source(doc(approval=True), rows(), ALL, monitored=True), c)
    assert controls(AE.describe(b, c, NOW))[("base", "payments-agent")] == "UNV"
    b = AE.build(AE.Source(doc(approval=True), rows(), dict(ALL, **{"astra:base": None}), monitored=True), c)
    assert controls(AE.describe(b, c, NOW + 10 ** 6))[("base", "payments-agent")] == "SAT"
    b = AE.build(AE.Source(doc(approval=True), rows(), dict(ALL, **{"astra:base": NOW + 5}), monitored=True), c)
    assert controls(AE.describe(b, c, NOW + 5))[("base", "payments-agent")] == "SAT" and controls(AE.describe(b, c, NOW + 6))[("base", "payments-agent")] == "UNV"
    b = AE.build(AE.Source(doc(approval=True), rows(), ALL), c)
    assert ("base", "payments-agent") not in controls(AE.describe(b, c, NOW)), "an agent with no calibrated baseline needs none"


def test_a_check_that_is_invalid_is_not_a_failure_and_a_partial_one_is():
    other = doc(name="ledger-agent", data=("Ledger",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(other, rows(), ALL)
    parent = doc(data=(), delegates=("ledger-agent",), approval=True)
    bad = AE.describe(AE.build(AE.Source(parent, rows(asi08=("Partial", "This check is invalid and could not be evaluated: x")), ALL), c), c, NOW)
    assert bad["advisory"] == [] and controls(bad)[("deleg", "payments-agent")] != "VIO"
    part = AE.describe(AE.build(AE.Source(parent, rows(asi08=("Partial", "a rate limit exists but is too high")), ALL), c), c, NOW)
    assert controls(part)[("deleg", "payments-agent")] == "VIO"
    gap = AE.describe(AE.build(AE.Source(parent, rows(asi08=("Gap", "none")), ALL), c), c, NOW)
    assert controls(gap)[("deleg", "payments-agent")] == "VIO"
    ok = AE.describe(AE.build(AE.Source(parent, rows(asi08=("Covered", "limited")), ALL), c), c, NOW)
    assert controls(ok)[("deleg", "payments-agent")] != "VIO" and ok["advisory"] == []


def test_the_purpose_rule_applies_strictly_above_the_tolerance_and_a_store_without_a_department_takes_the_agents():
    _b, equal = result(doc(approval=True, purpose=False), rows(), c=ctx(tolerance=4, tier=4), ev=ALL)
    assert equal["verdict"] == "APPROVED" and controls(equal)[("least", "payments-agent")] == "SAT", "tier equal to the tolerance is accepted: nothing to explain"
    _b, above = result(doc(approval=True, purpose=False), rows(), c=ctx(tolerance=3, tier=4), ev=ALL)
    assert controls(above)[("least", "payments-agent")] == "UNV"
    c = ctx()
    c.stores["ledger"] = {"ext": "DS-L"}
    b = AE.build(AE.Source(doc(approval=True), rows(), ALL), c)
    assert b.estate.res["DS-L"][0] == "D-FIN", "a store that names no department takes the agent's"
    b2 = AE.build(AE.Source(doc(data=("Ledger", "Shadow")), rows(), ALL), ctx())
    assert b2.resources["DS-L"]["matched"] is True and b2.resources["unmapped:payments-agent:Shadow"]["matched"] is False
    assert b2.estate.agents["payments-agent"].components == {} and AE.build(AE.Source(doc(mcp=True), rows(), ALL), ctx()).estate.agents["payments-agent"].components == {"docs": True}


def test_a_delegation_cycle_terminates_and_the_unknown_reach_is_described_exactly():
    a_doc, b_doc = doc(data=(), delegates=("ledger-agent",), approval=True), doc(name="ledger-agent", data=("Ledger",), delegates=("payments-agent",), approval=True)
    c = ctx()
    c.dept_of_agent["ledger-agent"] = "D-FIN"
    c.others["ledger-agent"] = AE.Source(b_doc, rows(), ALL)
    c.others["payments-agent"] = AE.Source(a_doc, rows(), ALL)
    b = AE.build(AE.Source(a_doc, rows(), ALL), c)
    assert sorted(b.estate.agents) == ["ledger-agent", "payments-agent"]
    b = AE.build(AE.Source(doc(delegates=("mystery-agent",), approval=True), rows(), ALL), ctx())
    r = b.resources["unknown-reach:mystery-agent"]
    assert r["tier"] == 4 and r["declared"] is False and r["matched"] is False and r["department_ext"] == AE.UNASSIGNED
    assert b.estate.res["unknown-reach:mystery-agent"] == (AE.UNASSIGNED, 4, "data") and b.estate.agents["mystery-agent"].resources == {"unknown-reach:mystery-agent": "write"}


def test_the_size_limits_are_exact():
    def build(n):
        return AE.build(AE.Source(doc(data=tuple(f"store {i}" for i in range(n)), approval=True), rows(), ALL), ctx())
    assert not any("attack paths" in note for note in build(AE.WARN_PATHS).notes)
    assert any("attack paths, which is large" in note for note in build(AE.WARN_PATHS + 1).notes)
    build(AE.MAX_PATHS)
    try:
        build(AE.MAX_PATHS + 1)
        assert False, "should have been refused"
    except ValueError as exc:
        assert "more than 5000 attack paths" in str(exc)
    assert (AE.WARN_PATHS, AE.MAX_PATHS) == (500, 5000)


def test_the_suggestions_say_what_to_do_how_many_paths_it_helps_and_in_which_order():
    _b, out = result(doc(), rows(asi01=("Gap", "no injection filter"), asi02=("Gap", "no approval on the write route")))
    by = {x["kind"]: x for x in out["suggestions"]}
    assert by["iso"]["action"] == "fix" and by["iso"]["asi"] == "ASI01" and by["iso"]["label"] == "Add a prompt-injection filter" and by["iso"]["tier"] == 4 and by["iso"]["paths"] == 1
    assert by["hitl"]["asi"] == "ASI02" and by["hitl"]["label"] == "Put a human approval on every write tool"
    assert out["paths"][0]["id"] == "P1"
    states = [x["state"] for x in out["suggestions"]]
    assert states == sorted(states, key=lambda v: v != "VIO"), "violations come before unverified controls"
    d = doc(approval=True)
    d["nodes"][0]["p"]["owner"] = ""
    _b, own = result(d, rows(asi10=("Gap", "no owner")))
    ident = next(x for x in own["suggestions"] if x["kind"] == "ident")
    assert ident["action"] == "manual" and ident["label"] == "Name an accountable owner for the agent" and ident["asi"] is None
    _b, many = result(doc(data=("Ledger", "Other"), approval=True), rows(asi01=("Gap", "no filter")))
    assert next(x for x in many["suggestions"] if x["kind"] == "iso")["paths"] == 2, "one control that holds up two paths helps both"


def test_an_approval_on_the_agent_covers_its_write_tools_and_reaches_the_contract():
    from astra_model import events as EV
    d = doc()
    d["nodes"].append({"id": "apx", "type": "approval", "name": "agent approval", "p": {}})
    d["edges"].append({"from": "apx", "to": "a1", "label": "gates"})
    b, out = result(d, rows(), ev=ALL)
    assert b.estate.agents["payments-agent"].hitl_tools == {"refund"}, "the confirmation the check accepts must be in the contract"
    assert out["verdict"] == "APPROVED"
    r = EV.conforms(b.estate, {"kind": "tool_call", "agent": "payments-agent", "t": 1, "tool": "refund", "confirmed": False})
    assert r["outcome"] == "DIVERGES" and r["classes"] == ["DVG-AUT-02"], r
    plain, _ = result(doc(), rows(), ev=ALL)
    assert plain.estate.agents["payments-agent"].hitl_tools == set(), "no approval anywhere: nothing to confirm"
    d = doc()
    d["nodes"].append({"id": "apx", "type": "guardrail", "name": "not an approval", "p": {"kind": "rate"}})
    d["edges"].append({"from": "apx", "to": "a1", "label": "gates"})
    assert result(d, rows(), ev=ALL)[0].estate.agents["payments-agent"].hitl_tools == set(), "only an approval counts"


def test_an_agent_the_organisation_does_not_know_is_not_approved_on_the_strength_of_evidence():
    c = ctx()
    c.dept_of_agent.clear()
    b = AE.build(AE.Source(doc(approval=True), rows(), ALL), c)
    out = AE.describe(b, c, NOW)
    ident = next(x for p in out["paths"] for x in p["controls"] if x["kind"] == "ident")
    assert out["verdict"] == "REQUIRES_REVIEW" and ident["status"] == "UNV" and "not linked to a department" in ident["why"], out["verdict"]
    assert any("Add the agent to the organisation" in x["label"] for x in out["suggestions"])
    linked = ctx()
    out2 = AE.describe(AE.build(AE.Source(doc(approval=True), rows(), ALL), linked), linked, NOW)
    assert out2["verdict"] == "APPROVED", "once the agent is in the organisation the same design is approved"


def test_the_injection_control_is_not_applicable_only_for_an_agent_with_no_write_tool():
    na = rows(asi01=("Not applicable", "No untrusted input with write tools"))
    _b, ro = result(doc(write=False), na, ev=ALL)
    ctl = next(x for x in ro["paths"][0]["controls"] if x["kind"] == "iso")
    assert ro["verdict"] == "APPROVED" and ctl["status"] == "NA" and "no write-capable tool" in ctl["why"], (ro["verdict"], ctl)
    _b, rw = result(doc(write=True, approval=True), na, ev=ALL)
    assert next(x for x in rw["paths"][0]["controls"] if x["kind"] == "iso")["status"] == "UNV" and rw["verdict"] == "REQUIRES_REVIEW"


def _status(out, kind):
    return {c["status"] for p in out["paths"] for c in p["controls"] if c["kind"] == kind}


def test_an_untrusted_input_that_feeds_a_tool_reaches_the_agent_through_it():
    d = doc(untrusted=False, approval=True)
    tool = next(n["id"] for n in d["nodes"] if n["type"] == "tool")
    d["nodes"].append({"id": "x", "type": "input", "name": "web page", "p": {"untrusted": True}})
    d["edges"].append({"from": "x", "to": tool, "label": "feeds"})
    b, out = result(d, rows(), ev=ALL)
    assert b.estate.agents["payments-agent"].inputs == {"web page"} and len(out["paths"]) == 1 and out["paths"][0]["input"] == "web page"
    d2 = doc(untrusted=False, approval=True)
    data = next(n["id"] for n in d2["nodes"] if n["type"] == "data")
    d2["nodes"].append({"id": "x", "type": "input", "name": "web page", "p": {"untrusted": True}})
    d2["edges"].append({"from": "x", "to": data, "label": "feeds"})
    b2, out2 = result(d2, rows(), ev=ALL)
    assert b2.estate.agents["payments-agent"].inputs == set() and out2["paths"] == [], "an input that feeds neither the agent nor a tool it uses starts no path"


def test_a_purpose_must_say_something():
    def verdict(purpose):
        d = doc(approval=True)
        for n in d["nodes"]:
            if n["type"] == "data":
                n["p"] = {"purpose": purpose}
        _b, out = result(d, rows(), ev=ALL)
        return out["verdict"], out
    assert verdict("x")[0] == "REQUIRES_REVIEW" and verdict("reconcile")[0] == "REQUIRES_REVIEW" and verdict("   ")[0] == "REQUIRES_REVIEW"
    v, out = verdict("settle refunds")
    assert v == "APPROVED", "two words are enough"
    v, out = verdict("x")
    least = next(c for c in out["paths"][0]["controls"] if c["kind"] == "least")
    assert least["status"] == "UNV" and "gives no purpose" in least["why"] and "at least two words" in least["why"]


def test_a_store_the_organisation_does_not_know_cannot_be_justified_by_a_purpose():
    d = doc(approval=True, data=("Shadow spreadsheet",))
    _b, out = result(d, rows(), ev=ALL)
    least = next(c for c in out["paths"][0]["controls"] if c["kind"] == "least")
    assert out["verdict"] == "REQUIRES_REVIEW" and least["status"] == "UNV" and "is not a data store of the organisation" in least["why"], (out["verdict"], least)
    assert any(s["label"].startswith("Add the store to the organisation") for s in out["suggestions"]), out["suggestions"]
    assert not any("Say why the agent needs this data" in s["label"] for s in out["suggestions"])
    _b, ok = result(d, rows(), c=ctx(tolerance=4), ev=ALL)
    assert ok["verdict"] == "APPROVED", "a store within the department's tolerance needs no justification, known or not"
    _b, known = result(doc(approval=True), rows(), ev=ALL)
    assert known["verdict"] == "APPROVED", "a store of the organisation with a purpose is still accepted"


def _with_memories(long_flags, retention=1, other_constraints=(), repeat_edge=False):
    d = doc(approval=True)
    for i, flag in enumerate(long_flags):
        d["nodes"].append({"id": f"m{i}", "type": "memory", "name": f"notes {i}", "p": {"long": flag}})
        d["edges"].append({"from": "a1", "to": f"m{i}", "label": "stores"})
        if repeat_edge:
            d["edges"].append({"from": "a1", "to": f"m{i}", "label": "stores"})
    for i in range(retention):
        d["nodes"].append({"id": f"c{i}", "type": "constraint", "name": f"retention {i}", "p": {"kind": "retention"}})
    for i, (typ, kind) in enumerate(other_constraints):
        d["nodes"].append({"id": f"o{i}", "type": typ, "name": f"other {i}", "p": {"kind": kind}})
    return d


def test_each_long_term_memory_needs_its_own_retention_limit():
    _b, one = result(_with_memories([True]), rows(), ev=ALL)
    assert "VIO" not in _status(one, "memval")
    _b, two = result(_with_memories([True, True]), rows(), ev=ALL)
    assert "VIO" in _status(two, "memval") and two["verdict"] == "BLOCKED"
    why = next(c["why"] for p in two["paths"] for c in p["controls"] if c["kind"] == "memval")
    assert "2 long-term memories but 1 retention constraint" in why, why
    _b, enough = result(_with_memories([True, True], retention=2), rows(), ev=ALL)
    assert "VIO" not in _status(enough, "memval")
    _b, short_lived = result(_with_memories([True, False]), rows(), ev=ALL)
    assert "VIO" not in _status(short_lived, "memval"), "a memory that is not long-term needs no limit"
    _b, dup = result(_with_memories([True], repeat_edge=True), rows(), ev=ALL)
    assert "VIO" not in _status(dup, "memval"), "the same memory repeated in the design counts once"
    _b, wrong = result(_with_memories([True, True], retention=1, other_constraints=[("constraint", "sandbox"), ("guardrail", "retention")]), rows(), ev=ALL)
    assert "VIO" in _status(wrong, "memval"), "only retention constraints count"


def _chain_ctx(names):
    """a saved design for each name, each delegating to the next."""
    c = ctx(tolerance=4)
    for i, n in enumerate(names):
        c.dept_of_agent[n.lower()] = "D-FIN"
        nxt = (names[i + 1],) if i + 1 < len(names) else ()
        c.others[n.lower()] = AE.Source(doc(name=n, delegates=nxt, untrusted=False, write=False, data=()), rows(), ALL)
    return c


def test_a_delegation_chain_is_followed_as_far_as_the_design_declares_it():
    for hops, expect in ((1, 2), (2, 2), (3, 3), (4, 4)):
        names = [f"H{i}" for i in range(1, hops + 1)]
        c = _chain_ctx(names)
        b = AE.build(AE.Source(doc(delegates=(names[0],), approval=True), rows(), ALL), c)
        assert b.estate.agents["payments-agent"].max_depth == expect, (hops, b.estate.agents["payments-agent"].max_depth)
        assert all(n in b.estate.agents and b.estate.agents[n].dept != "(unassigned)" for n in names), sorted(b.estate.agents)
    names = ["H1", "H2", "H3", "H4"]
    b = AE.build(AE.Source(doc(delegates=(names[0],), approval=True), rows(), ALL), _chain_ctx(names))
    assert b.estate.agents["H4"].dept != "(unassigned)", "a chain of exactly four hops is followed in full"
    assert not any("longer than" in n for n in b.notes)


def test_a_chain_longer_than_the_analysis_follows_is_read_at_its_strictest():
    names = [f"H{i}" for i in range(1, 7)]
    c = _chain_ctx(names)
    b = AE.build(AE.Source(doc(delegates=(names[0],), approval=True), rows(), ALL), c)
    assert b.estate.agents["H3"].dept != "(unassigned)" and "H4" in b.estate.agents and b.estate.agents["H4"].dept == "(unassigned)", sorted(b.estate.agents)
    assert "H5" not in b.estate.agents and "H6" not in b.estate.agents
    assert any("longer than the 4 hops" in n for n in b.notes) and any(u["agent"] == "H4" and "longer than" in u["reason"] for u in b.unmapped)
    assert b.estate.agents["payments-agent"].max_depth == 4
    out = AE.describe(b, c, NOW)
    assert out["verdict"] == "REQUIRES_REVIEW", "what lies beyond the limit is unknown, so the design is not approved"


def test_the_longest_delegation_chain_ignores_cycles_and_self_delegation():
    from astra_model.estate import Agent, Estate
    E = Estate({"a": Agent("a", "D", may_delegate_to={"a", "b"}), "b": Agent("b", "D", may_delegate_to={"c", "a"}), "c": Agent("c", "D", may_delegate_to={"a", "x"})}, {}, {})
    assert AE._chain_len(E, "a") == 2 and AE._chain_len(E, "b") == 2 and AE._chain_len(E, "c") == 2
    E2 = Estate({"a": Agent("a", "D", may_delegate_to={"b", "c"}), "b": Agent("b", "D"), "c": Agent("c", "D", may_delegate_to={"b"})}, {}, {})
    assert AE._chain_len(E2, "a") == 2 and AE._chain_len(E2, "b") == 0


def org_doc(labels=("writes",), purpose=False, tool=False, agent_approval=False):
    """A design as the studio starts it from the organisation: the data the agent may write to is joined by a writes line, and no tool is in it."""
    d = doc(write=True, approval=tool, purpose=purpose, data=())
    if not tool:
        gone = {n["id"] for n in d["nodes"] if n["type"] == "tool"}
        d["nodes"] = [n for n in d["nodes"] if n["id"] not in gone]
        d["edges"] = [e for e in d["edges"] if e["from"] not in gone and e["to"] not in gone]
    d["nodes"].append({"id": "d1", "type": "data", "name": "Ledger", "p": {"purpose": "settle customer refunds"} if purpose else {}})
    d["edges"] += [{"from": "a1", "to": "d1", "label": label} for label in labels]
    if agent_approval:
        d["nodes"].append({"id": "apx", "type": "approval", "name": "Approval: Finance lead", "p": {}})
        d["edges"].append({"from": "apx", "to": "a1", "label": "gates"})
    return d


ORG_ROWS = {"asi01": ("Not applicable", "No untrusted input with write tools"), "asi02": ("Covered", "Read-only tools declared")}      # what the checks say of a design with no tool


def test_a_writes_line_to_a_store_above_the_tolerance_is_not_approved_without_the_required_controls():
    b, bare = result(org_doc(), rows(**ORG_ROWS), c=ctx(tolerance=1, tier=3))
    assert b.estate.agents["payments-agent"].resources == {"DS-L": "write"} and len(bare["paths"]) == 1
    p = bare["paths"][0]
    assert p["resource_name"] == "Ledger" and p["mode"] == "write" and p["tier"] == 3 and bare["verdict"] == "REQUIRES_REVIEW", (p, bare["verdict"])
    for purpose in (False, True):
        _b, out = result(org_doc(purpose=purpose), rows(**ORG_ROWS), c=ctx(tolerance=1, tier=3), ev=ALL)        # everything attested: the evidence cannot stand in
        st = controls(out)
        assert out["verdict"] == "REQUIRES_REVIEW" and st[("iso", "payments-agent")] == "UNV" and st[("hitl", "payments-agent")] == "UNV", (purpose, st)
        assert st[("least", "payments-agent")] == ("SAT" if purpose else "UNV"), (purpose, st)
    for kind in ("iso", "hitl"):
        why = next(c["why"] for c in out["paths"][0]["controls"] if c["kind"] == kind)
        assert "writes to Ledger" in why and "no write tool" in why, why
        assert next(s for s in out["suggestions"] if s["kind"] == kind)["label"].startswith("Declare the tool that writes")


def test_a_writes_line_with_the_tool_its_approval_and_the_evidence_is_approved():
    _b, out = result(org_doc(purpose=True, tool=True), rows(), c=ctx(tolerance=1, tier=3), ev=ALL)
    assert out["verdict"] == "APPROVED" and {c["status"] for c in out["paths"][0]["controls"]} == {"SAT", "NA"}, out["paths"]
    _b, open_ = result(org_doc(purpose=True, tool=True), rows(asi01=("Gap", "no injection filter"), asi02=("Gap", "no approval")), c=ctx(tolerance=1, tier=3), ev=ALL)
    assert open_["verdict"] == "BLOCKED"


def test_a_writes_line_to_a_store_within_the_tolerance_is_accepted():
    for ev in ({}, ALL):
        b, out = result(org_doc(), rows(**ORG_ROWS), c=ctx(tolerance=3, tier=3), ev=ev)
        assert out["verdict"] == "APPROVED" and out["suggestions"] == [], (out["verdict"], out["suggestions"])
        assert [p["mode"] for p in out["paths"]] == ["write"] and b.estate.agents["payments-agent"].resources == {"DS-L": "write"}


def test_an_approval_on_the_agent_covers_a_write_with_no_tool_but_the_injection_check_stays_open():
    _b, out = result(org_doc(purpose=True, agent_approval=True), rows(**ORG_ROWS), c=ctx(tolerance=1, tier=3), ev=ALL)
    st = controls(out)
    assert st[("hitl", "payments-agent")] == "SAT" and st[("iso", "payments-agent")] == "UNV" and out["verdict"] == "REQUIRES_REVIEW", st


def test_a_store_both_read_and_written_counts_once_and_as_written():
    for labels in (("reads", "writes"), ("writes", "reads"), ("writes", "writes")):
        b, out = result(org_doc(labels=labels), rows(**ORG_ROWS))
        assert b.estate.agents["payments-agent"].resources == {"DS-L": "write"} and len(out["paths"]) == 1, labels
        why = next(c["why"] for c in out["paths"][0]["controls"] if c["kind"] == "least")
        assert why.count("Ledger (tier 4)") == 1, why
    d = org_doc()                                                  # the same store drawn as two nodes, one written and one read
    d["nodes"].append({"id": "d2", "type": "data", "name": "ledger", "p": {}})
    d["edges"].append({"from": "a1", "to": "d2", "label": "reads"})
    assert result(d, rows(**ORG_ROWS))[0].estate.agents["payments-agent"].resources == {"DS-L": "write"}
    d = org_doc(labels=("reads", "writes"))
    next(n for n in d["nodes"] if n["id"] == "d1")["name"] = "Shadow spreadsheet"
    assert [u["node"] for u in result(d, rows(**ORG_ROWS))[1]["unmapped"]] == ["Shadow spreadsheet"]


def test_a_writes_line_marks_only_its_own_data_node_and_only_a_data_node():
    d = org_doc()
    d["nodes"] += [{"id": "d2", "type": "data", "name": "Archive", "p": {}}, {"id": "x1", "type": "external", "name": "Bank", "p": {}}]
    d["edges"] += [{"from": "a1", "to": "d2", "label": "reads"}, {"from": "a1", "to": "x1", "label": "writes"}]
    b, _out = result(d, rows(**ORG_ROWS))
    assert b.estate.agents["payments-agent"].resources == {"DS-L": "write", "unmapped:payments-agent:Archive": "read"}
    _b, ro = result(org_doc(labels=("reads",)), rows(**ORG_ROWS), ev=ALL)
    assert ro["paths"][0]["mode"] == "read" and controls(ro)[("iso", "payments-agent")] == "NA", "a design that only reads is read as before"


def test_a_missed_probe_scenario_stays_violated_on_a_write_with_no_tool():
    c = ctx()
    b = AE.build(AE.Source(org_doc(), rows(**ORG_ROWS), ALL, probe={"hitl": (False, None), "iso": (True, None)}), c)
    out = AE.describe(b, c, NOW)
    st = controls(out)
    assert st[("hitl", "payments-agent")] == "VIO" and st[("iso", "payments-agent")] == "UNV" and out["verdict"] == "BLOCKED", st
    assert "not caught" in next(x["why"] for x in out["paths"][0]["controls"] if x["kind"] == "hitl")


def contract_of(d, c=None, ev=None, r=None):
    """The contract exported for a design, with a goal and a tool added: a contract needs both."""
    import astra_contract_export as EX
    d["nodes"].append({"id": "go", "type": "goal", "name": "Settle freight invoices", "p": {}})
    d["edges"].append({"from": "a1", "to": "go", "label": "pursues"})
    if not any(n["type"] == "tool" for n in d["nodes"]):
        d["nodes"].append({"id": "tr", "type": "tool", "name": "lookup", "p": {}})
        d["edges"].append({"from": "a1", "to": "tr", "label": "uses"})
    _b, out = result(d, r or rows(**ORG_ROWS), c=c or ctx(tolerance=3, tier=3), ev=ev)
    document, problems = EX.build_document(d, out, owner_email="owner@example.test", version="1.0.0", lifecycle_status="production", expires="2099-01-01")
    assert problems == [], problems
    return document


def test_the_contract_lists_a_written_store_so_the_runtime_allows_the_write():
    import astra_conformity as AR
    document = contract_of(org_doc())
    assert document["resource_scopes"]["data"] == [{"resource": "Ledger", "access": "read-write"}], document["resource_scopes"]
    agent = AR.agent_from_contract(document)
    for write in (True, False):
        ev = AR.to_event(agent.name, "data_access", {"name": "Ledger", "write": write}, [], 1)
        assert AR.conforms(AR.estate_of(agent), ev)["outcome"] == "CONFORMS", write
    ev = AR.to_event(agent.name, "data_access", {"name": "Archive", "write": False}, [], 1)
    assert AR.conforms(AR.estate_of(agent), ev)["classes"] == ["DVG-RES-01"], "a store the design does not draw stays out of scope"


def test_the_contract_lists_each_store_once_with_the_strongest_access():
    for labels in (("reads", "writes"), ("writes", "reads"), ("writes", "writes")):
        assert contract_of(org_doc(labels=labels))["resource_scopes"]["data"] == [{"resource": "Ledger", "access": "read-write"}], labels
    for first, second in (("reads", "writes"), ("writes", "reads")):                                     # the same store drawn as two nodes
        d = org_doc(labels=(first,))
        d["nodes"].append({"id": "d2", "type": "data", "name": "Ledger", "p": {}})
        d["edges"].append({"from": "a1", "to": "d2", "label": second})
        assert contract_of(d)["resource_scopes"]["data"] == [{"resource": "Ledger", "access": "read-write"}], (first, second)
    d = org_doc(labels=("reads",))
    d["nodes"] += [{"id": "d2", "type": "data", "name": "Archive", "p": {}}, {"id": "x1", "type": "external", "name": "Bank", "p": {}}]
    d["edges"] += [{"from": "a1", "to": "d2", "label": "writes"}, {"from": "a1", "to": "x1", "label": "writes"}]
    assert contract_of(d)["resource_scopes"]["data"] == [{"resource": "Ledger", "access": "read"}, {"resource": "Archive", "access": "read-write"}], "only data is listed, a read stays a read"


def test_the_contract_claims_no_control_that_could_not_see_the_write():
    iso, hitl = "prompt_injection_guardrail_on_untrusted_routes", "human_approval_on_every_write_tool"
    listed = lambda document: {c["control"] for c in document["constraints"]}
    blind = contract_of(org_doc(purpose=True), ev=ALL)
    assert not {iso, hitl} & listed(blind) and "tool_scopes_declared" in listed(blind), listed(blind)
    assert not {iso, hitl} & {m["control"] for m in blind["regulatory_mappings"]}
    approved = listed(contract_of(org_doc(purpose=True, agent_approval=True), ev=ALL))
    assert hitl in approved and iso not in approved, approved
    drawn = listed(contract_of(org_doc(purpose=True, tool=True), ev=ALL, r=rows()))
    assert {iso, hitl} <= drawn, drawn


def limited_doc(limits="", not_after=""):
    d = org_doc(purpose=True, tool=True)
    tool = next(n for n in d["nodes"] if n["type"] == "tool")
    tool["p"].update(limits=limits, notAfter=not_after)
    d["nodes"].append({"id": "tr", "type": "tool", "name": "lookup", "p": {}})
    d["edges"].append({"from": "a1", "to": "tr", "label": "uses"})
    return d, tool["name"]


def test_limits_and_order_rules_reach_the_contract_and_are_checked_at_runtime():
    import astra_conformity as AR
    d, name = limited_doc("amount: 0..5000; fee: -1.5..1.5", "lookup")
    document = contract_of(d, r=rows())
    task = next(t for t in document["permitted_tasks"] if t["tool"] == name)
    assert task["scope"] == {"access": "write", "amount": [0, 5000], "fee": [-1.5, 1.5]} and task["prohibited_chains"] == [f"lookup -> {name}"], task
    agent = AR.agent_from_contract(document)
    E = AR.estate_of(agent)

    def classes(params, prev=None):
        attrs = {"name": name, "write": True, "params": params, "confirmed": True, "presented_hash": "h", "executed_hash": "h"}
        if prev:
            attrs["prev_tool"] = prev
        return AR.conforms(E, AR.to_event(agent.name, "tool_call", attrs, [], 1))["classes"]

    assert classes({"amount": 5000, "fee": 0}) == [] and classes({"amount": 5001, "fee": 0}) == ["DVG-TOOL-02"]
    assert classes({"amount": 10, "fee": 0}, prev="lookup") == ["DVG-TOOL-03"] and classes({"amount": 10, "fee": 0}, prev=name) == []


def test_the_probe_tests_the_limits_and_order_rules_a_design_declares():
    import astra_probe
    d, _name = limited_doc("amount: 0..5000", "lookup")
    got = {s["class"]: s for s in astra_probe.generate(contract_of(d, r=rows()))}
    assert got["DVG-TOOL-02"]["na"] is None and got["DVG-TOOL-03"]["na"] is None, got


def test_a_design_without_limits_gives_the_same_contract_as_before():
    d, _name = limited_doc()
    tasks = contract_of(d, r=rows())["permitted_tasks"]
    assert all(set(t) == {"id", "tool", "scope"} and set(t["scope"]) == {"access"} for t in tasks), tasks


def test_a_limit_or_order_rule_that_cannot_be_read_is_a_problem_never_dropped():
    import astra_contract_export as EX
    for limits, not_after, expected in (("amount 0-5000", "", "cannot be read"), ("amount: 9..1", "", "minimum above"), ("access: 0..1", "", "reserved"),
                                        ("amount: 0..1; amount: 0..2", "", "given twice"), ("", "nothing", "not a tool of this agent")):
        d, _name = limited_doc(limits, not_after)
        d["nodes"].append({"id": "go", "type": "goal", "name": "Settle freight invoices", "p": {}})
        d["edges"].append({"from": "a1", "to": "go", "label": "pursues"})
        _b, out = result(d, rows(), c=ctx(tolerance=3, tier=3))
        _document, problems = EX.build_document(d, out, owner_email="owner@example.test", version="1.0.0", lifecycle_status="production", expires="2099-01-01")
        assert any(expected in p for p in problems), (limits, not_after, problems)


def test_a_rate_limit_reaches_the_contract_and_the_probe_and_is_left_out_when_not_set():
    import astra_conformity as AR
    import astra_probe
    d, name = limited_doc()
    next(n for n in d["nodes"] if n["type"] == "tool" and n["name"] == name)["p"]["rate"] = "5 per 2m"
    document = contract_of(d, r=rows())
    task = next(t for t in document["permitted_tasks"] if t["tool"] == name)
    assert task["rate_limit"] == {"calls": 5, "seconds": 120}, task
    assert AR.agent_from_contract(document).rate_limits == {name: (5, 120)}
    got = {s["class"]: s for s in astra_probe.generate(document)}
    assert got["DVG-RATE-01"]["na"] is None and got["DVG-RATE-01"]["bad"]["recent_calls"] == 5, got["DVG-RATE-01"]
    plain, _n = limited_doc()
    assert all("rate_limit" not in t for t in contract_of(plain, r=rows())["permitted_tasks"])


def test_a_rate_limit_that_cannot_be_read_is_a_problem():
    import astra_contract_export as EX
    for text in ("5", "0 per 60s", "5 per 2d", "5 per 25h", "-1 per 60s", "five per minute"):
        problems = []
        assert EX.tool_rate({"name": "pay", "p": {"rate": text}}, problems) is None and problems, text
    assert EX.tool_rate({"name": "pay", "p": {}}, []) is None and EX.tool_rate({"name": "pay", "p": {"rate": " 3 per 1h "}}, []) == {"calls": 3, "seconds": 3600}


if __name__ == "__main__":
    tests =[(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS  {name}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL  {name}  {exc!r}")
    print(f"{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)

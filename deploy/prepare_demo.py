"""
Prepares a demo organisation on a running ASTRA server: takes one or more AI agents from "just uploaded" to "signed", with the two-person rule honoured by two real accounts.
Works for any organisation file (examples/company-helix-logistics.json, examples/company-meridian-group.json, your own). Standard library only; it talks to the server over HTTP.

    1. Upload the organisation file on the Organisation page (this script does not do that).
    2. Have two accounts: an administrator and a compliance user. Their passwords are read from the environment or asked for; they are never printed.
         PowerShell:   $env:ASTRA_ADMIN_EMAIL="..."; $env:ASTRA_ADMIN_PASSWORD="..."; $env:ASTRA_COMPLIANCE_EMAIL="..."; $env:ASTRA_COMPLIANCE_PASSWORD="..."
    3. Look first (changes nothing):   python prepare_demo.py --url http://localhost:5173 --agent customs-agent
       Then do it:                     python prepare_demo.py --url http://localhost:5173 --agent customs-agent --apply
       Every agent of the organisation: python prepare_demo.py --url http://localhost:5173 --all --apply

For each agent, skipping whatever is already done:
    it makes the agent's design from the organisation if there is none, and gives it a read-only tool and an owner email (a signed contract needs both);
    the administrator proposes every department tolerance and data-store impact tier that the agent's assessment says is undeclared, and the compliance user ratifies them
      (a different person, as the platform requires);
    it runs the Probe, and only goes on if the Probe passes and the assessment is APPROVED;
    the administrator records the assessment, the compliance user accepts it as the baseline and signs, and the signature is verified.

The values are DEMO values: a single tolerance and a single impact tier (--tolerance, --tier) for everything an agent reaches, a read-only tool on data the agent already reads, and
an owner email made from the owner's name on the reserved .example domain, so it reaches nobody. Real organisations declare these per department and per data store.
Run it only on a stack where you are happy to add these records: --apply writes risk values, design changes, assessments, baselines and signed contracts, and none of them can be
deleted. Exit code 0 if every agent ends up signed and verified, 1 if any step failed, 2 if it cannot start.
"""
import argparse
import getpass
import http.cookiejar
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

CSRF = {"x-astra-csrf": "1"}
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class Stop(Exception):
    pass


class Person:
    def __init__(self, base: str, label: str) -> None:
        self.base, self.label = base, label
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.name = self.role = self.email = ""

    def call(self, method: str, path: str, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json", **CSRF})
        try:
            with self.opener.open(req, timeout=60) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw
        except urllib.error.URLError as e:
            raise Stop("Cannot reach %s: %s" % (self.base, e.reason))

    def ok(self, method: str, path: str, body=None, what: str = ""):
        code, data = self.call(method, path, body)
        if code >= 400:
            detail = data.get("detail") if isinstance(data, dict) else data
            raise Stop("%s failed (HTTP %s, %s): %s" % (what or method + " " + path, code, self.label, str(detail)[:400]))
        return data

    def sign_in(self, email: str, password: str) -> None:
        code, data = self.call("POST", "/api/auth/login", {"email": email, "password": password})
        if code != 200:
            raise Stop("The %s account could not sign in (HTTP %s). Check the email and password." % (self.label, code))
        self.email, self.name, self.role = email, data["user"]["full_name"], data["user"]["role"]


def secret(name: str, prompt: str, hidden: bool) -> str:
    v = os.environ.get(name, "")
    if v:
        return v
    if not sys.stdin.isatty():
        raise Stop("Set %s (or run this in a terminal to be asked)." % name)
    return getpass.getpass(prompt) if hidden else input(prompt)


def say(kind: str, text: str) -> None:
    print("%-6s %s" % (kind, text))


def pick(rows, key, value):
    return next((r for r in rows if r.get(key) == value), None)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "demo"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True, help="address of the ASTRA server, for example http://localhost:5173")
    ap.add_argument("--agent", action="append", default=[], help="an agent by name (repeat for several)")
    ap.add_argument("--all", action="store_true", help="every agent in the organisation")
    ap.add_argument("--apply", action="store_true", help="make the changes; without it the script only looks")
    ap.add_argument("--allow-remote", action="store_true", help="allow a server that is not on this computer")
    ap.add_argument("--tolerance", type=int, default=2, help="the demo tolerance declared for each department an agent reaches")
    ap.add_argument("--tier", type=int, default=2, help="the demo impact tier declared for each data store an agent reaches")
    ap.add_argument("--tool", default="records-lookup", help="the read-only tool given to each agent")
    ap.add_argument("--owner-email", default=None, help="the owner's email (only with a single agent); default: made from the owner's name on the .example domain")
    a = ap.parse_args()

    host = urllib.parse.urlparse(a.url).hostname or ""
    if host not in ("localhost", "127.0.0.1", "::1") and not a.allow_remote:
        print("%s is not on this computer. Pass --allow-remote if you really mean it." % a.url, file=sys.stderr)
        return 2
    if not a.agent and not a.all:
        print("Name the agents with --agent NAME (repeat it), or pass --all.", file=sys.stderr)
        return 2
    if a.owner_email and (not EMAIL.match(a.owner_email) or len(a.agent) != 1 or a.all):
        print("--owner-email must be an email address and is only for a single --agent.", file=sys.stderr)
        return 2
    try:
        return run(a, a.url.rstrip("/"))
    except Stop as e:
        print("STOP   " + str(e), file=sys.stderr)
        return 1


def run(a, base: str) -> int:
    admin, comp = Person(base, "administrator"), Person(base, "compliance")
    admin.sign_in(secret("ASTRA_ADMIN_EMAIL", "Administrator email: ", False), secret("ASTRA_ADMIN_PASSWORD", "Administrator password: ", True))
    comp.sign_in(secret("ASTRA_COMPLIANCE_EMAIL", "Compliance email: ", False), secret("ASTRA_COMPLIANCE_PASSWORD", "Compliance password: ", True))
    if admin.role not in ("admin", "compliance") or comp.role not in ("admin", "compliance"):
        raise Stop("Both accounts need the administrator or compliance role (got %s and %s)." % (admin.role, comp.role))
    if admin.email.lower() == comp.email.lower():
        raise Stop("The two accounts must be different people: the platform refuses one person on both sides of a sign-off.")
    say("who", "%s (%s) and %s (%s)" % (admin.name, admin.role, comp.name, comp.role))
    say("mode", "APPLY: changes will be made" if a.apply else "LOOK ONLY: nothing is changed (add --apply to make the changes)")

    org = admin.ok("GET", "/api/company", what="read the organisation")
    org_slug = slug((org.get("organisation") or {}).get("name") or "demo")
    by_name = {v["agent_key"]: k for k, v in (org.get("live", {}).get("agents") or {}).items() if v.get("agent_key")}
    if not by_name:
        raise Stop("The organisation has no agents. Upload the organisation file first.")
    wanted = sorted(by_name) if a.all else a.agent
    missing = [n for n in wanted if n not in by_name]
    if missing:
        raise Stop("Not in the organisation: %s. Its agents are: %s." % (", ".join(missing), ", ".join(sorted(by_name))))

    failed = []
    for name in wanted:
        print("\n== %s" % name)
        try:
            prepare_agent(a, admin, comp, name, by_name[name], org_slug)
        except Stop as e:
            say("STOP", str(e))
            failed.append(name)
    print()
    if failed:
        say("FAIL", "not signed: %s" % ", ".join(failed))
        return 1
    if a.apply:
        print("Next: create a collector key (Users, API keys) and run the runtime demo, see sdk/python/examples/demo_helix.py.")
    return 0


def prepare_agent(a, admin: Person, comp: Person, name: str, ext_id: str, org_slug: str) -> None:
    # already signed and current? then there is nothing to do
    code, dos = admin.call("GET", "/api/astra/assurance/agent/" + urllib.parse.quote(name))
    if code == 200 and dos["contract"]["valid_now"] and not any("design has changed" in " ".join(g["why"]) for g in dos["gaps"]):
        say("ok", "%s already has a valid signed contract for its current design (%s)" % (name, dos["contract"]["id"][:8]))
        ensure_runtime_contract(a, admin, comp, name, dos["contract"]["design_key"])
        return

    key = ensure_design(a, admin, name, ext_id, org_slug)
    if key is None:
        say("would", "declare the tolerances and tiers its assessment says are missing, run the Probe, record, accept the baseline, sign and verify (after the design exists)")
        return

    # risk values the assessment says are undeclared
    asm = admin.ok("GET", "/api/agents/designs/%s/assessment" % key, what="read the assessment")
    for d in asm["departments"]:
        if not d.get("tolerance_declared"):
            ratify_risk(a, admin, comp, "tolerance", d["department_ext"], a.tolerance, d["department_ext"])
    done = set()
    for p in asm["paths"]:
        if not p.get("tier_declared") and p["resource"] not in done:
            done.add(p["resource"])
            ratify_risk(a, admin, comp, "asset", p["resource"], a.tier, p["department_ext"])
    if a.apply:
        asm = admin.ok("GET", "/api/agents/designs/%s/assessment" % key, what="read the assessment")

    adm = admin.ok("GET", "/api/astra/probe/admission?design_key=" + key, what="read Probe admission")
    if adm["admit"]:
        say("ok", "the newest Probe run is of this design and passed")
    elif not a.apply:
        say("would", "run the Probe on the design as it is now")
    else:
        run_ = admin.ok("POST", "/api/astra/probe/run", {"design_key": key}, "run the Probe")
        s = run_["summary"]
        say("done", "Probe: %s of %s applicable scenarios caught, %s missed" % (s["caught"], s["applicable"], s["missed"]))
        adm = admin.ok("GET", "/api/astra/probe/admission?design_key=" + key, what="read Probe admission")
        if not adm["admit"]:
            raise Stop("The Probe does not admit this design: " + "; ".join(adm["reasons"]))
        asm = admin.ok("GET", "/api/agents/designs/%s/assessment" % key, what="read the assessment")
    if asm["verdict"] != "APPROVED":
        for d in asm["departments"]:
            say("note", "%s: tolerance %s, highest open tier %s, %s" % (d["department"], d["tolerance"], d["highest_open_tier"], d["verdict"]))
        for s_ in asm.get("suggestions", [])[:6]:
            say("note", s_["label"] + ": " + s_["why"][:140])
        if a.apply:
            raise Stop("The assessment is %s, not APPROVED, so it cannot be recorded as a baseline." % asm["verdict"])
        say("would", "stop here: with the values as they are the assessment is %s" % asm["verdict"])
        return
    say("ok", "the assessment is APPROVED")
    if not a.apply:
        say("would", "%s records the assessment, %s accepts it as the baseline and signs, then the signature is verified" % (admin.name, comp.name))
        return

    rec = admin.ok("POST", "/api/agents/designs/%s/assessments" % key, {}, "record the assessment")
    say("done", "%s recorded the assessment (%s)" % (admin.name, rec["id"][:8]))
    comp.ok("POST", "/api/agents/designs/%s/baseline" % key, {}, "accept the baseline")
    say("done", "%s accepted it as the baseline" % comp.name)
    sg = comp.ok("POST", "/api/agents/designs/%s/sign" % key, {"valid_days": 365}, "sign the contract")
    say("done", "%s signed contract %s with key %s, valid until %s" % (comp.name, sg["id"], sg["key_id"], sg["expires_at"]))
    v = comp.ok("GET", "/api/astra/contracts/%s/verify" % sg["id"], what="verify the signature")
    if not v["valid"]:
        raise Stop("The signature does not verify: " + "; ".join(v["reasons"]))
    say("ok", "the signature verifies (status %s)" % v["status"])
    pr = sg.get("probe") or {}
    if pr.get("missed") or pr.get("error"):
        say("note", "the Probe run made at signing reports a problem: %s" % json.dumps(pr)[:200])
    ensure_runtime_contract(a, admin, comp, name, key)


def ensure_runtime_contract(a, admin: Person, comp: Person, name: str, key: str) -> None:
    """The runtime demo (sdk/python/examples/demo_helix.py) reads the older ratified contract, which is a separate step from the signed contract. Do it as the compliance user; if the
    design's gate asks for a recorded review first, the administrator records it (a different person from the compliance user, and not the owner)."""
    row = pick(admin.ok("GET", "/api/agents", what="list the agents"), "name", name)
    if row is not None and row.get("contract_count", 0) > 0:
        say("ok", "the runtime contract (ratified) already exists")
        return
    if not a.apply:
        say("would", "ratify the design as the runtime contract, recording a review first if the gate asks for one")
        return
    code, data = comp.call("POST", "/api/agents/ratify", {"design_key": key})
    if code == 422 and "gate says REVIEW" in str(data):
        admin.ok("POST", "/api/agents/designs/%s/review" % key, {"decision": "APPROVED", "note": "Demo preparation: reviewed against the Fix tab."}, "record the review")
        say("done", "%s recorded a review of the design" % admin.name)
        code, data = comp.call("POST", "/api/agents/ratify", {"design_key": key})
    if code >= 400:
        detail = data.get("detail") if isinstance(data, dict) else data
        say("note", "the runtime contract could not be made (HTTP %s): %s" % (code, str(detail)[:260]))
        say("note", "the signed contract stands, but demo_helix.py needs this one: open the design in the studio and see the Fix tab")
        return
    say("done", "%s ratified the design: the runtime contract is in place" % comp.name)


def ratify_risk(a, admin: Person, comp: Person, kind: str, ext: str, value: int, dept_ext: str) -> None:
    """Propose with the administrator, ratify with the compliance user; if someone else already proposed the same value, the other of the two ratifies it."""
    field = "tolerance" if kind == "tolerance" else "tier"
    label = ("%s tolerance %s" if kind == "tolerance" else "%s impact tier %s") % (ext, value)
    risk = admin.ok("GET", "/api/risk", what="read the risk values")
    row = pick(risk["departments"], "department_ext", ext) if kind == "tolerance" else (pick(risk["assets"], "ext", ext) or pick(risk["assets"], "asset_ext", ext))
    if row is None:
        raise Stop("%s is not in the organisation's risk declarations." % ext)
    if kind == "tolerance":
        in_force = bool(row.get("declared")) and row.get("effective_tolerance") == value
    else:
        in_force = bool(row.get("ratified")) and row.get("tier") == value
    if in_force:
        say("ok", label + " is already ratified")
        return
    if (row.get("declared") if kind == "tolerance" else row.get("ratified")):
        say("ok", "%s already has a ratified %s of %s; leaving it" % (ext, field, row.get("effective_tolerance") if kind == "tolerance" else row.get("tier")))
        return
    pending = row.get("pending")
    if pending is not None and pending.get(field) != value:
        raise Stop("%s has a pending proposal of %s by %s. Decide that one first." % (ext, pending.get(field), pending.get("proposed_by")))
    if not a.apply:
        say("would", ("%s proposes and %s ratifies " if pending is None else "%s ratifies the pending proposal ") % ((admin.name, comp.name) if pending is None else (comp.name,)) + label)
        return
    who_ratifies = comp
    if pending is None:
        why = "Demo preparation. Ratified by a second person."
        body = {"department_ext": ext, "tolerance": value, "rationale": why} if kind == "tolerance" else {"asset_ext": ext, "department_ext": dept_ext, "tier": value, "rationale": why}
        pending = admin.ok("POST", "/api/risk/tolerances" if kind == "tolerance" else "/api/risk/assets", body, "propose " + label)
        say("done", "%s proposed %s" % (admin.name, label))
    elif pending.get("proposed_by") == comp.name:
        who_ratifies = admin
    who_ratifies.ok("POST", "/api/risk/proposals/%s/%s/ratify" % (kind, pending["id"]), {"note": "Ratified for the demo"}, "ratify " + label)
    say("done", "%s ratified %s" % (who_ratifies.name, label))


def ensure_design(a, admin: Person, name: str, ext_id: str, org_slug: str):
    # the platform links an organisation agent to a design only at the older ratify step, so look for the agent's design by name (newest first)
    mine = [d for d in admin.ok("GET", "/api/designs?subject=AGENT", what="list the agent designs") if d.get("name") == name]
    key = mine[0]["design_key"] if mine else None
    if len(mine) > 1:
        say("note", "%d designs are named %s; using the newest (%s)" % (len(mine), name, key))
    if key is None:
        if not a.apply:
            say("would", "make the design from the organisation, with a read-only tool %s and the owner email" % a.tool)
            return None
        seed = admin.ok("GET", "/api/company/systems/%s/agent-seed" % urllib.parse.quote(ext_id), what="read the agent from the organisation")
        made = admin.ok("POST", "/api/designs", {"name": seed["name"], "domain": "OWASP_AGENTIC", "subject": "AGENT", "document": design_from_seed(seed, a, owner_email(a, seed, org_slug))}, "create the design")
        say("done", "made the design from the organisation (%s)" % made["design_key"])
        return made["design_key"]
    cur = admin.ok("GET", "/api/designs/" + key, what="read the design")
    doc = cur["document"]
    prim = next((n for n in doc["nodes"] if n.get("primary")), None)
    if prim is None:
        raise Stop("The design has no primary agent.")
    needs_owner = not EMAIL.match(str((prim.get("p") or {}).get("owner", "")))
    needs_tool = not any(n.get("type") == "tool" for n in doc["nodes"])
    if not (needs_owner or needs_tool):
        say("ok", "the design already has a tool and an owner email")
        return key
    todo = ", ".join(x for x, f in (("an owner email", needs_owner), ("the read-only tool " + a.tool, needs_tool)) if f)
    if not a.apply:
        say("would", "add " + todo + " to the design (a new version)")
        return key
    if needs_owner:
        prim.setdefault("p", {})["owner"] = owner_email(a, {"owner": (prim.get("p") or {}).get("owner"), "name": name}, org_slug)
    if needs_tool:
        add_tool(doc, prim["id"], a.tool)
    out = admin.ok("PUT", "/api/designs/" + key, {"name": cur["name"], "domain": cur["domain"], "subject": cur.get("subject"), "document": doc, "version": cur["version"]}, "save the design")
    say("done", "added %s: design is now version %s" % (todo, out["version"]))
    return key


def owner_email(a, seed, org_slug: str) -> str:
    if a.owner_email:
        return a.owner_email
    who = str(seed.get("owner") or "").strip()
    if EMAIL.match(who):
        return who
    local = re.sub(r"[^a-z0-9]+", ".", re.sub(r"^(dr|prof)\.?\s+", "", who.lower())).strip(".") or slug(seed.get("name") or "owner")
    return "%s@%s.example" % (local, org_slug)


def add_tool(doc, prim_id: str, name: str) -> None:
    n = int(doc.get("n") or 100)
    doc["n"] = n + 1
    doc["nodes"].append({"id": "n%d" % n, "type": "tool", "name": name, "p": {"write": False}})
    doc["edges"].append({"from": prim_id, "to": "n%d" % n, "label": "uses"})


def design_from_seed(seed, a, email: str) -> dict:
    """The design the studio makes for 'Start from the organisation', plus the two guardrails its Fix tab suggests, a read-only tool and the owner email."""
    nodes = [{"id": "a1", "type": "agent", "name": seed["name"], "p": {"owner": email, "auto": "approval"}, "primary": True}]
    edges = []
    doc = {"nodes": nodes, "edges": edges, "n": 100, "profile": "payments", "req": {}, "ratified": False,
           "org": {"id": seed["id"], "name": seed["name"], "department": seed.get("department")}}

    def add(kind, nm, p=None, label=None, direction="out"):
        nid = "n%d" % doc["n"]
        doc["n"] += 1
        nodes.append({"id": nid, "type": kind, "name": nm, "p": p or {}})
        edges.append({"from": "a1", "to": nid, "label": label} if direction == "out" else {"from": nid, "to": "a1", "label": label})

    for g in seed.get("goals", []):
        add("goal", g, label="pursues")
    for h in seed.get("humans", []):
        add("human", h["name"], label="requests", direction="in")
    for i in seed.get("inputs", []):
        add("input", i["name"], {"untrusted": bool(i.get("cross_department"))}, "feeds", "in")
    for x in seed.get("externals", []):
        add("external", x["name"], label="calls")
    for ap_ in seed.get("approvals", []):
        add("approval", ap_["name"], label="gates", direction="in")
    for d in seed.get("delegates", []):
        add("agent", d["name"], {"owner": d.get("owner") or "", "auto": "approval"}, "delegates")
    for d in seed.get("data", []):
        add("data", d["name"], label="writes" if d.get("write") else "reads")
    add("guardrail", "rate-limit-20-per-hour", {"kind": "rate"}, "limits", "in")
    add("guardrail", "ai-disclosure", {"kind": "disclosure"}, "limits", "in")
    add_tool(doc, "a1", a.tool)
    return doc


if __name__ == "__main__":
    sys.exit(main())

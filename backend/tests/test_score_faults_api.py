"""
A failure inside ASTRA is reported as a software fault (500, with a reference), not as something wrong with the design. Needs the database:

    docker compose exec backend python -m tests.test_score_faults_api
"""
import sys

from fastapi.testclient import TestClient

import main
from tests._auth import authed_client

fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + str(detail)[:400] if detail and not ok else ""))
    if not ok:
        fails.append(name)


def boom(*_a, **_k):
    raise AttributeError("secret internal name")


with TestClient(main.app):
    pass
with authed_client("compliance", "Fault Tester") as c:
    real, main.score_registry = main.score_registry, boom
    try:
        r = c.post("/score", json={"registry": {"deployment_context": {}}})
        said = r.json().get("detail", "")
        check("a failure while scoring is a 500", r.status_code == 500, r.status_code)
        check("it says the fault is in the software, with a reference", "fault in the software, not in your design" in said and "reference" in said, said)
        check("it does not show internal names", "secret internal name" not in r.text, r.text)
    finally:
        main.score_registry = real
    ok = c.post("/score", json={"registry": {"deployment_context": {}}})
    check("scoring works again", ok.status_code == 200 and ok.json()["pcs_result"]["pcs_final"] is not None, ok.status_code)
    empty = c.post("/score", json={"registry": {}}).json()["pcs_result"]
    check("an empty design has no score, tier or gate, and says why", empty["pcs_final"] is None and empty["tier"] is None and empty["gate"] is None and empty["raw_breakdown"]["not_assessed"], empty)
    bad = c.post("/score", json={"registry": {"deployment_context": {}, "governance_state": {"constraints_declared": {"SC-HITL-1": {"status": "SATISFIED"}}}}})
    check("a real problem in the request is still a 422", bad.status_code == 422, (bad.status_code, bad.text[:200]))

# the handler for anything else that fails unexpectedly gives the same message
reply = main.unhandled(None, RuntimeError("secret internal name"))
check("an unhandled failure elsewhere says the same, without internals",
      reply.status_code == 500 and b"fault in the software" in reply.body and b"secret" not in reply.body, reply.body[:200])
check("that handler is registered", main.app.exception_handlers.get(Exception) is main.unhandled)

print(f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)

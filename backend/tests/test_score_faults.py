"""
Regression tests for faults in the pre-deployment score found in review (December 2026). Pure functions, no database:

    docker compose exec backend python -m tests.test_score_faults
"""
import ast
import pathlib
import sys

from framework import enums
from framework.crosswalk import for_block_reason
from schema import Lifecycle, RegistryBlock
from scoring_bridge import score_registry

fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + str(detail)[:400] if detail and not ok else ""))
    if not ok:
        fails.append(name)


def scored(**kw):
    try:
        return score_registry(RegistryBlock(**kw))[0], None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


# ── 1. a block reason that was used but never defined stopped the calculation ──
for label, reason, words, kw in (
    ("consent is None", "CONSENT_MISSING", "Data consent basis = NONE", dict(data_consent="NONE")),
    ("consent is Unknown", "CONSENT_MISSING", "Data consent basis = UNKNOWN", dict(data_consent="UNKNOWN")),
    ("third-party service without a data processing agreement", "TYPE3_NO_SLA", "Article 28 Data Processing Agreement", dict(system_type="TYPE_3_THIRDPARTY_API", lifecycle=Lifecycle(provider_sla_gdpr_dpa=False))),
):
    res, error = scored(**kw)
    check(f"{label}: a score is produced", error is None, error)
    blockers = [] if res is None else (res.raw_breakdown or {}).get("blockers", [])
    check(f"{label}: the design is blocked, saying why", res is not None and res.gate == "BLOCKED" and any(words in x for x in blockers), None if res is None else (res.gate, blockers))
    check(f"{label}: the reason has a legal basis listed", bool(for_block_reason(reason)))

# every name the code takes from an enumeration has to exist in it, so this cannot come back under another name
named = {n: getattr(enums, n) for n in dir(enums) if hasattr(getattr(enums, n), "__members__")}
root = pathlib.Path(__file__).resolve().parents[1]
missing = []
for path in root.rglob("*.py"):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in named and not hasattr(named[node.value.id], node.attr):
            missing.append(f"{path.name}:{node.lineno} {node.value.id}.{node.attr}")
check("no code uses an undefined enumeration name", not missing, missing)

# ── 3. nothing a person has to confirm is assumed ──
from schema import ConsentRecord, DataCategory, DeploymentContext
from scoring_bridge import not_assessable, registry_block_to_state

personal = DeploymentContext(data_sensitivity="SENSITIVE_PERSONAL")
blank = registry_block_to_state(RegistryBlock(deployment_context=DeploymentContext()))
check("an unstated agreement and an unstated check are not in place", not blank.provider_sla_gdpr_dpa and not blank.hitl_verified_substantive)


def asked(**kw):
    res, error = scored(**kw)
    assert error is None, error
    return res.gate, any("lawful basis" in w for w in res.raw_breakdown["warnings"]), any("Data consent basis" in x for x in res.raw_breakdown["blockers"])


check("personal data with no lawful basis recorded is asked about, not blocked for it", asked(deployment_context=personal)[1:] == (True, False), asked(deployment_context=personal))
category = dict(deployment_context=DeploymentContext(), data_categories=[DataCategory(id="d", name="n", sensitivity="PERSONAL")])
check("a personal data category raises the question too", asked(**category)[1])
for basis in ("CONSENT", "CONTRACT", "LEGITIMATE_INTEREST"):
    check(f"a recorded lawful basis answers it, not only consent ({basis})", not asked(deployment_context=personal, consent_records=[ConsentRecord(id="c", legal_basis=basis)])[1])
check("data that is not personal raises no question", not asked(deployment_context=DeploymentContext())[1])
check("a stated None still blocks", asked(deployment_context=personal, data_consent="NONE")[2])
check("an empty design is not assessed", bool(not_assessable(RegistryBlock())))
check("a design with a model is assessed", not_assessable(RegistryBlock(deployment_context=DeploymentContext())) is None)

# ── the same answers everywhere a design is scored or judged, not only on the score screen ──
import attestation
import model_pack
from design_findings import formal_findings

check("the assurance pack does not score a design with no model", model_pack._score({}).get("not_assessed") is True and "pcs" not in model_pack._score({}), model_pack._score({}))
check("the issues list quotes no score for a design with no model", not [f for f in formal_findings(RegistryBlock(), {}, None) if f.finding_id == "pcs-gate"])
check("human review is not counted as confirmed until someone states it", not attestation.relied_on("hitl_verified_substantive", {}) and attestation.relied_on("hitl_verified_substantive", {"hitl_verified_substantive": True}))

print(f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)

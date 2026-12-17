"""
Checking less often must never lower the risk, and putting a control in place must never raise it. Pure functions, no database:

    docker compose exec backend python -m tests.test_score_monotonic
"""
import random
import sys

from framework import enums
from schema import Lifecycle, RegistryBlock
from scoring_bridge import score_registry

fails = []
FREQUENCIES = ("CONTINUOUS", "DAILY", "WEEKLY", "QUARTERLY")                     # from the most often to the least
CONTROLS = ("hitl_formally_specified", "hitl_verified_substantive", "right_to_challenge_documented", "liability_boundary_declared", "dpia_approved",
            "output_validation_gate_configured", "policy_hallucination_acknowledged", "provider_sla_gdpr_dpa", "model_card_approved", "fallback_procedure_exists",
            "fallback_tested", "operator_training_complete")
PILLARS = ("likelihood", "severity", "vulnerability", "uncertainty", "autonomy", "evolution")


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + (" " + str(detail)[:500] if detail and not ok else ""))
    if not ok:
        fails.append(name)


def design(rng):
    kw = dict(
        deployment_context={"model_type": rng.choice(["LLM", "NN", "CNN", "ENSEMBLE", "HYBRID"]), "ai_criticality": rng.choice([e.value for e in enums.AICriticalityEnum]),
                            "data_sensitivity": rng.choice([e.value for e in enums.SensitivityEnum])},
        system_type=rng.choice([e.value for e in enums.AISystemTypeEnum]), experience_level=rng.choice([e.value for e in enums.ExperienceLevelEnum]),
        hallucination_constraint_declared=rng.random() < 0.5)
    life = {c: rng.random() < 0.5 for c in CONTROLS}
    if rng.random() < 0.3:
        life["drift_detected"] = True
    return kw, life


def score(kw, life):
    r = score_registry(RegistryBlock(lifecycle=Lifecycle(**life), **kw))[0]
    return r.pcs_final, {p: getattr(r.pillar_vector, p) for p in PILLARS}


rng = random.Random(7)
slower, controls, teams = [], [], []
rose = 0
for _ in range(400):
    kw, life = design(rng)
    by = [score(kw, dict(life, audit_frequency=f)) for f in FREQUENCIES]
    for (a, pa), (b, pb), f in zip(by, by[1:], FREQUENCIES[1:]):
        if b < a or any(pb[p] < pa[p] for p in PILLARS):
            slower.append((f, a, b, kw, life))
    rose += by[-1][0] > by[0][0]
    audit = rng.choice(FREQUENCIES)
    off = [c for c in CONTROLS if not life[c]]
    if off:
        one = rng.choice(off)
        before, after = score(kw, dict(life, audit_frequency=audit)), score(kw, dict(life, **{one: True}, audit_frequency=audit))
        if after[0] > before[0]:
            controls.append((one, before[0], after[0], kw, life))
    senior, novice = (score(dict(kw, experience_level=e), dict(life, audit_frequency=audit))[1]["exposure" if "exposure" in PILLARS else "likelihood"] for e in ("SENIOR", "NOVICE"))
    if novice < senior:
        teams.append((senior, novice, kw, life))

check("checking less often never lowers the score or any of its parts (400 random designs)", not slower, slower[:2])
check("and it does raise the score for some designs", rose > 0, rose)
check("putting a control in place never raises the score", not controls, controls[:2])
check("a less experienced team is never shown as less likely to miss harm", not teams, teams[:2])
base = dict(deployment_context={}, hallucination_constraint_declared=True)
good = dict({c: True for c in CONTROLS})
four = [score(base, dict(good, audit_frequency=f))[0] for f in FREQUENCIES]
check("continuous monitoring scores lowest and quarterly highest", four == sorted(four) and four[0] < four[-1], four)
usual = ("hitl_formally_specified", "hitl_verified_substantive", "right_to_challenge_documented", "liability_boundary_declared", "dpia_approved",
         "output_validation_gate_configured", "policy_hallucination_acknowledged", "provider_sla_gdpr_dpa")
weekly = score(base, dict({c: True for c in usual}, audit_frequency="WEEKLY"))[0]
check("a senior team's weekly audit scores as it did before the correction (1.6)", weekly == 1.6, weekly)

print(f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)

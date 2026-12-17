


"""
Translates a DesignStudio RegistryBlock → RegistryState,
calls the existing rule engine unchanged, returns PCSResultBlock.
"""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from schema import ConstraintStatus, RegistryBlock, PCSResultBlock, PillarVector, evidence_expired, is_placeholder_evidence, names_a_record

# -- framework imports (copied into backend/framework/) ----------------------
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

from framework.registry import RegistryState
from framework.rule_engine import derive_terms
from framework.enums import (
    OrgSizeEnum, GovernanceMaturityEnum, ModelTypeEnum, AISystemTypeEnum,
    RiskTierEnum, FeedbackLoopEnum, DataConsentEnum, SensitivityEnum,
    ConstraintTypeEnum, SilentFailureEnum, ConfidenceSignalEnum,
    AICriticalityEnum, ExperienceLevelEnum, BudgetBandEnum,
    ConsumptionRoleEnum, AuditFrequencyEnum, GateDecisionEnum,
    ActionTierEnum, RollbackModeEnum, AIDependencyLevelEnum, DeploymentModeEnum,
    DriftTypeEnum, RootCauseEnum, BiasRiskLevelEnum, BiasMetricEnum, DecommissioningStatusEnum,
    DisposalMethodEnum,
)
from framework.incidents import (
    Incident, IncidentRegister, IncidentTypeEnum, IncidentStatusEnum, IncidentSeverityEnum,
)

# Mapping from string keys in the Design Studio schema → enum values.
# Only the fields that the front-end will realistically set are mapped here.
# Unknown strings fall back to the RegistryState defaults.

_ORG_SIZE = {e.value: e for e in OrgSizeEnum}
_GOV_MATURITY = {e.value: e for e in GovernanceMaturityEnum}
_MODEL_TYPE = {e.value: e for e in ModelTypeEnum}
_SYSTEM_TYPE = {e.value: e for e in AISystemTypeEnum}
_RISK_TIER = {e.value: e for e in RiskTierEnum}
_FEEDBACK = {e.value: e for e in FeedbackLoopEnum}
_CONSENT = {e.value: e for e in DataConsentEnum}
_SENSITIVITY = {e.value: e for e in SensitivityEnum}
_SILENT_FAILURE = {e.value: e for e in SilentFailureEnum}
_CONFIDENCE = {e.value: e for e in ConfidenceSignalEnum}
_AI_CRITICALITY = {e.value: e for e in AICriticalityEnum}
_EXPERIENCE = {e.value: e for e in ExperienceLevelEnum}
_CONSUMPTION = {e.value: e for e in ConsumptionRoleEnum}
_CONSTRAINT_TYPE = {e.value: e for e in ConstraintTypeEnum}


def _e(mapping: dict, value, default):
    if value is None:
        return default
    return mapping.get(str(value), default)


def _enum_map(enum_cls):
    return {e.value: e for e in enum_cls}


_LIFE_ENUMS = {
    "rollback_mode": _enum_map(RollbackModeEnum),
    "ai_dependency_level": _enum_map(AIDependencyLevelEnum),
    "deployment_mode": _enum_map(DeploymentModeEnum),
    "audit_frequency": _enum_map(AuditFrequencyEnum),
    "drift_type": _enum_map(DriftTypeEnum),
    "consumption_role": _enum_map(ConsumptionRoleEnum),
    "automation_bias_risk": _enum_map(BiasRiskLevelEnum),
    "bias_metric": _enum_map(BiasMetricEnum),
    "decommissioning_status": _enum_map(DecommissioningStatusEnum),
    "disposal_method": _enum_map(DisposalMethodEnum),
}
_LIFE_FLAGS = (
    "model_card_approved", "fallback_procedure_exists", "fallback_tested",
    "drift_detected", "domain_violation_occurred", "bias_breach_detected", "quarantine_activated",
    "dpia_approved", "provider_sla_gdpr_dpa", "hitl_formally_specified",
    "policy_hallucination_acknowledged", "liability_boundary_declared", "right_to_challenge_documented",
    "output_validation_gate_configured", "hitl_verified_substantive", "operator_training_complete",
    "legal_hold_active", "post_retirement_verified",
)
_LIFE_COUNTS = ("hallucination_incident_count", "misuse_incident_count")
_INC_TYPES = _enum_map(IncidentTypeEnum)
_INC_STATUS = _enum_map(IncidentStatusEnum)


def _naive(dt):
    return dt.astimezone().replace(tzinfo=None) if dt is not None and dt.tzinfo else dt   # the framework compares against datetime.now()


def _apply_lifecycle(rs: RegistryState, rb: RegistryBlock) -> None:
    """Copy the stated lifecycle facts (layers 6-11) and the incident log into the state; unstated ones keep their defaults."""
    life = rb.lifecycle
    for name, table in _LIFE_ENUMS.items():
        v = getattr(life, name)
        if v is not None and str(v) in table:
            setattr(rs, name, table[str(v)])
    for name in _LIFE_FLAGS:
        v = getattr(life, name)
        if v is not None:
            setattr(rs, name, bool(v))
    for name in _LIFE_COUNTS:
        v = getattr(life, name)
        if v is not None:
            setattr(rs, name, max(0, int(v)))
    if life.conflict_resolution:
        rs.conflict_resolution = life.conflict_resolution
    if life.root_causes:
        rc = _enum_map(RootCauseEnum)
        rs.root_causes = [rc[r] for r in life.root_causes if r in rc]
    reg = IncidentRegister()
    for i in rb.incident_register:
        reg.incidents.append(Incident(
            incident_id=i.id,
            incident_type=_INC_TYPES.get(i.type, IncidentTypeEnum.MODEL_FAILURE),
            severity=IncidentSeverityEnum(i.severity),
            status=_INC_STATUS.get(i.status, IncidentStatusEnum.OPEN),
            occurred_at=_naive(i.occurred_at), detected_at=_naive(i.detected_at),
            mitigated_at=_naive(i.mitigated_at), resolved_at=_naive(i.resolved_at),
            title=i.title, description=i.description, root_cause=i.root_cause,
            lessons_learned=i.lessons_learned, owner=i.owner,
        ))
    rs.incident_register = reg


# A security constraint declared Satisfied (with evidence) on the canvas and the fact the scoring engine reads are the same thing said twice. The engine scores from the
# flags; the canvas holds the declaration. Without this link a design could have every constraint Satisfied and still be scored as if none were.
_CONSTRAINT_FACTS = {
    "SC-DPIA-1":   ("dpia_approved",),
    "SC-HITL-1":   ("hitl_formally_specified",),
    "SC-CHALL-1":  ("right_to_challenge_documented",),
    "SC-LIAB-1":   ("liability_boundary_declared",),
    "SC-HALLU-1":  ("hallucination_constraint_declared", "policy_hallucination_acknowledged"),
    "SC-MAP-1":    ("output_validation_gate_configured",),   # the engine also needs the fairness metric named (Lifecycle): that is a choice, not something to infer
    "SC-TRAIN-1":  ("operator_training_complete",),
    "SC-MC-1":     ("model_card_approved",),
}


def _apply_declared_constraints(rs: RegistryState, rb: RegistryBlock) -> None:
    """Satisfied-with-evidence constraints set the fact they stand for. A value stated explicitly in the lifecycle facts is left as stated."""
    for cid, facts in _CONSTRAINT_FACTS.items():
        decl = rb.governance_state.constraints_declared.get(cid)
        if decl is None or decl.status.value != "SATISFIED" or is_placeholder_evidence(decl.evidence) or evidence_expired(decl):
            continue
        for name in facts:
            if getattr(rb.lifecycle, name, None) is None:
                setattr(rs, name, True)


_PERSONAL = {"PERSONAL", "SENSITIVE_PERSONAL", "SPECIAL_CATEGORY"}


def lawful_basis_open(rb: RegistryBlock) -> Optional[str]:
    """The open question when personal data is used and no lawful basis is recorded, else None. It is a question for a person, not a block: a design is blocked only
    when someone states that there is no basis or that it is not known. Consent is one lawful basis among several (GDPR Art. 6), so any recorded basis answers it."""
    if rb.data_consent is not None:
        return None
    personal = str(rb.data_sensitivity_enum or rb.deployment_context.data_sensitivity or "").upper() in _PERSONAL or any(str(c.sensitivity).upper() in _PERSONAL for c in rb.data_categories)
    if not personal or any(str(r.legal_basis or "").strip() for r in rb.consent_records):
        return None
    return "Open question: the lawful basis for using personal data is not recorded. Add a consent record with its legal basis (GDPR Art. 6)."


def not_assessable(rb: RegistryBlock) -> Optional[str]:
    """Why no score can be given yet, or None. With no model described there is nothing to score."""
    if "deployment_context" not in rb.model_fields_set and not rb.model_type:
        return "No AI model has been described yet. Add an AI model to the design."
    return None


def registry_block_to_state(rb: RegistryBlock) -> RegistryState:
    """
    Map a DesignStudio RegistryBlock → the existing RegistryState dataclass.
    Only fields reachable from the canvas are mapped; everything else keeps
    its RegistryState default so scoring never crashes on a partial document.
    """
    dc = rb.deployment_context

    # Active constraint types
    active = [
        _e(_CONSTRAINT_TYPE, c, None)
        for c in (rb.active_constraints or [])
        if _e(_CONSTRAINT_TYPE, c, None) is not None
    ]

    # Role concentration flags
    # Role concentration: a flag the caller set, or the same identity holding two of the three roles. The identities are the effective holders (responsibility.py), so a
    # cover who is also the trainer shows up here.
    def _same(x: str, y: str) -> bool:
        x, y = (x or "").strip().lower(), (y or "").strip().lower()
        return bool(x) and x == y

    trainer_is_validator  = rb.trainer_is_validator or _same(rb.actors.trainer.identity, rb.actors.validator.identity)
    validator_is_deployer = rb.validator_is_deployer or _same(rb.actors.validator.identity, rb.actors.deployer.identity)
    trainer_is_deployer   = rb.trainer_is_deployer or _same(rb.actors.trainer.identity, rb.actors.deployer.identity)

    # Gap scores
    gap_scores = list(rb.gap_scores or [])

    rs = RegistryState(
        org_size=_e(_ORG_SIZE, rb.org_size, OrgSizeEnum.SMALL),
        governance_maturity=_e(_GOV_MATURITY, rb.governance_maturity, GovernanceMaturityEnum.AD_HOC),
        budget_band=BudgetBandEnum.UNDER_10K,
        model_type=_e(_MODEL_TYPE, rb.model_type or dc.model_type, ModelTypeEnum.LLM),
        system_type=_e(_SYSTEM_TYPE, rb.system_type, AISystemTypeEnum.TYPE_1_INHOUSE),
        risk_tier=_e(_RISK_TIER, rb.risk_tier, RiskTierEnum.MEDIUM),
        ai_criticality=_e(_AI_CRITICALITY, rb.ai_criticality_enum or dc.ai_criticality, AICriticalityEnum.OPERATIONAL),
        experience_level=_e(_EXPERIENCE, rb.experience_level, ExperienceLevelEnum.SENIOR),
        feedback_loop=_e(_FEEDBACK, rb.feedback_loop, FeedbackLoopEnum.NONE),
        data_consent=_e(_CONSENT, rb.data_consent, DataConsentEnum.EXPLICIT),        # only a stated None or Unknown blocks; see lawful_basis_open
        data_sensitivity=_e(_SENSITIVITY, rb.data_sensitivity_enum or dc.data_sensitivity, SensitivityEnum.INTERNAL),
        trainer_id=rb.actors.trainer.identity or "",
        validator_id=rb.actors.validator.identity or "",
        deployer_id=rb.actors.deployer.identity or "",
        operator_id=rb.actors.operator.identity or "",
        consumer_id=rb.actors.consumer.identity or "",
        trainer_is_validator=trainer_is_validator,
        validator_is_deployer=validator_is_deployer,
        trainer_is_deployer=trainer_is_deployer,
        gap_scores=gap_scores,
        compensating_controls=rb.compensating_controls,
        domain_rule_declared=rb.domain_rule_declared,
        opaque_components=rb.opaque_components,
        total_components=max(1, rb.total_components),
        hallucination_constraint_declared=rb.hallucination_constraint_declared,
        active_constraints=active,
        confidence_signal=_e(_CONFIDENCE, rb.confidence_signal, ConfidenceSignalEnum.QUALITATIVE),
        deployment_name=rb.deployment_context.domain or "",
    )

    # Nothing a person has to confirm is assumed: an unstated agreement or check is not in place.
    rs.provider_sla_gdpr_dpa = False
    rs.hitl_verified_substantive = False

    _apply_lifecycle(rs, rb)
    _apply_declared_constraints(rs, rb)

    # Post-init fields that RegistryState sets in __post_init__ —
    # we only override if the caller explicitly passed something.
    # (risk_profile, assessment_mode, incident_register set by __post_init__)

    return rs


# The facts the engine reads that are controls (something the organisation did), as against facts about the deployment.
_CONTROL_FLAGS = (
    "model_card_approved", "fallback_procedure_exists", "fallback_tested", "dpia_approved", "provider_sla_gdpr_dpa", "hitl_formally_specified", "policy_hallucination_acknowledged",
    "liability_boundary_declared", "right_to_challenge_documented", "output_validation_gate_configured", "hitl_verified_substantive", "operator_training_complete",
)


def _credited(decl) -> bool:
    return decl.status.value == "SATISFIED" and not is_placeholder_evidence(decl.evidence) and not evidence_expired(decl)


def _has_record(rb: RegistryBlock, cid: str, decl) -> bool:
    """A record is behind the control: an attested one when the server has looked at the design's evidence records, else evidence that names where the record is kept."""
    return cid in rb.attested_controls if rb.attested_controls is not None else names_a_record(decl.evidence)


def _controls_removed(rb: RegistryBlock, keep_with_record: bool) -> RegistryBlock:
    """The same design with its controls taken away: all of them, or all but those that have a record behind them and are still valid."""
    r = rb.model_copy(deep=True)
    kept_facts = set()
    for cid, decl in r.governance_state.constraints_declared.items():
        if keep_with_record and _credited(decl) and _has_record(rb, cid, decl):
            kept_facts.update(_CONSTRAINT_FACTS.get(cid, ()))
            continue
        decl.status, decl.evidence = ConstraintStatus.NOT_YET_DETERMINED, None
    for name in _CONTROL_FLAGS:
        if name in kept_facts:
            setattr(r.lifecycle, name, None)            # the constraint that has a record behind it sets it
        elif getattr(r.lifecycle, name) is True:
            setattr(r.lifecycle, name, False)           # stated on a lifecycle page with no record behind it
    r.lifecycle.bias_metric = None
    r.compensating_controls = 0
    r.hallucination_constraint_declared = "hallucination_constraint_declared" in kept_facts
    r.gate_basis = "declared"                  # a copy is scored as it stands; the switch is applied once, in score_registry
    return r


def _rank(row: Dict[str, Any]):
    return (0 if row["flips"] == "gate" else 1 if row["flips"] == "band" else 2, -row["delta"], row["control"])


def score_sensitivity(rb: RegistryBlock, limit: int = 12) -> Dict[str, Any]:
    """What the score rests on. Each control that counts is taken away on its own and the design scored again: the ones whose loss moves the gate or the band, or raises the score
    most, are the ones a reviewer should look at first, and the ones that expire say when. A control whose loss changes nothing is left out: it is not holding the result up."""
    base, _ = score_registry(rb)
    rows: List[Dict[str, Any]] = []
    for cid, decl in rb.governance_state.constraints_declared.items():
        if not _credited(decl):
            continue
        r = rb.model_copy(deep=True)
        d = r.governance_state.constraints_declared[cid]
        d.status, d.evidence = ConstraintStatus.NOT_YET_DETERMINED, None
        for fact in _CONSTRAINT_FACTS.get(cid, ()):
            if fact == "hallucination_constraint_declared":
                r.hallucination_constraint_declared = False
            elif getattr(r.lifecycle, fact, None) is True:
                setattr(r.lifecycle, fact, False)
        lost, _ = score_registry(r)
        delta = round(lost.pcs_final - base.pcs_final, 2)
        flips = "gate" if lost.gate != base.gate else "band" if lost.tier != base.tier else None
        if delta <= 0 and flips is None:
            continue
        rows.append({"control": cid, "kind": "declared", "flips": flips, "delta": delta, "to": {"pcs": lost.pcs_final, "tier": lost.tier, "gate": lost.gate},
                     "has_record": names_a_record(decl.evidence), "expires": decl.valid_until.isoformat() if decl.valid_until else None})
    rows.sort(key=_rank)
    return {"now": {"pcs": base.pcs_final, "tier": base.tier, "gate": base.gate}, "controls": rows[:limit], "decisive": sum(1 for x in rows if x["flips"]), "counted": len(rows)}


def score_levels(rb: RegistryBlock) -> Dict[str, Any]:
    """What the controls are worth. Inherent: the design with no controls. Verified: only the controls whose evidence names a record that is still valid. Declared: everything stated.
    The gap between verified and declared is what rests on statements nobody has checked. No discount is invented for an unchecked control: it is either counted or not."""
    def one(registry: RegistryBlock) -> Dict[str, Any]:
        res, _ = score_registry(registry)
        return {"pcs": res.pcs_final, "tier": res.tier, "gate": res.gate}
    decls = rb.governance_state.constraints_declared
    stated = rb.model_copy(update={"gate_basis": "declared"})
    return {
        "inherent": one(_controls_removed(rb, False)), "verified": one(_controls_removed(rb, True)), "declared": one(stated),
        "basis": "verified" if rb.gate_basis == "verified" and rb.attested_controls is not None else "declared", "attested": rb.attested_controls is not None,
        "unverified": sorted(c for c, d in decls.items() if _credited(d) and not _has_record(rb, c, d)),
        "expired": sorted(c for c, d in decls.items() if d.status.value == "SATISFIED" and evidence_expired(d)),
    }


def score_registry(rb: RegistryBlock, wf_problems=()) -> tuple[PCSResultBlock, list[str]]:
    """
    Run the full ST-AI engine against the given registry block.
    Returns (PCSResultBlock, warnings).

    When the organisation has decided the gate on the verified score and the server has looked at the design's evidence records, only the controls with an attested record behind them
    count. Otherwise the design is scored as declared.
    """
    if rb.gate_basis == "verified" and rb.attested_controls is not None:
        rb = _controls_removed(rb, True)
    return _score_as_stated(rb, wf_problems)


def _score_as_stated(rb: RegistryBlock, wf_problems=()) -> tuple[PCSResultBlock, list[str]]:
    import st_ai_bridge
    stated = rb
    if st_ai_bridge.enabled():
        rb = st_ai_bridge.legacy_view(rb)          # the legacy score does not see constraints whose applicability the v2.5 gate judges
    rs = registry_block_to_state(rb)
    dt = derive_terms(rs)

    asked = lawful_basis_open(rb)
    if asked:
        dt.warnings.insert(0, asked)
    warnings: List[str] = list(dt.warnings)

    # Unmet veto constraints from governance_state
    gs = rb.governance_state
    unmet_veto = [
        cid
        for cid, decl in gs.constraints_declared.items()
        if cid in {
            "SC-DPIA-1", "SC-HITL-1", "SC-HALLU-1",
            "SC-MAP-1", "SC-CHALL-1", "SC-LIAB-1",
        }
        and (decl.status.value != "SATISFIED" or is_placeholder_evidence(decl.evidence) or evidence_expired(decl))
    ]

    # Gate override — if any veto constraint unmet, gate is always BLOCKED
    gate = dt.gate_decision.value if dt.gate_decision else "APPROVED"
    if unmet_veto:
        gate = "BLOCKED"
    # The gate of the revised ST-AI model (st_ai_gate.py). It is never more lenient than the legacy gate above, which stands in for the quantitative criterion until the
    # interval rule is wired; ST_AI_GATE=legacy switches this off.
    legacy_gate = gate
    gate, st_ai = st_ai_bridge.gate_for_registry(stated, legacy_gate, dt.tier.value if dt.tier else "", wf_problems, legacy_blockers=list(dt.blockers))

    # Pillar vector
    rv = dt.risk_vector
    pv = PillarVector()
    if rv:
        pv = PillarVector(
            likelihood=round(rv.likelihood, 2),
            severity=round(rv.severity, 2),
            vulnerability=round(rv.vulnerability, 2),
            uncertainty=round(rv.uncertainty, 2),
            autonomy=round(rv.autonomy, 2),
            evolution=round(rv.evolution, 2),
        )

    result = PCSResultBlock(
        pcs_mult=round(dt.pcs_score, 3),
        pcs_floor=None,
        pcs_final=round(dt.pcs_score, 3),
        tier=dt.tier.value if dt.tier else "LOW",
        gate=gate,
        pillar_vector=pv,
        unmet_veto_constraints=unmet_veto,
        last_scored_at=datetime.now(tz=timezone.utc),
        raw_breakdown={
            "st_ai": st_ai,
            "L": dt.L, "I": dt.I, "delta": dt.delta, "tau": dt.tau,
            "Dm": dt.Dm, "Wr": dt.Wr, "Ws": dt.Ws, "Wf": dt.Wf, "Wh": dt.Wh,
            "rcf_adj": dt.rcf_adj, "eps_b": dt.eps_b, "eps_ia": dt.eps_ia,
            "blockers": dt.blockers,
            "warnings": list(dt.warnings),
            "recommendations": dt.recommendations,
            "derivation_log": dt.derivation_log,
            "risk_vector": {
                "composite": rv.composite if rv else None,
                "gate_blocked": bool(rv.gate_blocked) if rv else False,
                "blocking_dimension": rv.blocking_dimension if rv else "",
                "tiers": ({
                    "likelihood": rv.tier_likelihood.value, "severity": rv.tier_severity.value,
                    "vulnerability": rv.tier_vulnerability.value, "uncertainty": rv.tier_uncertainty.value,
                    "autonomy": rv.tier_autonomy.value, "evolution": rv.tier_evolution.value,
                    "composite": rv.tier_composite.value,
                } if rv else {}),
            },
        },
    )

    if dt.blockers:
        warnings.extend(dt.blockers)

    return result, warnings

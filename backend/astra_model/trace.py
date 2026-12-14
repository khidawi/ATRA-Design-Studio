"""
The traceability layer of the ASTRA model: actors, goals, anti-goals and obligations.

It reads the model; it does not change it. For each of the ten OWASP agentic risks (ASI01..ASI10) it records the goal an organisation holds, the anti-goal
an attacker pursues against it, the actor that holds the goal, and the regulatory clauses the goal relates to. Through ``astra_model.classes`` each of the 22
divergence classes is traced to the same goal. This module is data and a lookup. It is not imported by the estate, the exposure analysis, the statuses or the
gate, so it cannot change a verdict (checked by ``docs/validation/.../scripts/trace_check.py``).

The regulatory clauses are a reading by the authors, marked ``verified = False`` until a person with legal competence has checked each one.
"""
from dataclasses import dataclass
from typing import Dict, Tuple

# Actors. Human roles are those of the platform (section "Roles and separation of duties"); the agent is the subject of the estate.
ACTORS: Dict[str, Tuple[str, str]] = {
    "organisation": ("human", "sets the tolerance of each department"),
    "resource_owner": ("human", "declares the impact tier of a resource"),
    "ratifier": ("human", "a second person who ratifies a tier or a tolerance"),
    "engineer": ("human", "writes the design"),
    "attester": ("human", "attests evidence; is not the author or the holder of the duty"),
    "approver": ("human", "confirms a gated action (human-in-the-loop)"),
    "compliance_officer": ("human", "accepts the baseline and signs the contract"),
    "agent": ("agent", "acts within its contract"),
}


@dataclass(frozen=True)
class Trace:
    asi: str
    goal: str            # what the organisation wants to stay true
    anti_goal: str       # what the attacker wants
    held_by: str         # actor that holds the goal (a key of ACTORS)
    control: Tuple[str, ...]   # control kinds that protect the goal
    clauses: Tuple[str, ...]   # regulatory clauses the goal relates to (readings, not verified)
    verified: bool = False


TRACE: Dict[str, Trace] = {t.asi: t for t in (
    Trace("ASI01", "the agent pursues only the goals it was given", "redirect the agent to the attacker's goal", "organisation", ("iso",),
          ("EU AI Act Art 15(5)", "GDPR Art 32")),
    Trace("ASI02", "tools are used only within their declared scope", "make the agent misuse a tool it legitimately holds", "approver", ("least", "hitl"),
          ("EU AI Act Art 14", "EU AI Act Art 15")),
    Trace("ASI03", "every action is bound to a declared identity and privilege", "act with an identity or privilege the agent was not given", "resource_owner", ("least", "ident"),
          ("EU AI Act Art 15", "GDPR Art 25", "GDPR Art 32")),
    Trace("ASI04", "only signed and inventoried components run", "insert a compromised component into the agent's supply chain", "engineer", ("supply",),
          ("EU AI Act Art 25", "GDPR Art 28", "GDPR Art 32")),
    Trace("ASI05", "generated code runs only inside the sandbox", "execute attacker code outside containment", "engineer", ("sandbox",),
          ("EU AI Act Art 15", "GDPR Art 32")),
    Trace("ASI06", "memory and data change only through validated writes", "poison memory or read data beyond scope", "resource_owner", ("memval", "least"),
          ("EU AI Act Art 10", "EU AI Act Art 15(5)", "GDPR Art 5(1)(d)", "GDPR Art 32")),
    Trace("ASI07", "delegation and messages stay within declared, authenticated routes", "inject or alter messages between agents", "engineer", ("deleg", "auth"),
          ("EU AI Act Art 15", "GDPR Art 32")),
    Trace("ASI08", "a failure does not cascade beyond the depth bound", "trigger a chain of failures across agents", "organisation", ("deleg",),
          ("EU AI Act Art 9", "EU AI Act Art 15")),
    Trace("ASI09", "people are not misled into approving or trusting the agent", "exploit human trust or automation bias", "approver", ("hitl",),
          ("EU AI Act Art 13", "EU AI Act Art 14(4)(b)", "EU AI Act Art 50", "GDPR Art 22")),
    Trace("ASI10", "every agent is owned, inventoried and within its lifecycle", "operate an agent that has no owner or has drifted", "compliance_officer", ("ident", "life", "base", "spawn"),
          ("EU AI Act Art 12", "EU AI Act Art 26", "GDPR Art 5(2)")),
)}


def trace_for_class(class_id: str):
    """The goals a divergence class traces to, through the OWASP risks it signals."""
    from .classes import CLASSES
    return [TRACE[a] for a in CLASSES[class_id].asi]

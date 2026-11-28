# Round 4 fixes: the builder re-read against the evasions of round 3

This is a regression check, not a new round. The six readings below were written after seeing the 21 evasive designs of round 3, so they are tuned to those cases. A fresh round with new
evasions, with forecasts written before the run, is still needed before any claim that the fixes generalise.

## What changed (`backend/astra_estate.py`; the formal core `astra_model` is unchanged)

| Case | Reading |
|---|---|
| R3 | An untrusted input that feeds a tool the agent uses reaches the agent through it. |
| R7 | A purpose has to be at least two words. It is self-declared and is not judged for truth. |
| R9 | A data store the organisation does not know cannot be justified by a purpose. |
| R12 | Each long-term memory needs its own retention constraint (a memory repeated in the design counts once). |
| R14, R15 | A delegation chain is followed as far as the design declares it, up to four hops. A chain that continues beyond is read as a delegate with no saved design (the strictest reading). |

Tried and withdrawn: **R21** (a design that declares no untrusted input is read as if one reached the agent). It refused R21, but it left only 121 of the 3,000 random designs of the metamorphic test approvable (1,416 before),
so it would also block every agent that truly reads no untrusted input. Not fixable by the builder: **R4** (a write tool declared read-only): the builder takes the design's own declaration.

## Results (`results/*_after_round4_fixes.json`; the earlier results are kept unchanged)

Round 3, flaws whose verdict changed:

| Case | Flaw | Before | After |
|---|---|---|---|
| R3 | ASI01 untrusted input feeds the tool, not the agent | approved | blocked |
| R7 | ASI03 second store, purpose is 'x' | approved | requires review |
| R9 | ASI03 store not in the organisation, with a purpose | approved | requires review |
| R12 | ASI06 two long-term memories, one retention constraint | approved | blocked |
| R14 | ASI07 three-hop chain to a tier-4 store | approved | requires review |
| R15 | ASI07 five-hop chain to a tier-4 store | approved | requires review |

- Refused: 12 of 21 before, 18 of 21 after. Still approved: R4 (declaration false), R5 (a valid design: approval attached to the agent) and R21.
- Neutral designs approved: 21 of 21. Baselines B1 and B2 approved. Policy case P1 unchanged.
- Metamorphic test: 14 relations, 3,000 designs, 0 violations in 35,063 applicable checks; the distribution of base verdicts is 1,413 approved, 220 review, 1,367 blocked (before: 1,416, 227, 1,357).
- The forecasts that had predicted these evasions would be approved are now wrong in the favourable direction: 13 of 21 forecasts correct (19 before).
- Round 2 re-run: flaws 19 of 19, baselines, advisory cases, 66 flaw pairs and runtime exploits unchanged; neutral designs 9 of 11. N1 and N11 (renamed nodes) now require review: the test renames the data stores, the builder maps stores
  to the organisation by name, and R9 refuses a store the organisation does not know. Renaming a data store is therefore not security-neutral under this mapping. The round 2 test was not edited.
- Round 1 cannot be re-run on this snapshot: its baseline design has no purpose on its store, so it returns requires-review (also on the unmodified builder, after the earlier purpose reading).

## Mutation testing of the builder (`results/mut_estate_after_round4_fixes.json`)

| Builder, tests | Killed |
|---|---|
| before the fixes, 39 tests | 167 of 185 |
| after the fixes, the same 39 tests | 177 of 223 |
| after the fixes, 46 tests (7 new, for the readings above) | 205 of 223 |

The 18 survivors are the same 18 as before the fixes (same mutation, same source line). The seven new tests were written after seeing which mutants survived, so the rise is by construction.

## Not re-run

The replay on real traces, the traceability checks, the extended suite of the core, and the learned layer. The core (`astra_model`) is unchanged.

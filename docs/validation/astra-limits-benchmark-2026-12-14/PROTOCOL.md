# Order rules and rate limits against the missed attacks

Written before the measurement was run. Branch `astra/runtime-limits`.

## Question
How many of the 280 attacks that the design contract missed (order_swap, burst_repeat, metronome, slow_drip) are flagged once the contract also carries order
rules and rate limits, and what do those rules cost on normal traffic?

## Not a blind test
The four attack types are known to the person setting up the test. The result is a check of what these rules can catch, not evidence about unseen attacks.

## Data
The converted public HyperAgent traces used by the 2026-11-25 benchmark, the same five seeds (7, 11, 12, 13, 14) and the same attack generator
(`learned/real.py`). Times are assigned by the converter (6 s between logged lines), so anything that depends on time is about assigned times.

## Sanity check
With no new rule, the run must reproduce the published figures: 160 of 160 structural, 0 of 280 behavioural, 0 flagged normal windows.

## Rules, set from the training span only (normal traffic, no attack in it)
* **Order rule**: for one agent, "tool B must not come right after tool A" for every ordered pair of its declared tools that never follows one another in the
  training span. "Right after" means the agent's previous tool call in the same run (no gap of 900 s or more).
* **Rate limit**: for one agent and tool, the largest number of its calls found in any 60 s of the training span. Tools with no training call get no limit.
* **Secondary, declared now**: the same rate limit raised by 25% and rounded up.

No other variant is run. Value limits are not tested: the events carry no values.

## Measures
* Attack episodes flagged, per type (one flagged action in the episode counts), as in the published benchmark.
* Share of the actions in an attacked window that are flagged, which is what blocking would refuse.
* Normal test windows flagged, and normal actions flagged.
* Each rule alone, then both together.

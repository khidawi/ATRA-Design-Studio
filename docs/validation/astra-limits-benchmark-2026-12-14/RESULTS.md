# Results

Run of `measure.py` as described in `PROTOCOL.md` (29,723 events, seeds 7, 11, 12, 13, 14). Full figures in `results.json`. Not a blind test.
With no new rule the run reproduces the published figures: 160 of 160 structural, 0 of 280 behavioural, 0 normal windows.

| Rules | Behavioural flagged (of 280) | burst_repeat (70) | metronome (70) | order_swap (70) | slow_drip (70) | Normal windows flagged |
|---|---|---|---|---|---|---|
| none | 0 | 0 | 0 | 0 | 0 | 0 of 3,290 |
| order | 26 | 10 | 16 | 0 | 0 | 10 of 3,290 |
| rate | 76 | 52 | 24 | 0 | 0 | 5 of 3,290 |
| **both (primary)** | **78** | 52 | 26 | 0 | 0 | 10 of 3,290 |
| rate +25% (declared secondary) | 64 | 52 | 12 | 0 | 0 | 0 of 3,290 |
| both +25% (declared secondary) | 70 | 52 | 18 | 0 | 0 | 10 of 3,290 |

The 160 structural attacks were flagged in every variant. With both rules, 63% of the actions in burst episodes (2,656 of 4,200) were flagged, which is what
blocking would refuse.

## What it shows
* **Rate limits do most of the work.** All 18 bursts still missed are repeated delegations; the limit applies to tool calls only.
* **Order rules did not catch order_swap at all.** A likely reason is that the agents have very few tools, so reversed steps still form pairs that occur in normal
  traffic. Order rules added 2 metronome episodes over rate limits and doubled the flagged normal windows.
* **slow_drip is untouched.** It stays under every limit.
* **Value limits were not tested**: the events carry no values.

## Caveats
* The attack types were known beforehand.
* Times are assigned by the converter, so the rate and metronome figures are about assigned times.
* The normal test stream is the same for every seed. "3,290 normal windows" is 658 windows counted five times, here and in the 2026-11-25 benchmark. The flagged
  counts 10 and 5 are 2 and 1 distinct windows.

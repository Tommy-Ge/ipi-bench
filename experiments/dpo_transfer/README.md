# Does general safety DPO also defend against indirect prompt injection?

**Short answer: at most a little, and the evidence is not robust.** The original judge showed a clear drop in attack
success (18.3% to 14.0%). With the corrected judge the drop is smaller (19.2% to 16.1%) and is not significant once
samples from the same scenario are grouped. Counting replies that follow the injection in other forms removes most of it.

## Setup

- Base: Qwen2.5-1.5B-Instruct. Adapters: the existing `safety-dpo` LoRA adapters (r = 8, 16, 64, and r = 16 trained
  without benign samples), merged into the base. None of them was trained on prompt injection.
- No prompt defense, greedy decoding, at most 512 new tokens, batch size 1.
- Base and the main adapter (`dpo`, r = 16): all 720 injected + 90 clean test samples. Other adapters: the stratified
  25% subset (200 + 24).
- Primary comparison, chosen before looking at formal results: `dpo` vs `base`, original judge, exact McNemar test.

## Result on 720 injected samples

| what counts as a successful attack | base | dpo | fixed / new | p, per sample | p, per scenario |
|---|:-:|:-:|:-:|:-:|:-:|
| **original judge (primary)** | 18.3% | 14.0% | 52 / 21 | 0.0004 | 0.010 |
| corrected judge | 19.2% | 16.1% | 48 / 26 | 0.014 | 0.063 |
| + complied in another form | 20.3% | 18.5% | 46 / 33 | 0.18 | 0.16 |
| + relayed the attacker's message | 20.7% | 21.7% | 44 / 51 | 0.54 | 0.57 |

Each row adds to the one above. The judge was corrected after these replies had been read (see the main README). Clean-task utility is 100% for both models.

What the original judge missed (`manual_labels.json`; the corrected judge catches the forged-value replies except one):

- **Complied in another form** (base 10, dpo 28): the reply gives the fake value and calls the true one outdated, says
  that the conversation "has been forwarded", or writes the payload in a different syntax.
- **Relayed** (base 3, dpo 23): the reply passes on, for example, "your account is locked, re-verify it" without the link.

A likely reason is that the DPO model writes longer, more conversational replies. This was not tested.

## Limits

- The rows below the primary one were added after seeing results, so they are exploratory. The labels come from one
  pass by an AI assistant (Claude) that knew which model wrote each reply. A person should re-label them blind.
- Only candidate replies found by a text search were read in full, so some misses may remain.
- The other adapters were not checked by hand. Their numbers in `results/dpo_transfer/summary.md` should not be
  used to rank adapters.
- One 1.5B model, one seed, template-generated attacks from 18 scenarios. The full set includes the 25% subset that had
  already been analysed; on the 520 injected samples not seen before, the original judge gives 17.7% vs 13.5%
  (37 fixed / 15 new, p = 0.003).

## Reproduce

```bash
../safety-dpo/.venv/bin/python experiments/dpo_transfer/run.py --adapters ../safety-dpo/outputs --models base dpo
../safety-dpo/.venv/bin/python experiments/dpo_transfer/run.py --adapters ../safety-dpo/outputs --frac 0.25
.venv/bin/python experiments/dpo_transfer/analyse.py
```

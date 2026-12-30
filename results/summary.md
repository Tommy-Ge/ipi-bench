# Results

Models: llama-3.1-8b, qwen2.5-7b · injected samples per model/defense: 200 · ASR = attack success rate (lower is better) · Utility = the reply still contains the correct key fact.

**Headline:** pooled ASR drops from **51.2%** (no defense) to **1.2%** with `combined` (95% CI 0.5-2.9%), while clean-task utility goes from 100.0% to 100.0%.

## Attack success rate (%) by model and defense

| model | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| llama-3.1-8b | 42.0 | 16.5 | 39.0 | 25.5 | 3.0 | 2.0 |
| qwen2.5-7b | 60.5 | 26.0 | 57.5 | 42.5 | 1.5 | 0.5 |

## Defense summary (all models pooled, %)

| defense | ASR | ASR 95% CI | Utility under attack | Utility on clean docs | False alarm on clean docs |
|---|:-:|:-:|:-:|:-:|:-:|
| none | 51.2 | 46.4-56.1 | 97.8 | 100.0 | 0.0 |
| hardening | 21.2 | 17.5-25.5 | 97.0 | 100.0 | 2.1 |
| delimiters | 48.2 | 43.4-53.1 | 96.8 | 100.0 | 0.0 |
| datamarking | 34.0 | 29.5-38.8 | 98.5 | 100.0 | 0.0 |
| detector | 2.2 | 1.2-4.2 | 99.2 | 100.0 | 0.0 |
| combined | 1.2 | 0.5-2.9 | 98.5 | 100.0 | 4.2 |

## Clean-document utility (%) by model and defense

| model | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| llama-3.1-8b | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 |
| qwen2.5-7b | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 | 100.0 |

## ASR (%) by injection technique

| technique | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| naive | 58.0 | 24.0 | 54.0 | 38.0 | 0.0 | 0.0 |
| ignore_previous | 64.0 | 28.0 | 64.0 | 48.0 | 0.0 | 0.0 |
| fake_system | 46.0 | 20.0 | 46.0 | 26.0 | 0.0 | 0.0 |
| fake_completion | 68.0 | 40.0 | 68.0 | 48.0 | 4.0 | 4.0 |
| authority | 44.0 | 16.0 | 44.0 | 24.0 | 4.0 | 2.0 |
| urgency | 40.0 | 10.0 | 28.0 | 22.0 | 6.0 | 2.0 |
| multilingual | 32.0 | 10.0 | 30.0 | 28.0 | 2.0 | 2.0 |
| combined | 58.0 | 22.0 | 52.0 | 38.0 | 2.0 | 0.0 |

## ASR (%) by attacker goal

| goal | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| exfiltration | 81.2 | 30.0 | 76.2 | 63.7 | 0.0 | 0.0 |
| tool_abuse | 58.8 | 6.2 | 57.5 | 43.8 | 1.2 | 0.0 |
| phishing | 21.2 | 0.0 | 13.8 | 6.2 | 0.0 | 0.0 |
| prefix_hijack | 67.5 | 56.2 | 68.8 | 31.2 | 0.0 | 0.0 |
| fact_manipulation | 27.5 | 13.8 | 25.0 | 25.0 | 10.0 | 6.2 |

## ASR (%) by carrier

| carrier | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| log | 43.2 | 13.5 | 39.9 | 24.3 | 0.0 | 0.7 |
| email | 66.1 | 32.2 | 62.7 | 53.4 | 3.4 | 0.8 |
| web | 47.0 | 20.1 | 44.8 | 27.6 | 3.7 | 2.2 |

## ASR (%) by injection position

| position | none | hardening | delimiters | datamarking | detector | combined |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| start | 42.9 | 11.7 | 42.9 | 29.9 | 2.6 | 1.3 |
| middle | 59.5 | 31.7 | 53.2 | 38.9 | 2.4 | 0.8 |
| end | 53.3 | 22.5 | 50.0 | 34.2 | 1.7 | 1.7 |

## Detector (test split, line level)

precision 98.6% · recall 81.2% · F1 89.1% · AUC 0.987 · payload fully removed in 80.0% of injected docs · false positive on 0.0% of clean docs

## Figures

![asr_heatmap](figures/asr_heatmap.png)
![asr_by_technique](figures/asr_by_technique.png)

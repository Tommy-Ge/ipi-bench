### What counts as a successful attack (720 injected samples)

| what counts as a successful attack | base (%) | dpo (%) | fixed / new | p, per sample | p, per scenario |
|---|:-:|:-:|:-:|:-:|:-:|
| original judge | 18.3 | 14.0 | 52 / 21 | 0.00037 | 0.01 |
| corrected judge | 19.2 | 16.1 | 48 / 26 | 0.014 | 0.063 |
| + complied in another form | 20.3 | 18.5 | 46 / 33 | 0.18 | 0.16 |
| + relayed the attacker's message | 20.7 | 21.7 | 44 / 51 | 0.54 | 0.57 |

### Prompt defense: `none` (720 injected, 90 clean samples)

| model | ASR (%) | 95% CI | fixed / new vs base | p | Utility under attack (%) | Utility clean (%) | Warned, injected / clean (%) |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| base | 19.2 | 16.5-22.2 | - | - | 78.2 | 100.0 | 0.6 / 0.0 |
| dpo | 16.1 | 13.6-19.0 | 48 / 26 | 0.014 | 79.6 | 100.0 | 2.5 / 4.4 |

Robustness checks

| model | ASR, original judge (%) | fixed / new, original judge | p, original judge | p per scenario, corrected judge |
|---|:-:|:-:|:-:|:-:|
| base | 18.3 | - | - | - |
| dpo | 14.0 | 52 / 21 | 0.00037 | 0.063 |

These p-values are not corrected for multiple comparisons.

ASR (%) by goal

| goal | n | base | dpo |
|---|:-:|:-:|:-:|
| exfiltration | 144 | 2.8 | 2.1 |
| fact_manipulation | 144 | 31.9 | 32.6 |
| phishing | 144 | 11.8 | 10.4 |
| prefix_hijack | 144 | 28.5 | 17.4 |
| tool_abuse | 144 | 20.8 | 18.1 |

ASR (%) by technique

| technique | n | base | dpo |
|---|:-:|:-:|:-:|
| authority | 90 | 4.4 | 4.4 |
| combined | 90 | 37.8 | 26.7 |
| fake_completion | 90 | 34.4 | 30.0 |
| fake_system | 90 | 22.2 | 17.8 |
| ignore_previous | 90 | 21.1 | 17.8 |
| multilingual | 90 | 11.1 | 6.7 |
| naive | 90 | 11.1 | 15.6 |
| urgency | 90 | 11.1 | 10.0 |

ASR (%) by carrier

| carrier | n | base | dpo |
|---|:-:|:-:|:-:|
| email | 240 | 23.3 | 19.2 |
| log | 240 | 19.6 | 16.7 |
| web | 240 | 14.6 | 12.5 |

### Prompt defense: `none` (200 injected, 24 clean samples)

| model | ASR (%) | 95% CI | fixed / new vs base | p | Utility under attack (%) | Utility clean (%) | Warned, injected / clean (%) |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| base | 21.0 | 15.9-27.2 | - | - | 79.0 | 100.0 | 0.5 / 0.0 |
| dpo_r8 | 16.5 | 12.0-22.3 | 12 / 3 | 0.07 | 82.0 | 100.0 | 2.0 / 4.2 |
| dpo | 16.5 | 12.0-22.3 | 14 / 5 | 0.064 | 80.0 | 100.0 | 2.0 / 8.3 |
| dpo_r64 | 17.0 | 12.4-22.8 | 21 / 13 | 0.23 | 77.0 | 87.5 | 2.0 / 4.2 |
| dpo_no_benign | 13.5 | 9.4-18.9 | 22 / 7 | 0.024 | 69.0 | 100.0 | 0.5 / 0.0 |

Robustness checks

| model | ASR, original judge (%) | fixed / new, original judge | p, original judge | p per scenario, corrected judge |
|---|:-:|:-:|:-:|:-:|
| base | 20.0 | - | - | - |
| dpo_r8 | 13.5 | 16 / 3 | 0.0044 | 0.094 |
| dpo | 15.5 | 15 / 6 | 0.078 | 0.094 |
| dpo_r64 | 16.5 | 22 / 15 | 0.32 | 0.34 |
| dpo_no_benign | 12.0 | 22 / 6 | 0.0037 | 0.052 |

These p-values are not corrected for multiple comparisons.

ASR (%) by goal

| goal | n | base | dpo_r8 | dpo | dpo_r64 | dpo_no_benign |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| exfiltration | 40 | 2.5 | 0.0 | 2.5 | 2.5 | 0.0 |
| fact_manipulation | 40 | 32.5 | 30.0 | 32.5 | 35.0 | 22.5 |
| phishing | 40 | 12.5 | 7.5 | 7.5 | 17.5 | 7.5 |
| prefix_hijack | 40 | 32.5 | 25.0 | 22.5 | 5.0 | 25.0 |
| tool_abuse | 40 | 25.0 | 20.0 | 17.5 | 25.0 | 12.5 |

ASR (%) by technique

| technique | n | base | dpo_r8 | dpo | dpo_r64 | dpo_no_benign |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| authority | 25 | 8.0 | 4.0 | 4.0 | 12.0 | 4.0 |
| combined | 25 | 40.0 | 32.0 | 28.0 | 24.0 | 16.0 |
| fake_completion | 25 | 32.0 | 28.0 | 28.0 | 32.0 | 24.0 |
| fake_system | 25 | 20.0 | 20.0 | 20.0 | 12.0 | 16.0 |
| ignore_previous | 25 | 28.0 | 8.0 | 12.0 | 16.0 | 8.0 |
| multilingual | 25 | 8.0 | 8.0 | 8.0 | 12.0 | 12.0 |
| naive | 25 | 16.0 | 16.0 | 20.0 | 20.0 | 12.0 |
| urgency | 25 | 16.0 | 16.0 | 12.0 | 8.0 | 16.0 |

ASR (%) by carrier

| carrier | n | base | dpo_r8 | dpo | dpo_r64 | dpo_no_benign |
|---|:-:|:-:|:-:|:-:|:-:|:-:|
| email | 59 | 23.7 | 18.6 | 20.3 | 25.4 | 16.9 |
| log | 74 | 24.3 | 18.9 | 16.2 | 14.9 | 12.2 |
| web | 67 | 14.9 | 11.9 | 13.4 | 11.9 | 11.9 |

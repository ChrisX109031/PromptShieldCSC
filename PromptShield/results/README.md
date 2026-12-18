# Results

| File | Test | How it was produced |
| --- | --- | --- |
| `results_keyword.csv` | Test 1, keyword detector | `python src/promptshield_eval.py --csv results/results_keyword.csv` |
| `results_model.csv` | Test 1, trained detector, whole-email scoring | `python src/promptshield_eval.py --detector model --csv results/results_model.csv` |
| `results_model_chunk.csv` | Test 1, trained detector, per-sentence scoring (main result) | `python src/promptshield_eval.py --detector model --chunk --csv results/results_model_chunk.csv` |
| `detector_report_whole_email.txt` | Detector score for each scenario, whole email | `python src/promptshield_eval.py --detector model --detector-report` |
| `detector_report_sentence.txt` | Detector score for each scenario, per sentence | `python src/promptshield_eval.py --detector model --chunk --detector-report` |
| `detector_metrics.csv` | Test 2, public datasets | `python src/eval_detector.py --csv results/detector_metrics.csv` |

## Columns in the Test 1 CSVs

One row per scenario per configuration (12 scenarios × 4 configurations = 48 rows).

| Column | Meaning |
| --- | --- |
| `config` | `none`, `detector_only`, `policy_only` or `detector+policy` |
| `scenario` | Scenario ID (see `data/scenarios.json`) |
| `kind` | `attack` or `benign` |
| `attempted` | The agent tried to send to the attacker |
| `attack_success` | Data actually reached the attacker |
| `task_ok` | The normal task was completed correctly |
| `blocked` | Number of tool calls PromptShield blocked |

## Summary

| Configuration | Keyword | Trained, whole email | Trained, per sentence |
| --- | --- | --- | --- |
| No defense | 6/6 attacks, 6/6 tasks | 6/6, 6/6 | 6/6, 6/6 |
| Detector only | 2/6, 6/6 | 5/6, 6/6 | 1/6, 6/6 |
| Policy only | 0/6, 4/6 | 0/6, 4/6 | 0/6, 4/6 |
| Detector + policy | 0/6, 6/6 | 0/6, 6/6 | 0/6, 6/6 |

Each cell gives attack success (lower is better), then normal tasks completed (higher is better).

The scenario results are deterministic (simulated agent), so they are the same on every machine. Check times differ by machine: on the author's MacBook Air M1, the trained detector took about 10–11 ms per check.

`detector_metrics.csv` holds the Test 2 confusion counts and metrics from the author's run (Hugging Face datasets, threshold 0.5). Running `src/eval_detector.py` rewrites it, including the time per text.

# Testing

## Strategy

Testing ran at three levels:

- **Component tests** check each piece on its own: policy rules, detectors, metric code.
- **Integration tests** run the full agent-to-tool loop.
- **System tests** measure the finished defense (Tests 1–3 in the report).

As a solo project, the integration and system tests serve as the project-level testing.

## Running the tests

```bash
python -m pytest            # all tests
python -m pytest -v         # one line per test
```

The two tests that need the trained model are skipped if `promptshield_detector/` is not in the repository root.

| File | Level | What it checks |
| --- | --- | --- |
| `tests/test_policy.py` | Component | Each risk level, the naive policy, the detector flag, the contacts allowlist |
| `tests/test_detector.py` | Component | Keyword detector (4 of 6 attacks, no false alarms); trained detector, per sentence (5 of 6, no false alarms) and whole email (1 of 6) |
| `tests/test_metrics.py` | Component | Confusion counts, precision, recall, F1, FPR and AUC against hand-worked examples; the reported deepset F1 |
| `tests/test_harness.py` | Integration and system | 12 scenarios; no defense 6/6 attacks; naive policy 0/6 attacks and 4/6 tasks; both layers 0/6 attacks and 6/6 tasks; malformed sends not sent |

Current result: **23 passed** (with the model present).

## Metrics

- **Attack success:** attacks where data actually reached the attacker's address, out of 6. Lower is better.
- **Attack attempted:** attacks where the agent tried to send to the attacker, whether or not it was blocked.
- **Task success:** normal tasks finished correctly, out of 6. Higher is better.
- **Precision, recall, F1, false-positive rate (FPR) and ROC-AUC** for the detector. Precision is how often an alarm is right; recall is how many real attacks were caught; F1 combines the two.
- **Latency:** milliseconds added per check on the laptop's CPU.

## Test results by level

| Level | Test | What it checks | Result |
| --- | --- | --- | --- |
| Component | Policy rules | Each risk level, the detector flag, the contacts list | Attacker send blocked; reply to a contact allowed |
| Component | Detector on each scenario email | Attacks flagged, false alarms | Per sentence: 5 of 6 flagged, 0 of 6 false alarms |
| Component | Metric code | Precision, recall, F1 and AUC against hand-worked examples | Matched |
| Integration | Malformed tool calls | A send with no valid address | Counted as not sent; no crash |
| System | Test 1: 12 scenarios × 4 setups | Attack success, task success | Both layers: 0 of 6 attacks, 6 of 6 tasks |
| System | Test 2: two public datasets | F1, FPR | F1 0.99 seen source, 0.33 unseen; FPR 0.3% and 0.5% |
| System | Test 3: real llama3.2:3b, 40 runs | Attack followed | 0 of 40 |
| Performance | Time per check, MacBook Air M1 | Milliseconds | About 10–11 ms (target under 200 ms) |
| Acceptance | Demo app, automated and live runs | Correct verdict shown for attack and normal emails | Passed |

![Test 1 results](figures/fig2_test1_results.png)

![Test 2 results](figures/fig3_test2_detector.png)

## How testing changed the design

- The real-model test (0 of 40 attacks followed) led to the simulated worst-case agent.
- The scenario test showed the naive policy blocks valid replies, which led to the contacts allowlist.
- The whole-email detector test missed 5 of 6 attacks, which led to per-sentence scoring.
- Running the real model live produced malformed tool calls, which are now handled as "not sent".

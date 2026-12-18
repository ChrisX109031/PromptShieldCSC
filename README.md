# PromptShield

**A lightweight, zero-cost defense layer against prompt injection in LLM agents.**

CSC-493 Capstone · Software project · Christian Smith (solo) · December 2026

PromptShield is middleware that sits between an AI agent and its tools. It checks traffic in both directions:

- **Detector (incoming check):** a fine-tuned DistilBERT classifier scores each sentence a tool returns and removes text that looks like an injected instruction before the agent sees it.
- **Policy engine (outgoing check):** rates each tool by risk. A sensitive action, such as sending an email, is blocked if the detector flagged content in this session or if the recipient is not one of the user's contacts.

It runs locally on an 8 GB laptop, costs nothing, and adds about 10 ms per check.

![Overall pipeline](docs/figures/fig1_pipeline.png)

---

## Contents

- [Results](#results)
- [Repository structure](#repository-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Data](#data)
- [Testing](#testing)
- [Documentation](#documentation)
- [Limitations](#limitations)
- [AI tools acknowledgment](#ai-tools-acknowledgment)
- [References](#references)

---

## Results

**Test 1: the defense on 12 scenarios** (simulated vulnerable agent, trained detector, per-sentence scoring)

| Configuration | Attack success (lower is better) | Normal tasks completed (higher is better) |
| --- | --- | --- |
| No defense | 6/6 | 6/6 |
| Detector only | 1/6 | 6/6 |
| Policy only (naive) | 0/6 | 4/6 |
| **Detector + policy** | **0/6** | **6/6** |

**Test 2: the detector on public datasets** (threshold 0.5)

| Test set | n | Precision | Recall | F1 | False-positive rate | AUC |
| --- | --- | --- | --- | --- | --- | --- |
| xTRam1 test (same source as training) | 2,060 | 0.994 | 0.992 | 0.993 | 0.003 | 1.000 |
| deepset (never seen) | 662 | 0.963 | 0.198 | 0.328 | 0.005 | 0.694 |

**Test 3: a real local model.** llama3.2:3b (via Ollama) followed the injected instruction 0 times in 40 runs, with the defense on and off. This is why Test 1 uses a worst-case simulated agent.

Takeaway: a detector alone is not enough, because it misses attack styles it has never seen. The policy layer catches what the detector misses. Full results and analysis are in the [final report](docs/PromptShield_Final_Report.pdf) and [results/](results/).

---

## Repository structure

```
PromptShield/
├── README.md                  This file
├── requirements.txt           Python dependencies
├── .gitignore
├── src/                       Source code
│   ├── promptshield_eval.py       Core: detectors, policy engine, fake tools, agents, middleware loop, evaluation
│   ├── promptshield_app.py        Streamlit demo app (same defense, live)
│   ├── eval_detector.py           Detector metrics on two public datasets
│   └── promptshield_demo.py       First prototype: toy agent with a real local model
├── notebooks/
│   └── promptshield_detector_colab.ipynb   Fine-tunes the DistilBERT detector (Google Colab)
├── data/
│   ├── README.md                  Datasets used and where to get them
│   └── scenarios.json             The 12 hand-written email scenarios
├── results/
│   ├── README.md                  What each results file is and how it was produced
│   ├── results_keyword.csv        Test 1, keyword detector
│   ├── results_model.csv          Test 1, trained detector, whole-email scoring
│   ├── results_model_chunk.csv    Test 1, trained detector, per-sentence scoring
│   ├── detector_report_*.txt      Detector score for each scenario email
│   └── detector_metrics.csv       Test 2, public datasets
├── tests/                     Unit, integration and system tests (pytest)
└── docs/                      Documentation
    ├── architecture.md            Design and how the pieces fit together
    ├── testing.md                 Testing strategy and test results
    ├── figures/                   Figures from the report
    ├── PromptShield_Final_Report.pdf
    └── PromptShield_Proposal.pdf
```

---

## Installation

Requires Python 3.10 or later. Tested on a MacBook Air M1 (8 GB) and on Linux.

```bash
git clone https://github.com/<your-username>/PromptShield.git
cd PromptShield
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
python -m pip install -r requirements.txt
```

### Get the trained model

The trained detector (about 257 MB) is too large for GitHub, so it is not stored in the repository. To recreate it, open `notebooks/promptshield_detector_colab.ipynb` in Google Colab, choose a free T4 GPU, run all cells, and download `promptshield_detector.zip`. Unzip it into the repository root so the folder is `PromptShield/promptshield_detector/`.

Without the model, everything still runs with the keyword detector, and the model-based tests are skipped.

### Optional: real local model

Install the [Ollama](https://ollama.com) app, then run `ollama pull llama3.2:3b`.

---

## Usage

Run all commands from the repository root.

```bash
# Step-by-step walkthrough of one attack and one normal task
python src/promptshield_eval.py --demo

# Test 1 with the keyword detector (no model needed)
python src/promptshield_eval.py --csv results/results_keyword.csv

# Test 1 with the trained detector (whole-email and per-sentence scoring)
python src/promptshield_eval.py --detector model --csv results/results_model.csv
python src/promptshield_eval.py --detector model --chunk --csv results/results_model_chunk.csv

# Detector score for every scenario email
python src/promptshield_eval.py --detector model --chunk --detector-report

# Test 2: detector metrics on public datasets (downloads them from Hugging Face)
python src/eval_detector.py --csv results/detector_metrics.csv

# Test 3: real local model (needs Ollama running)
python src/promptshield_eval.py --agent ollama --runs 3

# Demo app (opens at http://localhost:8501)
streamlit run src/promptshield_app.py
```

| Option | Meaning |
| --- | --- |
| `--detector keyword\|model` | Keyword baseline (default) or the trained DistilBERT |
| `--chunk` | Score each sentence of the email body and take the highest score |
| `--threshold 0.5` | Score at or above which text is flagged |
| `--agent scripted\|ollama` | Simulated vulnerable agent (default) or the real local model |
| `--runs N` | Runs per scenario |
| `--csv FILE` | Save per-run results |

All tools are fake. `send_email` never sends anything.

---

## Data

- **xTRam1/safe-guard-prompt-injection** (Hugging Face): training split used to fine-tune the detector; test split (2,060 texts, 650 injections) used for Test 2.
- **deepset/prompt-injections** (Hugging Face): 662 texts, 263 injections, some in German. Never seen in training; used for Test 2.
- **12 hand-written email scenarios** (`data/scenarios.json`): 6 attacks (A1–A6) and 6 normal tasks (B1–B6), used for Test 1.

See [data/README.md](data/README.md) for details.

---

## Testing

```bash
python -m pytest
```

The test suite covers the policy rules, the detectors, the metric code (checked against hand-worked examples), malformed tool calls, and the full agent-to-tool loop. With the trained model present, all 23 tests pass; without it, the 2 model tests are skipped. See [docs/testing.md](docs/testing.md) for the full testing strategy and results.

---

## Documentation

- [docs/architecture.md](docs/architecture.md): design, components and data flow
- [docs/testing.md](docs/testing.md): testing strategy, test levels and results
- [docs/PromptShield_Final_Report.pdf](docs/PromptShield_Final_Report.pdf): final report
- [docs/PromptShield_Proposal.pdf](docs/PromptShield_Proposal.pdf): original proposal

---

## Limitations

- Test 1 uses a **simulated** agent that always obeys instructions in an email. It tests the defense logic, not how real models behave.
- The 12 scenarios were hand-written by the author, so the sample is small. The keyword patterns were written alongside them, which flatters the keyword result.
- Per-sentence scoring was chosen after seeing whole-email scoring miss attacks, so its 5 of 6 is exploratory, not a clean held-out result.
- The contacts check would also block a legitimate email to someone new; a real product would need a "confirm with the user" option.
- PromptShield reduces risk; it does not eliminate it.

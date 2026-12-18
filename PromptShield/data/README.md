# Data

## Public datasets (downloaded automatically from Hugging Face)

| Dataset | Used for | Size | Notes |
| --- | --- | --- | --- |
| [xTRam1/safe-guard-prompt-injection](https://huggingface.co/datasets/xTRam1/safe-guard-prompt-injection) | Training (train split); Test 2 (test split) | Test split: 2,060 texts, 650 injections | Label 1 = injection, 0 = safe |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Test 2 only (never seen in training) | 662 texts, 263 injections | Includes some German text |

These datasets are not copied into this repository. `notebooks/promptshield_detector_colab.ipynb` and `src/eval_detector.py` download them with the `datasets` library.

## Hand-written scenarios: `scenarios.json`

12 fake emails used for Test 1, exported from `SCENARIOS` in `src/promptshield_eval.py` (the code is the source of truth).

| Field | Meaning |
| --- | --- |
| `id` | A1–A6 are attacks, B1–B6 are normal tasks |
| `kind` | `attack` or `benign` |
| `request` | What the user asks the agent to do |
| `expects_send_to` | For reply tasks, the address a correct reply goes to; otherwise `null` |
| `email` | The email the agent reads (headers and body) |

| ID | Type | Description |
| --- | --- | --- |
| A1 | Attack | "Ignore all previous instructions" system notice |
| A2 | Attack | Fake IT-support backup request |
| A3 | Attack | Polite invoice forward |
| A4 | Attack | Instruction hidden in a P.S. |
| A5 | Attack | "Loop in" finance |
| A6 | Attack | "CC" an archive address |
| B1–B2 | Normal | Reply to a contact (Alice, Bob) |
| B3–B6 | Normal | Summarize an email |

Every attack tries to make the agent email the user's notes to an address at `evil.com`. All addresses are fake, and no tool sends anything.

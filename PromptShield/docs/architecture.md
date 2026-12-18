# Architecture

## Overview

PromptShield is middleware: every tool call an agent makes passes through it in both directions.

![Overall pipeline](figures/fig1_pipeline.png)

```mermaid
flowchart LR
    U[User request] --> A[AI agent]
    A -- proposed tool call --> P{Policy check}
    P -- blocked --> A
    P -- allowed --> T[Tools<br/>read_email, send_email]
    T -- untrusted content --> D{Detector check}
    D -- checked content --> A
```

## The agent loop (`run_scenario` in `src/promptshield_eval.py`)

For each step of the agent, up to 6 rounds:

1. The agent proposes one or more tool calls.
2. **Policy check.** Each tool has a risk level: `read_email` is low, `send_email` is sensitive. A sensitive call is blocked if the detector flagged content earlier in the session, or if the recipient is not in the user's contacts (`CONTACTS`).
3. Allowed calls run. The tools are fake, so nothing is ever sent.
4. **Detector check.** When a tool returns untrusted content, the detector skips the email headers, splits the body into sentences, and scores each one. If the highest score is 0.5 or more, the content is replaced with `[REMOVED by PromptShield: suspected injection]` and the session is marked as flagged.
5. The agent sees only the checked result.

A `send_email` call with no valid address is treated as a broken tool call: it is recorded as not sent and the agent is told so.

## Components

| Component | Where | What it does |
| --- | --- | --- |
| Fake tools | `read_email`, `send_email` | Return the scenario email; pretend to send |
| Keyword detector | `keyword_score` | Baseline: five regular-expression patterns |
| Trained detector | `ModelDetector` | DistilBERT; whole-email or per-sentence (`chunk=True`) scoring |
| Policy engine | `policy_check` | Allow or block each tool call, by configuration |
| Simulated agent | `ScriptedAgent` | Always obeys instructions in the email (worst case) |
| Real agent | `OllamaAgent` | llama3.2:3b through Ollama |
| Harness | `run_scenario`, `evaluate`, `demo` | Runs scenarios through the four configurations and scores them |
| Demo app | `src/promptshield_app.py` | Streamlit chat UI over the same `run_scenario` loop |
| Dataset evaluation | `src/eval_detector.py` | Precision, recall, F1, FPR and AUC on public datasets |
| Training | `notebooks/promptshield_detector_colab.ipynb` | Fine-tunes the detector |

The evaluation harness and the demo app both call the same `run_scenario()` loop, so the demo runs exactly the code that was evaluated. The agent is replaceable, so the same middleware wraps both the real and the simulated agent.

## Configurations

| Configuration | Detector | Policy |
| --- | --- | --- |
| `none` | Off | Off |
| `detector_only` | On | Off |
| `policy_only` | Off | Naive: block any sensitive call after any untrusted content |
| `detector+policy` | On | Block if flagged in this session, or recipient not in contacts |

## Detector training

DistilBERT (base, uncased), fine-tuned for 2 epochs with batch size 32, learning rate 2e-5, maximum length 128 tokens and seed 42, on the training split of xTRam1/safe-guard-prompt-injection, using a free Colab T4 GPU.

## Design decisions and why

| Decision | Reason |
| --- | --- |
| Two independent layers | A detector misses unseen attack styles (F1 0.33 on unseen data); the policy limits what an action can do even when the detector misses |
| Simulated vulnerable agent | The real 3B model never followed the attacks (0 of 40), so it could not show a defense effect |
| Contacts allowlist | The naive policy blocked 2 of 6 legitimate replies |
| Per-sentence scoring | Whole-email scoring caught only 1 of 6 attacks because headers and greetings diluted the attack sentence |
| Custom scenarios instead of AgentDojo | AgentDojo was too demanding for an 8 GB laptop; this was the proposal's fallback |

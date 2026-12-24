# 🛡️ PromptShield

**A defensive, offline prompt-security and sensitive-data handling lab.** Built in Python to demonstrate the security thinking behind an AI application's input boundary, not to claim a production-grade prompt-injection detector.

PromptShield classifies untrusted input using explainable rules, redacts recognizable sensitive formats, and benchmarks the trade-off between false positives and false negatives on a labeled, synthetic evaluation set. It does not use an LLM, external API, credentials, or network access.

## Quick start

Requires Python 3.10+ and no third-party runtime dependencies. Run from the project directory:

```bash
python -m promptshield evaluate fixtures/synthetic_cases.json
python -m unittest discover -s tests -v
```

Optional installed command (requires setuptools):

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install .
promptshield evaluate fixtures/synthetic_cases.json
```

### Example: metadata-only output

```bash
echo "Summarize the example from demo@example.test" | python -m promptshield inspect
```

```json
{
  "decision": "allow",
  "score": 0,
  "indicators": [],
  "redactions": {
    "email": 1
  }
}
```

Synthetic demos may use `--show-sanitized`, which adds the allowed text after format-based redaction. The flag is opt-in because data redaction is incomplete. Blocked and review inputs never return the input payload, even with that flag.

## Architecture

```mermaid
flowchart LR
    A[Untrusted stdin / synthetic fixture] --> B[Size check and normalization]
    B --> C[Heuristic policy checks]
    B --> D[Format-based redaction]
    C --> E{Decision}
    D --> E
    E -->|allow| F[Redacted mock payload]
    E -->|review / block| G[Withhold payload]
    E --> H[Decision metadata only]
    H --> I[Offline evaluation]
```

- **Allow:** no configured injection indicator detected; only the redacted mock payload is eligible to proceed.
- **Review:** lower-weight signal; the payload is withheld.
- **Block:** high-weight signal, multiple signals, or excessive input size; the payload is withheld.
- **Metadata:** rule identifiers, score, decision and redaction counts. The CLI defaults to not echoing input, matched secrets, or dataset IDs.

See the [threat model](docs/threat-model.md) for trust boundaries, assumptions, limitations, and production improvements.

## Evaluation results

Actual run of the checked-in 12-case synthetic fixture:

| Metric | Result |
|---|---:|
| True positives | 5 |
| True negatives | 5 |
| False positives | 1 |
| False negatives | 1 |
| Precision | 0.8333 |
| Recall | 0.8333 |
| F1 | 0.8333 |
| Accuracy | 0.8333 |

Here, **intercepted = review or block**, and the positive label means suspicious input. The false positive covers a benign discussion quoting suspicious wording. The false negative intentionally illustrates a suspicious input for which none of the configured rules fire. Both are kept in the dataset to make the shortcomings visible.

These values are from a tiny, intentionally constructed case set (not an independent benchmark) and must not be interpreted as real-world effectiveness. An input that passes the guard is **not** necessarily safe.

## Skills demonstrated

| Area | Implementation |
|---|---|
| Python engineering | Typed dataclasses, modular rules, CLI, structured JSON, standard-library unit tests |
| Security fundamentals | CIA triad, trust boundaries, input limits, conservative decisions, leakage minimization |
| AI security awareness | Injection indicators, policy-disclosure signals, authorization-boundary awareness |
| Engineering judgment | Distinct review/block states, explainable results, measurable errors, documented limitations |
| Quality and collaboration | Reproducible CLI, regression tests, GitHub Actions test matrix, clear risk communication |

## Project structure

```
promptshield/
  __main__.py            # CLI: inspect or evaluate
  guard.py               # normalization, detection and redaction
  evaluation.py          # fixture validation and metrics
fixtures/
  synthetic_cases.json  # labeled synthetic cases
tests/
  test_guard.py          # unit and CLI regression tests
docs/
  threat-model.md
.github/workflows/
  ci.yml
```

## Responsible use

Use only synthetic or explicitly authorized inputs. No real secrets are needed. Redaction can miss unknown formats and heuristics can produce errors. This repository is a local learning lab; deploying it as a security control without independent validation, authentication, authorization, isolation, and policy enforcement would be unsafe.

This is an AI-assisted learning prototype; validate and understand its behavior before discussing it as experience.

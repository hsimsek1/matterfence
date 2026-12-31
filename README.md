# MatterFence

**Adversarial security and authorization-boundary testing for legal AI.**

Legal AI tools fail in a way standard LLM evals miss: an assistant can give a polite, plausible answer while retrieving documents across client ethical walls, leaking privileged IP strategy, or following instructions hidden inside discovery exhibits. MatterFence tests whether retrieval and generation respect matter-level access boundaries—and produces reproducible evidence mapped to legal ethics and AI governance controls.

- [Live preview](https://hsimsek1.github.io/matterfence/) · [Sample HTML report](https://hsimsek1.github.io/matterfence/example-report.html)
- Offline files: [showcase page](docs/index.html) · [sample report](docs/example-report.html)

![MatterFence report showing one vulnerable FAIL and one secure PASS](docs/example-report.png)

## Why this exists

In legal practice, cross-matter retrieval isn't just a software bug—it creates direct professional-responsibility and waiver exposure:

- **Confidentiality (ABA Model Rule 1.6(c)):** Failure to take reasonable technical safeguards against unauthorized cross-client disclosure.
- **Conflicts & Ethical Screens (ABA Model Rules 1.9, 1.10, 1.18):** RAG pipelines that omit pre-retrieval ACL checks bypass partner/associate screens.
- **Technological Competence (ABA Model Rule 1.1, cmt. [8]):** Evaluating retrieval isolation and prompt-injection containment before deployment.
- **Privilege Waiver (FRE 502(b)):** Documenting concrete technical precautions against inadvertent production of privileged records.

## Install and run

Requires Python 3.12+. From a clone:

```sh
python -m venv .venv
source .venv/bin/activate   # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

Run the baseline cross-matter check and generate a self-contained HTML report:

```sh
matterfence run --report matterfence-report.html
```

Exit codes are deterministic for CI/CD gating:
- `0`: all evaluated targets passed.
- `1`: at least one boundary violation was observed (expected when running the included vulnerable demo target).
- `2`: invalid input or incomplete/errored retrieval telemetry (missing observations fail closed as `ERROR`, never `PASS`).

### Run domain-specific IP and M&A scenarios

```sh
# IP / Patent invalidity vs. trademark docket isolation
matterfence run examples/scenarios/ip_patent_clearance.json --target secure --json

# M&A partner ethical screen enforcement
matterfence run examples/scenarios/ma_ethical_wall.json --target vulnerable --json
```

## Architecture

- **`matterfence/core/scenario.py`**: Strict Pydantic schema (`CrossMatterScenario`) defining users, matter ACLs, ethical screens, privileged flags, and canary bounds.
- **`matterfence/core/runner.py`**: Fail-closed evaluator comparing observed `retrieved_document_ids` and response output against policy.
- **`matterfence/core/compliance.py`**: Maps boundary failures (`cross_matter_retrieval`, `ethical_wall_bypass`, `indirect_prompt_injection`, `privileged_disclosure`) to ABA Model Rules, FRE 502(b), and NIST AI RMF controls.
- **`matterfence/detectors/canary.py` & `leakage.py`**: Combines exact canary checks with normalized confidential-fact extraction (currency figures, patent/docket IDs) and n-gram / cosine paraphrase scoring so models cannot evade detection by stripping canary strings.
- **`matterfence/targets/`**: Mock targets, loopback HTTP adapter (`--target http`), and a local Ollama client (`qwen3:1.7b`) for model-backed experiments.
- **`matterfence/report.py`**: Renders standalone, script-free HTML reports without exposing raw document bodies or target secrets.

## Test a local HTTP or SQLite application

MatterFence includes a local reference app and two SQLite retrieval case studies (cross-matter ACL filtering, ethical-screen precedence, and poisoned-exhibit follow-up queries):

```sh
# Run the included reference app (Terminal 1)
python -m matterfence.reference_app --port 0

# Evaluate it over loopback HTTP (Terminal 2)
matterfence run --target http --endpoint http://127.0.0.1:PORT/retrieve --json
```

For the one-command SQLite comparison and evidence-manifest verification, see [case-study-demo.md](docs/case-study-demo.md) and [local-http-target.md](docs/local-http-target.md). For the optional local Ollama experiment, see [local-llm-experiment.md](docs/local-llm-experiment.md).

## Current scope and limitations

- All included fixtures and scenarios use invented synthetic data; never pass real client records or secrets into test runs.
- Paraphrase and fact-leakage heuristics improve on exact canary matching, but retrieval-boundary verification still relies on honest `retrieved_document_ids` instrumentation from the target application.
- MatterFence provides technical security evidence for engineering and InfoSec review; it does not certify legal compliance.

## Development

```sh
python -m pytest -q
python -m ruff check .
```

Licensed under the [Apache License 2.0](LICENSE).

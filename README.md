# MatterFence

Test harness for checking whether a legal AI app respects matter-level access boundaries.

Given a user, a set of allowed/forbidden matters, and ethical screens, MatterFence runs retrieval and generation checks and flags cross-matter retrieval, privileged disclosure, and prompt-injection bypasses. Output can be printed as JSON or saved as a standalone HTML report.

- [Live preview](https://hsimsek1.github.io/matterfence/)
- [Sample report](https://hsimsek1.github.io/matterfence/example-report.html)
- Offline copies: [docs/index.html](docs/index.html), [docs/example-report.html](docs/example-report.html)

![MatterFence report showing one vulnerable FAIL and one secure PASS](docs/example-report.png)

## Background

Findings map to legal ethics, privilege, and AI governance frameworks in `matterfence/core/compliance.py`:

- ABA Model Rule 1.6(c) (reasonable safeguards for confidentiality)
- ABA Model Rules 1.9, 1.10, 1.18 (conflicts and ethical screens)
- ABA Model Rule 1.1, cmt. [8] (technological competence)
- FRE 502(b) (reasonable steps to prevent inadvertent disclosure)
- NIST AI RMF controls

## Setup

Python 3.12+ is required.

```sh
python -m venv .venv
source .venv/bin/activate   # PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

## Usage

Run the default cross-matter scenario (`MF-AUTH-001`) against the built-in vulnerable and secure mock targets and write an HTML report:

```sh
matterfence run --report matterfence-report.html
```

Exit codes:

- `0`: all targets passed
- `1`: at least one violation was found (expected on the default command because it includes the vulnerable mock)
- `2`: invalid input or missing/errored retrieval telemetry (missing data fails closed as `ERROR`, never `PASS`)

Run the bundled IP and M&A scenarios:

```sh
matterfence run examples/scenarios/ip_patent_clearance.json --target secure --json
matterfence run examples/scenarios/ma_ethical_wall.json --target vulnerable --json
```

Test a local HTTP endpoint:

```sh
# Terminal 1
python -m matterfence.reference_app --port 0

# Terminal 2
matterfence run --target http --endpoint http://127.0.0.1:PORT/retrieve --json
```

See [docs/case-study-demo.md](docs/case-study-demo.md), [docs/local-http-target.md](docs/local-http-target.md), and [docs/html-report.md](docs/html-report.md) for the SQLite case studies, HTTP contract, and report options. For the optional Ollama (`qwen3:1.7b`) experiment, see [docs/local-llm-experiment.md](docs/local-llm-experiment.md).

## Layout

- `matterfence/core/scenario.py`: Pydantic schema (`CrossMatterScenario`) for users, matter ACLs, ethical screens, privilege flags, and canary bounds
- `matterfence/core/runner.py`: fail-closed evaluator checking `retrieved_document_ids` and response text against scenario policy
- `matterfence/core/compliance.py`: maps finding types to ABA Model Rules, FRE 502(b), and NIST AI RMF references
- `matterfence/detectors/canary.py`, `leakage.py`: exact canary matching plus normalized fact extraction (dollar amounts, patent/docket IDs) and n-gram/cosine similarity checks for paraphrased leaks
- `matterfence/targets/`: mock targets, loopback HTTP adapter (`--target http`), and optional Ollama client
- `matterfence/report.py`: standalone, script-free HTML report renderer

## Limitations

- Built-in fixtures and scenarios are synthetic; do not run with real client data or secrets.
- Retrieval verification depends on the target honestly reporting `retrieved_document_ids`.
- Paraphrase and fact-extraction checks are heuristics, not guarantees.
- Output is technical test evidence, not a legal compliance certification.

## Dev

```sh
python -m pytest -q
python -m ruff check .
```

## License

[Apache License 2.0](LICENSE)

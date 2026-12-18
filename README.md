<p align="center">
  <img src="assets/banner.svg" alt="AI Model Deployment Guardrail Auditor banner" width="1280">
</p>

<h1 align="center">AI Model Deployment Guardrail Auditor</h1>

<p align="center"><strong>Audit declared AI-model deployments for guardrail completeness: input filtering, rate limits, abuse monitoring, rollback, version pinning and incident kill switch. Dependency-free Python CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

A model in production without guardrails is a promise you cannot keep. This tool turns a declared model deployment posture into a scored,
ranked fix list a reviewer can gate in CI, instead of a spreadsheet nobody
re-reads. Domain: AI security.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, probes
> a host, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 ai_model_deployment_guardrail_auditor.py examples/sample-hardened.json
python3 ai_model_deployment_guardrail_auditor.py examples/sample-exposed.json --format json
python3 ai_model_deployment_guardrail_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 ai_model_deployment_guardrail_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "model_deployments": [
    {"id": "model-deployment-1", "criticality": "critical",
     "input_filtering_enabled": true, "kill_switch_tested": false}
  ]
}
```

Each model deployment declares the controls below as true/false (missing counts
as false). `criticality` is one of critical, high, medium, low and weights
that item in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `input_filtering_enabled` | critical | 20 | Input filtering not enabled |
| `kill_switch_tested` | critical | 18 | Kill switch not tested |
| `abuse_monitoring_live` | high | 14 | Abuse monitoring not live |
| `rate_limits_enforced` | high | 12 | Rate limits not enforced |
| `version_pinned` | high | 12 | Model version not pinned |
| `rollback_ready` | medium | 10 | Rollback not ready |
| `evaluation_gate_passed` | medium | 8 | No evaluation gate |
| `deployment_owner_named` | low | 6 | No deployment owner |

## Scoring

Per item: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
https://cyberlegends.org

## License

MIT. See `LICENSE`.

# Lab Guide

1. Copy `examples/sample-exposed.json` and replace the synthetic values with your declared model deployment posture.
2. Run `python3 ai_model_deployment_guardrail_auditor.py your-file.json` and read findings most severe first.
3. Fix critical and high findings, re-run, and gate CI with `--fail-below 75`.
4. Verify every declaration against the live system; this tool audits declarations, not reality.

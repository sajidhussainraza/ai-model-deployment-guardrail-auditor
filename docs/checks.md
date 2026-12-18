# Checks

## Input filtering not enabled

Key `input_filtering_enabled`, severity critical, weight 20. Raw user input reaches the model unchecked. Fix: Filter prompt injection and abuse patterns at the edge.

## Kill switch not tested

Key `kill_switch_tested`, severity critical, weight 18. A misbehaving model needs an off switch that works. Fix: Test the deployment kill switch and time it.

## Abuse monitoring not live

Key `abuse_monitoring_live`, severity high, weight 14. Jailbreak campaigns run unseen without monitoring. Fix: Monitor refusal rates, topics and anomalous users.

## Rate limits not enforced

Key `rate_limits_enforced`, severity high, weight 12. Unlimited calls enable extraction and cost abuse. Fix: Enforce per-user and per-key rate limits.

## Model version not pinned

Key `version_pinned`, severity high, weight 12. Silent model swaps change behaviour overnight. Fix: Pin versions and gate upgrades on evaluation.

## Rollback not ready

Key `rollback_ready`, severity medium, weight 10. Bad deployments need a rehearsed way back. Fix: Keep prior version warm and drill rollback.

## No evaluation gate

Key `evaluation_gate_passed`, severity medium, weight 8. Unmeasured models ship on hope. Fix: Gate deployment on safety and quality evaluations.

## No deployment owner

Key `deployment_owner_named`, severity low, weight 6. Orphaned models outlive their risk reviews. Fix: Name an owner accountable for each deployment.

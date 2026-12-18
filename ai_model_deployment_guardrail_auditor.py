#!/usr/bin/env python3
# AI Model Deployment Guardrail Auditor: declared-data audit only. Never connects to a live system.
import argparse, csv, io, json, sys
from pathlib import Path

DESCRIPTION = 'Audit declared AI-model deployments for guardrail completeness: input filtering, rate limits, abuse monitoring, rollback, version pinning and incident kill switch. Dependency-free Python CLI.'
TITLE = 'AI Model Deployment Guardrail Auditor'
TOOL = 'ai-model-deployment-guardrail-auditor'
ITEMS_KEY = 'model_deployments'
ITEM_LABEL = 'model deployment'
# key, severity, weight, title, detail, fix. True means the control is in place.
CHECKS = [('input_filtering_enabled', 'critical', 20, 'Input filtering not enabled', 'Raw user input reaches the model unchecked.', 'Filter prompt injection and abuse patterns at the edge.'), ('kill_switch_tested', 'critical', 18, 'Kill switch not tested', 'A misbehaving model needs an off switch that works.', 'Test the deployment kill switch and time it.'), ('abuse_monitoring_live', 'high', 14, 'Abuse monitoring not live', 'Jailbreak campaigns run unseen without monitoring.', 'Monitor refusal rates, topics and anomalous users.'), ('rate_limits_enforced', 'high', 12, 'Rate limits not enforced', 'Unlimited calls enable extraction and cost abuse.', 'Enforce per-user and per-key rate limits.'), ('version_pinned', 'high', 12, 'Model version not pinned', 'Silent model swaps change behaviour overnight.', 'Pin versions and gate upgrades on evaluation.'), ('rollback_ready', 'medium', 10, 'Rollback not ready', 'Bad deployments need a rehearsed way back.', 'Keep prior version warm and drill rollback.'), ('evaluation_gate_passed', 'medium', 8, 'No evaluation gate', 'Unmeasured models ship on hope.', 'Gate deployment on safety and quality evaluations.'), ('deployment_owner_named', 'low', 6, 'No deployment owner', 'Orphaned models outlive their risk reviews.', 'Name an owner accountable for each deployment.')]
SEV_ORDER = {"critical":0,"high":1,"medium":2,"low":3}
CRITICALITY = {"critical":3.0,"high":2.0,"medium":1.5,"low":1.0}

def grade_for(s):
    return "A" if s>=90 else "B" if s>=75 else "C" if s>=60 else "D" if s>=40 else "F"

def audit(data):
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    org = data.get("organization", "Unnamed organization")
    if not isinstance(org, str) or not org.strip():
        raise ValueError("'organization' must be a non-empty string")
    items = data.get(ITEMS_KEY)
    if not isinstance(items, list) or not items:
        raise ValueError(f"'{ITEMS_KEY}' must be a non-empty list")
    findings, details, seen = [], [], set()
    weighted = weight_total = 0.0
    total_w = sum(c[2] for c in CHECKS)
    for i, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{ITEMS_KEY}[{i}] must be an object")
        iid = item.get("id")
        if not isinstance(iid, str) or not iid.strip():
            raise ValueError(f"{ITEMS_KEY}[{i}]: 'id' must be a non-empty string")
        if iid in seen:
            raise ValueError(f"duplicate id: {iid}")
        seen.add(iid)
        crit = item.get("criticality", "medium")
        if crit not in CRITICALITY:
            raise ValueError(f"{iid}: 'criticality' must be one of {sorted(CRITICALITY)}")
        earned = 0.0
        for key, sev, weight, title, detail, fix in CHECKS:
            v = item.get(key, False)
            if not isinstance(v, bool):
                raise ValueError(f"{iid}: '{key}' must be true or false")
            if v:
                earned += weight
            else:
                findings.append({"severity":sev,"subject":iid,"id":key,
                    "title":title,"detail":detail,"fix":fix})
        score = round(100.0*earned/total_w, 1) if total_w else 0.0
        w = CRITICALITY[crit]
        weighted += score*w; weight_total += w
        details.append({"id":iid,"score":score,"label":crit})
    score = round(weighted/weight_total,1) if weight_total else 0.0
    findings.sort(key=lambda f:(SEV_ORDER[f["severity"]],f["subject"],f["id"]))
    verdict = ("HARDENED" if score>=90 else "SUPERVISED" if score>=75 else
               "EXPOSED" if score>=60 else "UNGUARDED" if score>=40 else "CRITICAL")
    return {"tool":TOOL,"version":"1.0.0","title":TITLE,"organization":org,
            "score":score,"grade":grade_for(score),"verdict":verdict,
            "item_count":len(items),"details":details,"findings":findings}

def render_text(r):
    lines=[r["title"],"="*len(r["title"]),f'Organization: {r["organization"]}',
      f'Score: {r["score"]:.1f}/100  Grade: {r["grade"]}  Verdict: {r["verdict"]}',
      f'Items assessed: {r["item_count"]}  Findings: {len(r["findings"])}',""]
    lines.append("Item scores:")
    for d in r["details"]:
        lines.append(f'  - {d["id"]}: {d["score"]:.1f}/100 ({d["label"]})')
    lines.append("")
    if not r["findings"]:
        lines.append("No findings. Declared posture passes every check in this tool.")
    else:
        lines.append("Findings (most severe first):")
        for f in r["findings"]:
            lines.append(f'[{f["severity"].upper()}] {f["subject"]}: {f["title"]}')
            lines.append(f'  {f["detail"]}'); lines.append(f'  Fix: {f["fix"]}')
    lines += ["","Note: declared-data audit only. Verify declarations against the live system before acting."]
    return "\n".join(lines)+"\n"

def render_csv(r):
    out=io.StringIO(); w=csv.writer(out)
    w.writerow(["severity","subject","finding_id","title","detail","fix","score","grade","verdict"])
    if not r["findings"]:
        w.writerow(["pass","","","No findings","","",r["score"],r["grade"],r["verdict"]])
    for f in r["findings"]:
        w.writerow([f["severity"],f["subject"],f["id"],f["title"],f["detail"],f["fix"],r["score"],r["grade"],r["verdict"]])
    return out.getvalue()

def render(r, fmt):
    if fmt=="json": return json.dumps(r, indent=2)+"\n"
    if fmt=="csv": return render_csv(r)
    return render_text(r)

def main(argv=None):
    ap=argparse.ArgumentParser(description=DESCRIPTION)
    ap.add_argument("input", help="Path to declared JSON input")
    ap.add_argument("--format", choices=["text","json","csv"], default="text")
    ap.add_argument("--output", help="Write report to this file instead of stdout")
    ap.add_argument("--fail-below", type=float, default=None, metavar="SCORE",
                    help="Exit 1 if score is below SCORE (CI gate)")
    args=ap.parse_args(argv)
    if args.fail_below is not None and not (0 <= args.fail_below <= 100):
        print("error: --fail-below must be between 0 and 100", file=sys.stderr); return 2
    try:
        data=json.loads(Path(args.input).read_text(encoding="utf-8"))
        report=audit(data)
    except FileNotFoundError:
        print(f"error: input file not found: {args.input}", file=sys.stderr); return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr); return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    text=render(report, args.format)
    if args.output:
        try: Path(args.output).write_text(text, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write output: {e}", file=sys.stderr); return 2
    else:
        sys.stdout.write(text)
    if args.fail_below is not None and report["score"] < args.fail_below:
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())

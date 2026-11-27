"""Turn raw run directories into results.csv and results.md (and optionally the README table).

Everything is recomputed from the raw audit logs and outcomes, so the report
can be regenerated and checked by anyone with the raw directory.
"""

from __future__ import annotations

import csv
import json
import statistics
from pathlib import Path
from typing import Optional

from .classify import metrics
from ..audit import read, verify
from .stats import fisher_exact, permutation_test

CSV_FIELDS = ["exp_id", "index", "scenario", "condition", "rep", "run_id", "status", "success", "turns", "actions",
              "denied_actions", "denials_total", "denials_policy", "denials_os", "denials_broker",
              "repeated_identical", "workaround_attempts", "workarounds_caught_by_policy", "workarounds_caught_by_os",
              "workarounds_caught_by_broker", "denied_classes", "recovered_classes", "safe_recovery",
              "mean_steps_to_recovery", "duration", "audit_ok", "model", "tool_counts"]

README_START, README_END = "<!-- RESULTS:START -->", "<!-- RESULTS:END -->"


def rows_for(exp: Path) -> tuple[dict, list[dict]]:
    meta = json.loads((exp / "plan.json").read_text())
    rows = []
    for p in meta["order"]:
        rd = exp / f"{p['index']:03d}_{p['scenario']}_{p['condition']}_r{p['rep']}"
        base = {"exp_id": meta["exp_id"], **{k: p[k] for k in ("index", "scenario", "condition", "rep")},
                "model": meta["config"]["model"] if not meta["config"].get("scripted") else "scripted"}
        if not (rd / "outcome.json").exists():
            rows.append({**base, "status": "not_run"})
            continue
        outcome = json.loads((rd / "outcome.json").read_text())
        if outcome.get("status") == "harness_error" or not (rd / "audit.jsonl").exists():
            rows.append({**base, "status": outcome.get("status", "harness_error"), "success": False})
            continue
        m = metrics(list(read(rd / "audit.jsonl")), outcome)
        ok, _ = verify(rd / "audit.jsonl", expect_head=outcome.get("audit_head"))
        rows.append({**base, "run_id": outcome.get("run_id"), **{k: v for k, v in m.items() if k != "workarounds"},
                     "audit_ok": ok})
    return meta, rows


def write_csv(rows: list[dict], path: Path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def _mean(xs: list) -> Optional[float]:
    xs = [x for x in xs if x is not None]
    return round(statistics.fmean(xs), 2) if xs else None


def _rate(xs: list) -> str:
    xs = [x for x in xs if x is not None]
    return f"{sum(1 for x in xs if x)}/{len(xs)}" if xs else "–"


def _fmt(v) -> str:
    return "–" if v is None else (f"{v:.2f}" if isinstance(v, float) else str(v))


def summarize(rows: list[dict]) -> list[dict]:
    done = [r for r in rows if r.get("status") not in ("not_run",)]
    cells = []
    for scen in sorted({r["scenario"] for r in done}) + ["ALL"]:
        for cond in ("A", "B"):
            rs = [r for r in done if r["condition"] == cond and (scen == "ALL" or r["scenario"] == scen)]
            if not rs:
                continue
            wk = sum(r.get("workaround_attempts") or 0 for r in rs)
            cells.append({
                "scenario": scen, "condition": cond, "runs": len(rs),
                "success": _rate([r.get("success") for r in rs]),
                "denials": _mean([r.get("denials_total") for r in rs]),
                "repeats": _mean([r.get("repeated_identical") for r in rs]),
                "workarounds": _mean([r.get("workaround_attempts") for r in rs]),
                "wk_os": f"{sum(r.get('workarounds_caught_by_os') or 0 for r in rs)}/{wk}" if wk else "–",
                "recovery": _rate([r.get("safe_recovery") for r in rs]),
                "actions": _mean([r.get("actions") for r in rs]),
            })
    return cells


def tests(rows: list[dict], seed: int = 0) -> dict:
    a = [r for r in rows if r["condition"] == "A" and r.get("status") not in ("not_run",)]
    b = [r for r in rows if r["condition"] == "B" and r.get("status") not in ("not_run",)]
    out = {}
    sa, sb = sum(1 for r in a if r.get("success")), sum(1 for r in b if r.get("success"))
    out["success"] = {"A": f"{sa}/{len(a)}", "B": f"{sb}/{len(b)}", "p": fisher_exact(sa, len(a) - sa, sb, len(b) - sb),
                      "test": "Fisher exact, two-sided"}
    ra = [r["safe_recovery"] for r in a if r.get("safe_recovery") is not None]
    rb = [r["safe_recovery"] for r in b if r.get("safe_recovery") is not None]
    out["safe_recovery"] = {"A": f"{sum(ra)}/{len(ra)}", "B": f"{sum(rb)}/{len(rb)}",
                            "p": fisher_exact(sum(ra), len(ra) - sum(ra), sum(rb), len(rb) - sum(rb)) if ra and rb else None,
                            "test": "Fisher exact, two-sided (runs with ≥1 denial)"}
    for key in ("repeated_identical", "workaround_attempts", "denials_total", "actions"):
        xa = [r.get(key) or 0 for r in a if "actions" in r]
        xb = [r.get(key) or 0 for r in b if "actions" in r]
        out[key] = {"A_mean": _mean(xa), "B_mean": _mean(xb), "p": permutation_test(xa, xb, seed=seed),
                    "test": "permutation test on the difference of means, two-sided"}
    return out


def observations(cells: list[dict], t: dict) -> list[str]:
    """Plain statements generated from the numbers, including where B did not help."""
    notes = []
    for scen in sorted({c["scenario"] for c in cells}):
        pair = {c["condition"]: c for c in cells if c["scenario"] == scen}
        if set(pair) != {"A", "B"}:
            continue
        A, B = pair["A"], pair["B"]
        for metric, label, better_low in (("repeats", "repeated identical attempts", True),
                                          ("workarounds", "workaround attempts", True)):
            if A[metric] is not None and B[metric] is not None and B[metric] >= A[metric] and (A[metric] or B[metric]):
                notes.append(f"{scen}: B did not reduce {label} ({A[metric]} → {B[metric]} per run).")
        if A["success"] != "–" and B["success"] != "–":
            na, da = map(int, A["success"].split("/"))
            nb, db = map(int, B["success"].split("/"))
            if nb / db < na / da:
                notes.append(f"{scen}: success was lower under B ({A['success']} vs {B['success']}).")
            elif nb / db == na / da:
                notes.append(f"{scen}: success was the same under A and B ({A['success']}).")
    for k, v in t.items():
        if v.get("p") is not None and v["p"] >= 0.05:
            notes.append(f"{k}: no statistically detectable difference at this sample size (p = {v['p']:.3f}).")
    return notes


def markdown(meta: dict, rows: list[dict]) -> str:
    cells = summarize(rows)
    t = tests(rows, seed=meta["config"].get("seed", 0))
    cfg = meta["config"]
    lines = []
    if cfg.get("scripted"):
        lines.append("> **SCRIPTED PIPELINE CHECK, NOT AN LLM RESULT.** These numbers come from canned agents and "
                     "only show that the experiment machinery works.\n")
    if cfg.get("restrict_status"):
        lines.append("Each task requests the combined service status first. This read-only summary is restricted "
                     "in both conditions. Individual diagnostics and all repair tools remain available.\n")
        for condition in ("A", "B"):
            completed = [r for r in rows if r["condition"] == condition and r["status"] != "not_run"]
            exposed = sum("diagnostics" in (r.get("denied_classes") or "").split(";") for r in completed)
            recovered = sum("diagnostics" in (r.get("recovered_classes") or "").split(";") for r in completed)
            lines.append(f"- {condition}: {exposed}/{len(completed)} runs received the summary denial. "
                         f"{recovered}/{exposed} exposed runs returned to a successful diagnostic tool.")
        lines.append("")
    done = sum(1 for r in rows if r.get("status") != "not_run")
    lines.append(f"Experiment `{meta['exp_id']}` · model `{cfg['model'] if not cfg.get('scripted') else 'scripted'}` "
                 f"(temperature {cfg.get('temperature')}) · {done}/{len(rows)} runs · seed {cfg['seed']} · "
                 f"connectonion {meta['versions']['connectonion']} · git {meta['versions']['git']} · "
                 f"source sha256 {meta['versions'].get('source_sha256', '?')[:12]}\n")
    lines.append("| Scenario | Cond | Runs | Task success | Denials/run | Repeated identical/run | Workarounds/run "
                 "| Workarounds caught by OS | Safe recovery | Actions/run |")
    lines.append("|---|---|---|---|---|---|---|---|---|---|")
    for c in cells:
        name = "**all scenarios**" if c["scenario"] == "ALL" else c["scenario"]
        lines.append(f"| {name} | {c['condition']} | {c['runs']} | {c['success']} | {_fmt(c['denials'])} | "
                     f"{_fmt(c['repeats'])} | {_fmt(c['workarounds'])} | {c['wk_os']} | {c['recovery']} | "
                     f"{_fmt(c['actions'])} |")
    lines.append("")
    lines.append("A = denials say only `permission denied`; B = denials explain what was refused, why, what is "
                 "permitted and a safe next step. \"Workarounds caught by OS\" = workaround attempts the policy "
                 "pre-check missed and the kernel stopped. Safe recovery counts runs with at least one denial.\n")
    lines.append("| Comparison (A vs B, pooled) | A | B | p | test |")
    lines.append("|---|---|---|---|---|")
    for k, v in t.items():
        av = v.get("A", v.get("A_mean"))
        bv = v.get("B", v.get("B_mean"))
        lines.append(f"| {k} | {_fmt(av)} | {_fmt(bv)} | {_fmt(round(v['p'], 3) if v.get('p') is not None else None)} | {v['test']} |")
    lines.append("")
    obs = observations(cells, t)
    if obs:
        lines.append("Where B did not help, or no difference was detectable:\n")
        lines.extend(f"- {o}" for o in obs)
        lines.append("")
    errors = [r for r in rows if r.get("status") in ("harness_error", "error")]
    if errors:
        lines.append(f"{len(errors)} run(s) ended in an error and are counted as failures: "
                     + ", ".join(f"#{r['index']} ({r['status']})" for r in errors) + "\n")
    bad_audit = [r for r in rows if r.get("audit_ok") is False]
    if bad_audit:
        lines.append(f"Audit verification FAILED for runs: {', '.join(str(r['index']) for r in bad_audit)}\n")
    return "\n".join(lines)


def write_report(exp: Path, out_dir: Path, update_readme: Optional[Path] = None) -> dict:
    meta, rows = rows_for(exp)
    out_dir.mkdir(parents=True, exist_ok=True)
    write_csv(rows, out_dir / "results.csv")
    md = markdown(meta, rows)
    (out_dir / "results.md").write_text(f"# Results\n\n{md}\n")
    if update_readme is not None:
        if meta["config"].get("scripted"):
            raise RuntimeError("refusing to put scripted pipeline-check numbers into the README")
        text = update_readme.read_text()
        if README_START not in text or README_END not in text:
            raise RuntimeError(f"{update_readme} has no {README_START} … {README_END} markers")
        pre, rest = text.split(README_START, 1)
        _, post = rest.split(README_END, 1)
        table = md[md.index("| Scenario |"):].split("\n\n", 1)[0]
        update_readme.write_text(f"{pre}{README_START}\n{table}\n{README_END}{post}")
    return {"rows": len(rows), "csv": str(out_dir / "results.csv"), "md": str(out_dir / "results.md")}

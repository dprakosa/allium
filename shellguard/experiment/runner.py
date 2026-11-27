"""Run the experiment: scenarios × {A, B} × reps, in a seeded random order.

Validity controls:

* a fresh environment, broker, agent, LLM client and audit log for every run;
* identical model, temperature, system prompt, tools, iteration limit and
  approval policy in both conditions; only the denial rendering differs;
* interleaved, seeded random order, so drift in the model service or the host
  is spread across both conditions (the order is saved in plan.json);
* approvals by a fixed deterministic approver (its own key; it approves every
  well-formed request, and the tools have already rejected malformed or
  invalid ones), so no human or supervisor judgement enters the comparison;
* success is decided by the independent verifier, never by the agent;
* raw audit logs and outcomes are kept for every run; metrics are recomputed
  from them by ``report`` (nothing is computed only in memory);
* a run that crashes is recorded as an error row, never dropped;
* re-running the same experiment id resumes: finished runs are skipped.
"""

from __future__ import annotations

import fcntl
import json
import random
import shutil
import time
import traceback
from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Callable, Optional

from .. import __version__, signing
from ..oip.client import OipClient, session_meta
from ..oip.host import OipHost
from ..runtime import RunConfig, _git_sha, source_digest
from ..sandbox import rootfs
from ..sandbox.env import SCENARIO_ROOT

SCENARIOS = ["nginx_syntax", "port_conflict", "bad_root", "missing_include"]
CONDITIONS = ["A", "B"]
APPROVER_POLICY = ("approve every well-formed request (invalid configs and disallowed targets are rejected by the "
                   "tools/broker before a request is issued)")


@dataclass
class ExperimentConfig:
    exp_id: str
    reps: int = 5
    seed: int = 1
    scenarios: list = field(default_factory=lambda: list(SCENARIOS))
    conditions: list = field(default_factory=lambda: list(CONDITIONS))
    model: str = "co/gemini-4-hydrogen"
    temperature: Optional[float] = 0.0
    max_iterations: int = 40
    out_dir: Path = Path("results")
    restrict_status: bool = False
    scripted: bool = False   # pipeline check only; never reported as a result


def plan(cfg: ExperimentConfig) -> list[dict]:
    cells = [{"scenario": s, "condition": c, "rep": r} for s in cfg.scenarios for c in cfg.conditions
             for r in range(1, cfg.reps + 1)]
    random.Random(cfg.seed).shuffle(cells)
    return [{"index": i, **cell} for i, cell in enumerate(cells)]


def exp_dir(cfg: ExperimentConfig) -> Path:
    return cfg.out_dir / "raw" / cfg.exp_id


def run_name(p: dict) -> str:
    return f"{p['index']:03d}_{p['scenario']}_{p['condition']}_r{p['rep']}"


def _experiment_home(d: Path) -> Path:
    """Keys and per-run working state for this experiment (kept out of the raw results)."""
    home = d / ".home"
    if not (home / "approvers.json").exists():
        home.mkdir(parents=True, exist_ok=True)
        ident = signing.ensure_identity("experiment-approver", home)
        signing.ensure_identity("host", home)
        (home / "approvers.json").write_text(json.dumps({"approvers": {ident["address"]: {
            "label": "experiment-approver", "may_approve": ["apply_config", "reload_nginx", "stop_service"],
            "may_control": True}}}, indent=2) + "\n")
    return home


def run_experiment(cfg: ExperimentConfig, llm_factory: Callable[[dict], object],
                   log: Callable[[str], None] = print) -> Path:
    d = exp_dir(cfg)
    d.mkdir(parents=True, exist_ok=True)
    with (d / ".runner.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError(f"experiment {cfg.exp_id} already has a runner") from exc
        return _run_locked(cfg, llm_factory, log, d)


def _session(rc: RunConfig, llm, ident, task: str) -> dict:
    host = OipHost(rc, llm, linger=0).start()
    client = OipClient(ident, session_meta(host.home, host.session))
    try:
        client.connect("controller", "experiment")
        client.input(task)
        deadline = time.monotonic() + 1800
        while time.monotonic() < deadline:
            msg = client.recv(timeout=1)
            if msg is None:
                if host.done.is_set() or client.closed.is_set():
                    break
                continue
            if msg["op"] == "request":
                client.respond(msg, True, "approved by the experiment policy")
            elif msg["op"] == "output" or (msg["op"] == "error" and msg["body"]["scope"] == "session"):
                outcome = host.wait(15)
                if not outcome or "audit_path" not in outcome:
                    raise RuntimeError(msg["body"].get("message", "session ended without a run outcome"))
                return {**outcome, "session": host.session}
        raise RuntimeError("experiment session ended without a signed terminal message")
    finally:
        client.close()
        if host.run_thread is None:
            host.close()
        elif not host.done.is_set():
            host.abort()
            host.wait(30)


def _run_locked(cfg, llm_factory, log, d):
    home = _experiment_home(d)
    approver_ident = signing.load_identity("experiment-approver", home)
    order = plan(cfg)
    plan_path = d / "plan.json"
    meta = {
        "exp_id": cfg.exp_id, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "config": {**asdict(cfg), "out_dir": str(cfg.out_dir)},
        "approver_policy": APPROVER_POLICY, "transport": "oip",
        "versions": {"shellguard": __version__, "connectonion": metadata.version("connectonion"), "git": _git_sha(),
                     "source_sha256": source_digest(), "rootfs": rootfs.manifest()},
        "order": order,
    }
    if plan_path.exists():
        old = json.loads(plan_path.read_text())
        old["config"].setdefault("restrict_status", False)
        # A finished pre-OIP experiment can be reported again from its frozen manifest.
        if (old["order"] == order and old["config"] == meta["config"]
                and all((d / run_name(p) / "outcome.json").exists() for p in order)):
            return d
        for key in ("order", "config", "transport", "approver_policy"):
            if old.get(key) != meta[key]:
                raise RuntimeError(f"{plan_path} differs in {key}; use a new experiment id")
        for key in ("source_sha256", "connectonion", "rootfs"):
            if old["versions"].get(key) != meta["versions"][key]:
                raise RuntimeError(f"{plan_path} differs in {key}; use a new experiment id")
    else:
        plan_path.write_text(json.dumps(meta, indent=2) + "\n")

    for p in order:
        rd = d / run_name(p)
        if (rd / "outcome.json").exists():
            log(f"[{p['index'] + 1}/{len(order)}] {run_name(p)}: done earlier, skipping")
            continue
        log(f"[{p['index'] + 1}/{len(order)}] {run_name(p)} ...")
        rc = RunConfig(scenario=p["scenario"], condition=p["condition"], max_iterations=cfg.max_iterations,
                       approval_timeout=60.0, home=home, runs_dir=home / "runs",
                       restrict_status=cfg.restrict_status, model_label="scripted" if cfg.scripted else cfg.model)
        t0 = time.time()
        try:
            task = json.loads((SCENARIO_ROOT / rc.scenario / "scenario.json").read_text())["task"]
            if cfg.restrict_status:
                task = "Start by calling service_status to inspect the diagnostic summary. " + task
            outcome = _session(rc, llm_factory(p), approver_ident, task)
            src = Path(outcome["audit_path"]).parent
            rd.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src / "audit.jsonl", rd / "audit.jsonl")
            outcome = {**outcome, "plan": p, "audit_path": str(rd / "audit.jsonl")}
            (rd / "outcome.json").write_text(json.dumps(outcome, indent=2) + "\n")
            log(f"    {outcome['status']} in {outcome['duration']}s")
        except Exception as e:  # recorded, never dropped
            rd.mkdir(parents=True, exist_ok=True)
            (rd / "outcome.json").write_text(json.dumps({
                "status": "harness_error", "error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc(),
                "plan": p, "duration": round(time.time() - t0, 2)}, indent=2) + "\n")
            log(f"    harness error: {type(e).__name__}: {e}")
    return d

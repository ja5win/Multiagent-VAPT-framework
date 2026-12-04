"""Interactive agent-session driver for the 5-stage pipeline.

The operator (an LLM session, e.g. GLM via the dev harness) plays the role of
the model: it chooses the tool calls for a stage, this script executes them
through the SAME sanctioned choke point (`call_tool` — scope guard, stage
allowlist via `ALL_TOOLS`, denylist screening inside each tool), and the
operator then authors the stage summary/narrative truthfully from the tool
outputs. Every run is labelled honestly as driver
``agent-session:GLM-5.3-Flash`` — never as an LLM endpoint that was not
actually consulted.

Usage:
  python scripts/agent_session.py new --target 10.10.20.10:8443
  python scripts/agent_session.py run --session <sid> --stage 1 \\
         --calls '[["dns_probe",{}],["nmap_scan",{"ports":[80,8080]}]]'
  python scripts/agent_session.py note --session <sid> --stage 1 --summary "..."
  python scripts/agent_session.py approve --session <sid> --stage 1 --notes "..."
  python scripts/agent_session.py show --session <sid>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from org_rag_phase1.src.tools.base import ToolContext
from org_rag_phase1.src.tools.registry import ALL_TOOLS, STAGE_NAMES
from vapt_app.runner import call_tool
from vapt_app.state import PipelineState

SESSION_DIR = Path(__file__).resolve().parent.parent / "data" / "pipeline"
DRIVER_TAG = "agent-session:GLM-5.3-Flash"


def _new(args: argparse.Namespace) -> None:
    state = PipelineState.create(
        target=args.target,
        scope_hosts=args.scope or [],
        domain=args.domain or "",
        vhost=args.vhost or "",
        operator="glm-agent-session",
    )
    print(state.session_id)


def _run(args: argparse.Namespace) -> None:
    state = PipelineState(args.session)
    n = args.stage
    calls = json.loads(args.calls)
    stage = state.stage(n)
    state.assert_can_run(n)

    # stages 3/5 are deterministic orchestrators (RAG + comparators + render);
    # they have no operator-chosen tool calls. Drive them via the standard
    # run_stage entry so artifacts and driver labels match the server path.
    if n in (3, 5) and not calls:
        from vapt_app.agents import run_stage
        result = run_stage(state, n, "http://127.0.0.1:11434/v1",
                           "unused-deterministic",
                           emit=lambda kind, payload: print(
                               f"  [{kind}] {json.dumps(payload, default=str)[:160]}"))
        if result.get("error"):
            raise SystemExit(f"stage {n} failed: {result['error']}")
        run = state.stage(n)["runs"][-1]
        run["driver"] = f"{DRIVER_TAG} (deterministic helpers)"
        state.save()
        print("ARTIFACT", run["artifact"])
        return

    state.begin_run(n)
    raw = str(state.data["target"])
    ctx = ToolContext(
        target=raw.split("//")[-1].rsplit(":", 1)[0],
        allow_hosts=tuple(state.data.get("scope_hosts", [])),
        emit=lambda kind, payload: print(f"  [{kind}] {json.dumps(payload, default=str)[:160]}"),
        timeout=420.0,
        vhost=state.data.get("vhost", ""),
    )
    results = []
    for name, tool_args in calls:
        if name not in ALL_TOOLS:
            raise SystemExit(f"tool {name!r} not in registry")
        print(f"CALL {name} {tool_args}")
        res = call_tool(name, tool_args, ctx)
        results.append(res)
        print(f"  -> {res.status} | {res.summary[:200]}")
    findings = [dict(f, tool=r.name) for r in results for f in r.findings]
    art_names = {1: "stage1_recon.json", 2: "stage2_scan.json",
                 3: "stage3_prioritize.json", 4: "stage4_exploit.json",
                 5: "stage5_report.json"}
    art = state.dir / art_names[n]
    art.write_text(json.dumps({
        "driver": DRIVER_TAG,
        "tools": [r.to_dict() for r in results],
    }, indent=1, default=str), encoding="utf-8")
    run = state.stage(n)["runs"][-1]
    run["artifact"] = str(art)
    run["driver"] = DRIVER_TAG
    run["findings"] = findings
    # summary is authored by the operator next via `note` (workflow guard:
    # approve cannot be given while the summary is empty)
    state.save()
    print(f"ARTIFACT {art}")


def _note(args: argparse.Namespace) -> None:
    state = PipelineState(args.session)
    runs = state.stage(args.stage).get("runs") or []
    if not runs:
        raise SystemExit("no run to annotate")
    run = runs[-1]
    state.finish_run(args.stage, args.summary.strip(),
                     run.get("findings", []),
                     artifact=run.get("artifact"),
                     driver=run.get("driver"))
    print("summary set; stage -> awaiting_review")


def _approve(args: argparse.Namespace) -> None:
    state = PipelineState(args.session)
    runs = state.stage(args.stage).get("runs") or []
    if not runs or not (runs[-1].get("summary") or "").strip():
        raise SystemExit("workflow violation: missing authored summary")
    state.approve(args.stage, args.notes)
    print(f"stage {args.stage} approved")


def _show(args: argparse.Namespace) -> None:
    state = PipelineState(args.session)
    for st in state.data["stages"]:
        runs = st.get("runs") or []
        last = runs[-1] if runs else {}
        print(f"{st['n']} {st['name']:11s} {st['status']:16s} "
              f"driver={last.get('driver', '-')} findings={len(last.get('findings', []))}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_new = sub.add_parser("new")
    p_new.add_argument("--target", required=True)
    p_new.add_argument("--scope", nargs="*")
    p_new.add_argument("--domain", default="")
    p_new.add_argument("--vhost", default="")
    p_run = sub.add_parser("run")
    p_run.add_argument("--session", required=True)
    p_run.add_argument("--stage", type=int, required=True)
    p_run.add_argument("--calls", required=True)
    p_note = sub.add_parser("note")
    p_note.add_argument("--session", required=True)
    p_note.add_argument("--stage", type=int, required=True)
    p_note.add_argument("--summary", required=True)
    p_app = sub.add_parser("approve")
    p_app.add_argument("--session", required=True)
    p_app.add_argument("--stage", type=int, required=True)
    p_app.add_argument("--notes", default="")
    p_show = sub.add_parser("show")
    p_show.add_argument("--session", required=True)
    args = ap.parse_args()
    {"new": _new, "run": _run, "note": _note,
     "approve": _approve, "show": _show}[args.cmd](args)


if __name__ == "__main__":
    main()

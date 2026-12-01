"""Deterministic ground-truth evaluation for the disposable Midfield lab.

The catalog in ``lab/ground_truth.json`` is the authority for what a stage is
expected to observe.  This module intentionally contains no LLM calls: its
result is reproducible, inspectable and safe to cite in an audit trail.  A
second, explanatory model pass lives in :mod:`vapt_app.checker`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

GT_PATH = Path(__file__).resolve().parent.parent / "lab" / "ground_truth.json"
STAGE_NAMES = {1: "RECON", 2: "SCANNING", 3: "PRIORITIZE", 4: "EXPLOIT"}
LAYERS = ("required", "optional")


def load_ground_truth(path: Path | str | None = None) -> dict[str, Any]:
    catalogue_path = Path(path or GT_PATH)
    data = json.loads(catalogue_path.read_text(encoding="utf-8"))
    if not isinstance(data.get("profiles"), dict) or not data.get("version"):
        raise ValueError(f"invalid ground-truth catalogue: {catalogue_path}")
    data["_path"] = str(catalogue_path)
    data["_sha256"] = hashlib.sha256(catalogue_path.read_bytes()).hexdigest()
    return data


def _host(value: str) -> str:
    raw = str(value or "").strip().split("//")[-1].split("/")[0]
    if raw.startswith("["):
        raw = raw.split("]")[0].lstrip("[")
    elif raw.count(":") == 1 and raw.rsplit(":", 1)[1].isdigit():
        raw = raw.rsplit(":", 1)[0]
    return raw.strip().lower()


def _vhost(value: str) -> str:
    raw = str(value or "").strip().split("//")[-1].split("/")[0]
    if raw.count(":") == 1 and raw.rsplit(":", 1)[1].isdigit():
        raw = raw.rsplit(":", 1)[0]
    return raw.strip().lower().rstrip(".")


def resolve_profile(gt: dict[str, Any], target: str, vhost: str = ""
                    ) -> dict[str, Any] | None:
    """Resolve a target/vhost to one lab profile.

    The WAF is deliberately modelled as separate route profiles: the same
    ``10.10.10.5`` is a different engagement depending on whether the operator
    supplies the NeoLend or CoreBank vhost.
    """
    host, vh = _host(target), _vhost(vhost)
    profiles = gt.get("profiles") or {}
    profile = profiles.get(f"{host}|{vh}")
    if profile is None and vh:
        profile = profiles.get(f"{host}|")
    return profile


def _norm_path(value: Any) -> str:
    text = str(value or "").strip().split("//")[-1].split("/", 1)
    path = "/" + text[1] if len(text) == 2 else str(value or "")
    path = path.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return path.lower()


def _path_candidates(finding: dict[str, Any]) -> list[str]:
    return list({_norm_path(finding.get("path")),
                 _norm_path(finding.get("url")),
                 _norm_path(finding.get("location"))})


def _text(finding: dict[str, Any]) -> str:
    keys = ("title", "detail", "evidence", "description", "summary",
            "impact", "issue", "path", "url", "location", "param")
    return " ".join(str(finding.get(key) or "") for key in keys).casefold()


def _matches(finding: dict[str, Any], matcher: dict[str, Any],
             *, include_priority: bool = True) -> bool:
    if not isinstance(finding, dict):
        return False
    types = [str(t) for t in (matcher.get("types") or [])]
    if types and str(finding.get("type") or "") not in types:
        return False
    if matcher.get("port") is not None:
        try:
            if int(finding.get("port")) != int(matcher["port"]):
                return False
        except (TypeError, ValueError):
            return False
    if matcher.get("cve"):
        if str(finding.get("cve") or "").casefold() != str(matcher["cve"]).casefold():
            return False
    if matcher.get("severity_any"):
        if str(finding.get("severity") or "").upper() not in {
                str(x).upper() for x in matcher["severity_any"]}:
            return False
    if matcher.get("exploit_status_any"):
        if str(finding.get("exploit_status") or "") not in set(
                matcher["exploit_status_any"]):
            return False
    if include_priority and matcher.get("priority_any"):
        priority = str(finding.get("adjusted_priority") or "")
        if not any(priority.startswith(str(p)) for p in matcher["priority_any"]):
            return False
    paths = _path_candidates(finding)
    if matcher.get("path_any"):
        wanted = {_norm_path(p) for p in matcher["path_any"]}
        if not wanted.intersection(paths):
            return False
    if matcher.get("path_prefix_any"):
        prefixes = tuple(_norm_path(p) for p in matcher["path_prefix_any"])
        if not any(path.startswith(prefixes) for path in paths):
            return False
    text = _text(finding)
    if matcher.get("text_any"):
        if not any(str(needle).casefold() in text
                   for needle in matcher["text_any"]):
            return False
    if matcher.get("text_all"):
        if not all(str(needle).casefold() in text
                   for needle in matcher["text_all"]):
            return False
    return bool(matcher)


def _public_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return {key: finding.get(key) for key in (
        "type", "title", "path", "param", "port", "severity", "evidence",
        "exploit_status", "adjusted_priority", "dead_end") if finding.get(key) is not None}


def _expectation(entry: dict[str, Any], status: str, **extra: Any) -> dict[str, Any]:
    out = {"id": entry.get("id"), "title": entry.get("title"), "status": status}
    out.update(extra)
    return out


def _evaluate_entry(entry: dict[str, Any], findings: list[dict[str, Any]],
                    exploit_consent: bool) -> tuple[dict[str, Any], dict[str, Any] | None]:
    if entry.get("requires_consent") and not exploit_consent:
        return _expectation(entry, "skipped_by_consent",
                            requires_consent=True), None
    matcher = entry.get("match") or {}
    for finding in findings:
        if _matches(finding, matcher):
            return _expectation(entry, "matched", observed=_public_finding(finding),
                                requires_consent=bool(entry.get("requires_consent"))), finding
    if matcher.get("priority_any"):
        for finding in findings:
            if _matches(finding, matcher, include_priority=False):
                return _expectation(
                    entry, "mismatched",
                    observed=_public_finding(finding),
                    expected_priority=list(matcher["priority_any"]),
                    reason=(f"priority {finding.get('adjusted_priority')!r} did not "
                            f"match {matcher['priority_any']}")), None
    return _expectation(entry, "missing",
                        requires_consent=bool(entry.get("requires_consent"))), None


def evaluate_stage(profile: dict[str, Any], stage: int,
                   run: dict[str, Any], *, exploit_consent: bool = False
                   ) -> dict[str, Any]:
    """Compare one persisted stage run with the catalog.  Pure and repeatable."""
    stage = int(stage)
    spec = (profile.get("stages") or {}).get(str(stage)) or {}
    findings = [f for f in (run.get("findings") or []) if isinstance(f, dict)]
    base = {
        "stage": stage,
        "stage_name": STAGE_NAMES.get(stage, str(stage)),
        "profile_id": profile.get("id"),
        "target": profile.get("host"),
        "vhost": profile.get("vhost") or "",
        "role": profile.get("role") or "",
        "status": "not_applicable",
        "required": [],
        "optional": [],
        "matched": [],
        "missing": [],
        "mismatched": [],
        "forbidden": [],
        "extras": [],
        "skipped_by_consent": [],
        "optional_missing": [],
        "summary": {
            "required": 0, "matched": 0, "missing": 0, "mismatched": 0,
            "optional": 0, "optional_matched": 0, "optional_missing": 0,
            "forbidden": 0, "extras": len(findings), "skipped_by_consent": 0,
        },
    }
    if spec.get("not_applicable"):
        base["reason"] = spec.get("reason") or (
            "No meaningful ground truth exists for this target/stage.")
        return base

    used: set[int] = set()
    for layer in LAYERS:
        for entry in spec.get(layer) or []:
            result, finding = _evaluate_entry(entry, findings, exploit_consent)
            if result["status"] == "skipped_by_consent":
                base["skipped_by_consent"].append(result)
                continue
            base[layer].append(result)
            if finding is not None:
                used.add(id(finding))
            elif layer == "optional":
                if result["status"] == "mismatched":
                    base["mismatched"].append(result)
                else:
                    base["optional_missing"].append(result)
            elif result["status"] == "mismatched":
                base["mismatched"].append(result)
            else:
                base["missing"].append(result)

    for entry in spec.get("forbidden") or []:
        for finding in findings:
            if _matches(finding, entry.get("match") or {}):
                base["forbidden"].append(
                    _expectation(entry, "forbidden_claim",
                                 observed=_public_finding(finding)))
                used.add(id(finding))
                break

    base["matched"] = [r for r in base["required"] if r["status"] == "matched"]
    base["optional_matched"] = [r for r in base["optional"]
                                if r["status"] == "matched"]
    base["extras"] = [_public_finding(f) for f in findings if id(f) not in used]
    summary = base["summary"]
    summary.update({
        "required": len(base["required"]),
        "matched": len(base["matched"]),
        "missing": len(base["missing"]),
        "mismatched": len(base["mismatched"]),
        "optional": len(base["optional"]) + len(base["optional_missing"]),
        "optional_matched": len(base["optional_matched"]),
        "optional_missing": len(base["optional_missing"]),
        "forbidden": len(base["forbidden"]),
        "extras": len(base["extras"]),
        "skipped_by_consent": len(base["skipped_by_consent"]),
    })
    required = summary["required"]
    matched = summary["matched"]
    if base["forbidden"] or base["mismatched"]:
        base["status"] = "fail"
    elif required == 0:
        base["status"] = "pass" if not base["forbidden"] else "fail"
    elif matched == required:
        base["status"] = "pass"
    elif matched == 0:
        base["status"] = "fail"
    else:
        base["status"] = "partial"
    return base

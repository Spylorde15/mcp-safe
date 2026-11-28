import hashlib
import json
from typing import Any

from app.models import RiskLevel

CRITICAL_KEYWORDS = ("exec", "shell", "eval", "drop", "rm_", "delete_all", "transfer", "pay", "admin")
HIGH_KEYWORDS = ("delete", "remove", "write", "update", "create", "post", "put", "patch", "chmod")


def canonical_manifest_json(manifest: dict[str, Any]) -> str:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _extract_tools(manifest: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not manifest:
        return {}
    raw_tools = manifest.get("tools", [])
    if not isinstance(raw_tools, list):
        return {}
    tools: dict[str, dict[str, Any]] = {}
    for item in raw_tools:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            tools[item["name"]] = item
    return tools


def _score_tool(tool: dict[str, Any]) -> RiskLevel:
    annotations = tool.get("annotations")
    if isinstance(annotations, dict) and annotations.get("destructiveHint") is True:
        return RiskLevel.CRITICAL

    blob = f"{tool.get('name', '')} {tool.get('description', '')}".lower()
    if any(kw in blob for kw in CRITICAL_KEYWORDS):
        return RiskLevel.CRITICAL
    if any(kw in blob for kw in HIGH_KEYWORDS):
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM


def _max_risk(a: RiskLevel, b: RiskLevel) -> RiskLevel:
    order = {
        RiskLevel.LOW: 0,
        RiskLevel.MEDIUM: 1,
        RiskLevel.HIGH: 2,
        RiskLevel.CRITICAL: 3,
    }
    return a if order[a] >= order[b] else b


def diff_manifests(
    previous_manifest: dict[str, Any] | None,
    new_manifest: dict[str, Any],
) -> tuple[dict[str, Any], RiskLevel]:
    old_tools = _extract_tools(previous_manifest)
    new_tools = _extract_tools(new_manifest)

    old_names = set(old_tools.keys())
    new_names = set(new_tools.keys())

    added_names = sorted(new_names - old_names)
    removed_names = sorted(old_names - new_names)
    common_names = sorted(old_names & new_names)

    modified: list[dict[str, Any]] = []
    risk = RiskLevel.LOW

    for name in added_names:
        risk = _max_risk(risk, _score_tool(new_tools[name]))

    for name in common_names:
        if canonical_manifest_json(old_tools[name]) != canonical_manifest_json(new_tools[name]):
            modified.append(
                {
                    "name": name,
                    "before": old_tools[name],
                    "after": new_tools[name],
                }
            )
            risk = _max_risk(risk, _score_tool(new_tools[name]))

    summary = {
        "is_initial_snapshot": previous_manifest is None,
        "added_tools": added_names,
        "removed_tools": removed_names,
        "modified_tools": [m["name"] for m in modified],
        "modified_details": modified,
    }
    return summary, risk
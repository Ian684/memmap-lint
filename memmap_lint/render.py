"""Output formatters (text, json, md) for memmap-lint."""

from __future__ import annotations

import json
from typing import Any

from . import SCHEMA_VERSION

TOOL_NAME = "memmap-lint"


def build_envelope(command: str, target: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "command": command,
        "status": result["status"],
        "target": target,
        "inputs": result.get("inputs", {}),
        "metrics": result.get("metrics", {}),
        "findings": result.get("findings", []),
        "artifacts": result.get("artifacts", []),
    }


def render_output(envelope: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(envelope, indent=2)
    if fmt == "md":
        return _render_md(envelope)
    return _render_text(envelope)


def _render_text(env: dict[str, Any]) -> str:
    cmd = env["command"]
    lines = [
        f"memmap-lint {cmd} | target={env['target']} | status={env['status'].upper()}",
        "=" * 72,
    ]
    metrics = env["metrics"]
    if cmd == "audit":
        lines.append(
            f"Regions: {metrics['region_count']} | Registers: {metrics['register_count']} | "
            f"IRQs: {metrics['irq_count']} | Errors: {metrics['error_count']} | Warnings: {metrics['warning_count']}"
        )
        lines.append(f"Fingerprint: {metrics['fingerprint_sha256'][:16]}...")
        lines.append("")
        lines.append(f"{'REGION':<20} {'BUS':<12} {'BASE':<12} {'END':<12} {'SIZE':>10} {'IRQ':<8}")
        for r in metrics["regions"]:
            irq_s = ",".join(str(i) for i in r["irqs"]) if r["irqs"] else "-"
            lines.append(
                f"{r['name']:<20} {(r['bus'] or '-'):<12} {r['base']:<12} {r['end']:<12} "
                f"0x{r['size']:>8X} {irq_s:<8}"
            )
    elif cmd == "gen":
        lines.append(f"Generated {len(metrics['generated_files'])} files (fingerprint {metrics['fingerprint_sha256'][:16]}...):")
        for f in metrics["generated_files"]:
            lines.append(f"  - {f}")
    elif cmd == "diff":
        lines.append(f"Changes: {metrics['change_count']} | Breaking: {metrics['breaking_count']}")
        for c in metrics["changes"]:
            tag = "[BREAK]" if c.get("breaking") else "[INFO] "
            lines.append(f"  {tag} {c}")

    if env["findings"]:
        lines.append("")
        lines.append("Findings:")
        for f in env["findings"]:
            loc = f" ({f['location']})" if f.get("location") else ""
            lines.append(f"  [{f['severity']:<7}] {f['code']}: {f['message']}{loc}")
    return "\n".join(lines)


def _render_md(env: dict[str, Any]) -> str:
    cmd = env["command"]
    lines = [
        f"## `memmap-lint {cmd}` — **{env['status'].upper()}** (`{env['target']}`)",
        "",
    ]
    metrics = env["metrics"]
    if cmd == "audit":
        lines.extend(
            [
                f"- **Regions**: {metrics['region_count']} | **Registers**: {metrics['register_count']} | "
                f"**IRQs**: {metrics['irq_count']}",
                f"- **Errors**: {metrics['error_count']} | **Warnings**: {metrics['warning_count']}",
                f"- **Fingerprint**: `{metrics['fingerprint_sha256'][:16]}`",
                "",
                "| Region | Bus | Base | End | Size | IRQ |",
                "| --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for r in metrics["regions"]:
            irq_s = ", ".join(str(i) for i in r["irqs"]) if r["irqs"] else "-"
            lines.append(
                f"| `{r['name']}` | `{r['bus'] or '-'}` | `{r['base']}` | `{r['end']}` | `0x{r['size']:X}` | {irq_s} |"
            )
    elif cmd == "gen":
        lines.append(f"Fingerprint: `{metrics['fingerprint_sha256']}`")
        lines.append("")
        for f in metrics["generated_files"]:
            lines.append(f"- `{f}`")
    elif cmd == "diff":
        lines.append(f"- **Changes**: {metrics['change_count']} | **Breaking**: {metrics['breaking_count']}")

    if env["findings"]:
        lines.extend(["", "### Findings", "", "| Severity | Code | Message | Location |", "| --- | --- | --- | --- |"])
        for f in env["findings"]:
            lines.append(f"| {f['severity']} | `{f['code']}` | {f['message']} | `{f.get('location', '')}` |")
    return "\n".join(lines)

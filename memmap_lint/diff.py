"""Compare two memory map revisions and detect breaking ABI/address changes."""

from __future__ import annotations

from typing import Any

from .model import MemoryMap


def diff_memory_maps(base: MemoryMap, cand: MemoryMap) -> dict[str, Any]:
    """Diff base vs candidate memory map; flag breaking changes as ERROR."""
    base_regions = {r.name: r for r in base.regions}
    cand_regions = {r.name: r for r in cand.regions}

    findings: list[dict[str, str]] = []
    changes: list[dict[str, Any]] = []
    breaking = 0

    for name in sorted(base_regions):
        if name not in cand_regions:
            breaking += 1
            changes.append({"kind": "removed", "region": name, "breaking": True})
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_DIFF_REMOVED",
                    "message": f"Region {name} (0x{base_regions[name].base:08X}) was removed",
                    "location": name,
                }
            )

    for name in sorted(cand_regions):
        if name not in base_regions:
            r = cand_regions[name]
            changes.append({"kind": "added", "region": name, "base": f"0x{r.base:08X}", "size": r.size, "breaking": False})
            findings.append(
                {
                    "severity": "INFO",
                    "code": "MM_DIFF_ADDED",
                    "message": f"Region {name} added at 0x{r.base:08X} (size 0x{r.size:X})",
                    "location": name,
                }
            )

    for name in sorted(set(base_regions) & set(cand_regions)):
        a = base_regions[name]
        b = cand_regions[name]
        if a.base != b.base:
            breaking += 1
            changes.append(
                {
                    "kind": "moved",
                    "region": name,
                    "from": f"0x{a.base:08X}",
                    "to": f"0x{b.base:08X}",
                    "breaking": True,
                }
            )
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_DIFF_MOVED",
                    "message": f"Region {name} moved: 0x{a.base:08X} -> 0x{b.base:08X}",
                    "location": name,
                }
            )
        if a.size != b.size:
            breaking += 1
            changes.append(
                {
                    "kind": "resized",
                    "region": name,
                    "from": f"0x{a.size:X}",
                    "to": f"0x{b.size:X}",
                    "breaking": True,
                }
            )
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_DIFF_RESIZED",
                    "message": f"Region {name} resized: 0x{a.size:X} -> 0x{b.size:X}",
                    "location": name,
                }
            )
        if a.all_irqs != b.all_irqs:
            breaking += 1
            changes.append(
                {
                    "kind": "irq_changed",
                    "region": name,
                    "from": list(a.all_irqs),
                    "to": list(b.all_irqs),
                    "breaking": True,
                }
            )
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_DIFF_IRQ",
                    "message": f"Region {name} IRQ changed: {list(a.all_irqs)} -> {list(b.all_irqs)}",
                    "location": name,
                }
            )
        if a.bus != b.bus:
            changes.append({"kind": "bus_changed", "region": name, "from": a.bus, "to": b.bus, "breaking": True})
            breaking += 1
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_DIFF_BUS",
                    "message": f"Region {name} bus changed: {a.bus} -> {b.bus}",
                    "location": name,
                }
            )

        a_regs = {reg.name: reg for reg in a.registers}
        b_regs = {reg.name: reg for reg in b.registers}
        for rname in sorted(a_regs):
            if rname not in b_regs:
                breaking += 1
                changes.append({"kind": "reg_removed", "region": name, "register": rname, "breaking": True})
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_DIFF_REG_REMOVED",
                        "message": f"Register {name}.{rname} removed",
                        "location": f"{name}.{rname}",
                    }
                )
        for rname in sorted(b_regs):
            if rname not in a_regs:
                changes.append(
                    {
                        "kind": "reg_added",
                        "region": name,
                        "register": rname,
                        "offset": f"0x{b_regs[rname].offset:04X}",
                        "breaking": False,
                    }
                )
                findings.append(
                    {
                        "severity": "INFO",
                        "code": "MM_DIFF_REG_ADDED",
                        "message": f"Register {name}.{rname} added at offset 0x{b_regs[rname].offset:04X}",
                        "location": f"{name}.{rname}",
                    }
                )
        for rname in sorted(set(a_regs) & set(b_regs)):
            ra, rb = a_regs[rname], b_regs[rname]
            if ra.offset != rb.offset or ra.width_bits != rb.width_bits:
                breaking += 1
                changes.append(
                    {
                        "kind": "reg_changed",
                        "region": name,
                        "register": rname,
                        "from": f"0x{ra.offset:04X}/{ra.width_bits}b",
                        "to": f"0x{rb.offset:04X}/{rb.width_bits}b",
                        "breaking": True,
                    }
                )
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_DIFF_REG_CHANGED",
                        "message": (
                            f"Register {name}.{rname} changed: "
                            f"0x{ra.offset:04X} ({ra.width_bits}b) -> 0x{rb.offset:04X} ({rb.width_bits}b)"
                        ),
                        "location": f"{name}.{rname}",
                    }
                )

    status = "fail" if breaking > 0 else "pass"
    return {
        "status": status,
        "metrics": {
            "base_fingerprint": base.fingerprint(),
            "cand_fingerprint": cand.fingerprint(),
            "change_count": len(changes),
            "breaking_count": breaking,
            "changes": changes,
        },
        "findings": findings,
        "inputs": {"base": base.source_path, "candidate": cand.source_path},
        "artifacts": [],
    }

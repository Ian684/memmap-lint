"""Core memory map, IRQ, register, and drift audit engine."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .drift import check_dts_drift, check_kv_drift, parse_c_header, parse_dts, parse_python_constants
from .model import MemoryMap


def _in_irq_ranges(irq: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(lo <= irq <= hi for lo, hi in ranges)


def _format_irq_ranges(ranges: tuple[tuple[int, int], ...]) -> str:
    return ", ".join(f"{lo}..{hi}" for lo, hi in ranges)


def audit_memory_map(
    mmap: MemoryMap,
    c_header: Path | None = None,
    py_file: Path | None = None,
    dts_file: Path | None = None,
) -> dict[str, Any]:
    """Run all memory map, IRQ, register, and cross-artifact drift audits."""
    findings: list[dict[str, str]] = []

    # 1. Range & alignment checks per region
    for region in mmap.regions:
        # Bus aperture range check
        if region.bus:
            bus = mmap.buses.get(region.bus)
            if bus is None:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_RANGE",
                        "message": f"Region {region.name} references undefined bus {region.bus!r}",
                        "location": region.name,
                    }
                )
            else:
                if region.base < bus.start or region.end > bus.end:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "MM_RANGE",
                            "message": (
                                f"Region {region.name} [0x{region.base:08X}..0x{region.end:08X}] "
                                f"exceeds bus {bus.name} aperture [0x{bus.start:08X}..0x{bus.end:08X}]"
                            ),
                            "location": region.name,
                        }
                    )
                if bus.min_alignment > 1 and (region.base % bus.min_alignment) != 0:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "MM_ALIGN",
                            "message": (
                                f"Region {region.name} base 0x{region.base:08X} is not aligned "
                                f"to bus {bus.name} minimum alignment 0x{bus.min_alignment:X}"
                            ),
                            "location": region.name,
                        }
                    )

        # Size / explicit alignment check
        required_align = region.alignment if region.alignment is not None else region.size
        if required_align > 1 and (region.base % required_align) != 0:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_ALIGN",
                    "message": (
                        f"Region {region.name} base 0x{region.base:08X} is not aligned "
                        f"to required alignment 0x{required_align:X}"
                    ),
                    "location": region.name,
                }
            )

        # 2. Register-level checks (OOB, alignment, overlap)
        sorted_regs = sorted(region.registers, key=lambda r: (r.offset, r.name))
        for reg in sorted_regs:
            if reg.offset < 0 or reg.end_offset >= region.size:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_REG_OOB",
                        "message": (
                            f"Register {region.name}.{reg.name} [0x{reg.offset:X}..0x{reg.end_offset:X}] "
                            f"exceeds region size 0x{region.size:X}"
                        ),
                        "location": f"{region.name}.{reg.name}",
                    }
                )
            if reg.width_bytes > 1 and (reg.offset % reg.width_bytes) != 0:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_REG_ALIGN",
                        "message": (
                            f"Register {region.name}.{reg.name} offset 0x{reg.offset:X} "
                            f"is not {reg.width_bytes}-byte aligned"
                        ),
                        "location": f"{region.name}.{reg.name}",
                    }
                )

        for i in range(len(sorted_regs)):
            a = sorted_regs[i]
            for j in range(i + 1, len(sorted_regs)):
                b = sorted_regs[j]
                if b.offset <= a.end_offset:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": "MM_REG_OVERLAP",
                            "message": (
                                f"Register overlap in {region.name}: "
                                f"{a.name} [0x{a.offset:X}..0x{a.end_offset:X}] overlaps "
                                f"{b.name} [0x{b.offset:X}..0x{b.end_offset:X}]"
                            ),
                            "location": f"{region.name}.{a.name}/{b.name}",
                        }
                    )
                else:
                    break

    # 3. Region overlap checks
    sorted_regions = sorted(mmap.regions, key=lambda r: (r.base, r.name))
    overlap_count = 0
    for i in range(len(sorted_regions)):
        a = sorted_regions[i]
        for j in range(i + 1, len(sorted_regions)):
            b = sorted_regions[j]
            if b.base <= a.end:
                overlap_count += 1
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_OVERLAP",
                        "message": (
                            f"Address overlap: {a.name} [0x{a.base:08X}..0x{a.end:08X}] overlaps "
                            f"{b.name} [0x{b.base:08X}..0x{b.end:08X}]"
                        ),
                        "location": f"{a.name}/{b.name}",
                    }
                )
            else:
                break

    # 4. IRQ conflict & valid-range checks
    irq_owners: dict[int, list[str]] = {}
    for region in mmap.regions:
        for irq in region.all_irqs:
            irq_owners.setdefault(irq, []).append(region.name)
            if mmap.irq_ranges and not _in_irq_ranges(irq, mmap.irq_ranges):
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_IRQ_CONFLICT",
                        "message": (
                            f"Region {region.name} IRQ {irq} is outside valid PL-PS IRQ ranges "
                            f"({_format_irq_ranges(mmap.irq_ranges)})"
                        ),
                        "location": region.name,
                    }
                )

    for irq, owners in sorted(irq_owners.items()):
        if len(owners) > 1:
            findings.append(
                {
                    "severity": "ERROR",
                    "code": "MM_IRQ_CONFLICT",
                    "message": f"Duplicate IRQ {irq} assigned to multiple regions: {', '.join(owners)}",
                    "location": "/".join(owners),
                }
            )

    # 5. Cross-artifact drift checks
    checked_artifacts: list[str] = []
    if c_header is not None:
        checked_artifacts.append(str(c_header))
        c_consts = parse_c_header(c_header)
        findings.extend(check_kv_drift(mmap, c_consts, "MM_DRIFT_C", "C header", str(c_header)))
    if py_file is not None:
        checked_artifacts.append(str(py_file))
        py_consts = parse_python_constants(py_file)
        findings.extend(check_kv_drift(mmap, py_consts, "MM_DRIFT_PY", "Python file", str(py_file)))
    if dts_file is not None:
        checked_artifacts.append(str(dts_file))
        dts_nodes = parse_dts(dts_file)
        findings.extend(check_dts_drift(mmap, dts_nodes, str(dts_file)))

    error_count = sum(1 for f in findings if f["severity"] == "ERROR")
    warn_count = sum(1 for f in findings if f["severity"] == "WARNING")
    status = "fail" if error_count > 0 else ("warn" if warn_count > 0 else "pass")

    total_bytes = sum(r.size for r in mmap.regions)
    total_regs = sum(len(r.registers) for r in mmap.regions)
    return {
        "status": status,
        "metrics": {
            "map_name": mmap.name,
            "region_count": len(mmap.regions),
            "register_count": total_regs,
            "irq_count": sum(len(r.all_irqs) for r in mmap.regions),
            "total_mapped_bytes": total_bytes,
            "overlap_count": overlap_count,
            "error_count": error_count,
            "warning_count": warn_count,
            "fingerprint_sha256": mmap.fingerprint(),
            "regions": [
                {
                    "name": r.name,
                    "bus": r.bus,
                    "base": f"0x{r.base:08X}",
                    "end": f"0x{r.end:08X}",
                    "size": r.size,
                    "irqs": list(r.all_irqs),
                    "register_count": len(r.registers),
                }
                for r in sorted_regions
            ],
        },
        "findings": findings,
        "inputs": {
            "map": mmap.source_path,
            "c_header": str(c_header) if c_header else None,
            "py_file": str(py_file) if py_file else None,
            "dts_file": str(dts_file) if dts_file else None,
        },
        "artifacts": checked_artifacts,
    }

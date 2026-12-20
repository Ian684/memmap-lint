"""Memory map JSON model, integer/size parsing, and canonical fingerprinting."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .devices import BusAperture, DeviceSpec, resolve_device

_SIZE_RE = re.compile(r"^\s*(0[xX][0-9a-fA-F_]+|[0-9_]+)\s*([kKmMgG]?[iI]?[bB]?)\s*$")
_UNIT_MULT = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "KIB": 1024,
    "M": 1024 * 1024,
    "MB": 1024 * 1024,
    "MIB": 1024 * 1024,
    "G": 1024 * 1024 * 1024,
    "GB": 1024 * 1024 * 1024,
    "GIB": 1024 * 1024 * 1024,
}


def parse_int(value: Any, label: str = "value") -> int:
    """Parse an integer, hex/dec/bin string, or size literal (e.g. '64K', '4KB')."""
    if isinstance(value, bool):
        raise ValueError(f"Expected integer for {label}, got boolean {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValueError(f"Empty integer string for {label}")
        if s.lower().startswith("0b"):
            try:
                return int(s, 2)
            except ValueError as exc:
                raise ValueError(f"Invalid binary literal for {label}: {value!r}") from exc
        m = _SIZE_RE.match(s)
        if m:
            num_s, unit_s = m.group(1), m.group(2).upper()
            if unit_s in _UNIT_MULT:
                base = 16 if num_s.lower().startswith("0x") else 10
                return int(num_s.replace("_", ""), base) * _UNIT_MULT[unit_s]
        try:
            return int(s.replace("_", ""), 0)
        except ValueError as exc:
            raise ValueError(f"Invalid integer literal for {label}: {value!r}") from exc
    raise ValueError(f"Expected int or string for {label}, got {type(value).__name__}")


def normalize_ident(name: str) -> str:
    """Convert an IP/register name to an UPPER_SNAKE_CASE identifier."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", name.strip()).strip("_")
    return cleaned.upper()


@dataclass(frozen=True)
class Register:
    name: str
    offset: int
    width_bits: int = 32
    access: str = "RW"
    reset: int = 0
    description: str = ""

    @property
    def width_bytes(self) -> int:
        return max(1, (self.width_bits + 7) // 8)

    @property
    def end_offset(self) -> int:
        return self.offset + self.width_bytes - 1


@dataclass(frozen=True)
class Region:
    name: str
    base: int
    size: int
    bus: str | None = None
    alignment: int | None = None
    compatible: str = ""
    irq: int | None = None
    irqs: tuple[int, ...] = ()
    irq_type: int = 0  # GIC SPI = 0
    irq_flags: int = 4  # level-high = 4
    description: str = ""
    registers: tuple[Register, ...] = ()

    @property
    def end(self) -> int:
        return self.base + self.size - 1

    @property
    def all_irqs(self) -> tuple[int, ...]:
        if self.irqs:
            return self.irqs
        if self.irq is not None:
            return (self.irq,)
        return ()


@dataclass(frozen=True)
class MemoryMap:
    name: str
    target: str
    buses: dict[str, BusAperture]
    regions: tuple[Region, ...]
    irq_ranges: tuple[tuple[int, int], ...]
    source_path: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def canonical_dict(self) -> dict[str, Any]:
        """Return a deterministic dictionary representation for fingerprinting."""
        return {
            "name": self.name,
            "target": self.target,
            "buses": {
                k: {
                    "start": f"0x{b.start:08X}",
                    "end": f"0x{b.end:08X}",
                    "min_alignment": b.min_alignment,
                }
                for k, b in sorted(self.buses.items())
            },
            "regions": [
                {
                    "name": r.name,
                    "base": f"0x{r.base:08X}",
                    "size": r.size,
                    "bus": r.bus,
                    "irqs": list(r.all_irqs),
                    "registers": [
                        {
                            "name": reg.name,
                            "offset": f"0x{reg.offset:04X}",
                            "width_bits": reg.width_bits,
                            "access": reg.access,
                        }
                        for reg in sorted(r.registers, key=lambda x: (x.offset, x.name))
                    ],
                }
                for r in sorted(self.regions, key=lambda x: (x.base, x.name))
            ],
        }

    def fingerprint(self) -> str:
        """Compute canonical SHA-256 fingerprint of the memory map."""
        payload = json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def _parse_buses(raw_buses: Any, device: DeviceSpec) -> dict[str, BusAperture]:
    buses = dict(device.buses)
    if not raw_buses:
        return buses
    if isinstance(raw_buses, dict):
        for bname, spec in raw_buses.items():
            if not isinstance(spec, dict):
                raise ValueError(f"Bus {bname!r} specification must be an object")
            start = parse_int(spec.get("start", spec.get("base")), f"buses.{bname}.start")
            if "end" in spec:
                end = parse_int(spec["end"], f"buses.{bname}.end")
            elif "size" in spec:
                size = parse_int(spec["size"], f"buses.{bname}.size")
                if size <= 0:
                    raise ValueError(f"Bus {bname!r} size must be > 0")
                end = start + size - 1
            else:
                raise ValueError(f"Bus {bname!r} requires 'end' or 'size'")
            if end < start:
                raise ValueError(f"Bus {bname!r} end (0x{end:X}) < start (0x{start:X})")
            min_align = parse_int(spec.get("min_alignment", spec.get("alignment", 0x1000)), f"buses.{bname}.min_alignment")
            buses[bname] = BusAperture(bname, start, end, min_alignment=min_align)
    elif isinstance(raw_buses, list):
        for idx, spec in enumerate(raw_buses):
            if not isinstance(spec, dict) or "name" not in spec:
                raise ValueError(f"buses[{idx}] must be an object with 'name'")
            bname = str(spec["name"])
            start = parse_int(spec.get("start", spec.get("base")), f"buses[{idx}].start")
            if "end" in spec:
                end = parse_int(spec["end"], f"buses[{idx}].end")
            elif "size" in spec:
                size = parse_int(spec["size"], f"buses[{idx}].size")
                end = start + size - 1
            else:
                raise ValueError(f"buses[{idx}] requires 'end' or 'size'")
            min_align = parse_int(spec.get("min_alignment", spec.get("alignment", 0x1000)), f"buses[{idx}].min_alignment")
            buses[bname] = BusAperture(bname, start, end, min_alignment=min_align)
    else:
        raise ValueError("'buses' must be an object or array")
    return buses


def _parse_irq_ranges(raw: Any, device: DeviceSpec) -> tuple[tuple[int, int], ...]:
    if raw is None:
        return device.pl_ps_irq_ranges
    if not isinstance(raw, list):
        raise ValueError("'irq_ranges' must be a list of [start, end] pairs")
    result: list[tuple[int, int]] = []
    for idx, pair in enumerate(raw):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError(f"irq_ranges[{idx}] must be a 2-element [start, end] pair")
        lo = parse_int(pair[0], f"irq_ranges[{idx}][0]")
        hi = parse_int(pair[1], f"irq_ranges[{idx}][1]")
        if hi < lo:
            raise ValueError(f"irq_ranges[{idx}] end ({hi}) < start ({lo})")
        result.append((lo, hi))
    return tuple(result)


def load_memory_map(path: Path, target_override: str | None = None) -> MemoryMap:
    """Load and normalize a memory map JSON file."""
    if not path.exists():
        raise ValueError(f"Memory map file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid memory map JSON {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Memory map JSON root must be an object")

    target_name = target_override or raw.get("target") or raw.get("device") or "xc7z020"
    device = resolve_device(str(target_name))
    buses = _parse_buses(raw.get("buses"), device)
    irq_ranges = _parse_irq_ranges(raw.get("irq_ranges"), device)

    raw_regions = raw.get("regions")
    if raw_regions is None:
        raw_regions = raw.get("peripherals") or raw.get("ips")
    if not isinstance(raw_regions, list):
        raise ValueError("Memory map JSON must contain a 'regions' array")

    regions: list[Region] = []
    for idx, item in enumerate(raw_regions):
        if not isinstance(item, dict):
            raise ValueError(f"regions[{idx}] must be an object")
        name = str(item.get("name", "")).strip()
        if not name:
            raise ValueError(f"regions[{idx}] missing non-empty 'name'")
        base = parse_int(item.get("base", item.get("base_addr", item.get("address"))), f"regions[{name}].base")
        if "size" in item:
            size = parse_int(item["size"], f"regions[{name}].size")
        elif "end" in item:
            end = parse_int(item["end"], f"regions[{name}].end")
            size = end - base + 1
        else:
            raise ValueError(f"regions[{name}] requires 'size' or 'end'")
        if size <= 0:
            raise ValueError(f"regions[{name}].size must be > 0, got {size}")

        bus_raw = item.get("bus")
        bus_name = str(bus_raw).strip() if bus_raw is not None else device.default_bus
        alignment = parse_int(item["alignment"], f"regions[{name}].alignment") if "alignment" in item and item["alignment"] is not None else None

        irq_single: int | None = None
        irq_tuple: tuple[int, ...] = ()
        if "irqs" in item and item["irqs"] is not None:
            if not isinstance(item["irqs"], list):
                raise ValueError(f"regions[{name}].irqs must be a list of integers")
            irq_tuple = tuple(parse_int(v, f"regions[{name}].irqs") for v in item["irqs"])
            if irq_tuple:
                irq_single = irq_tuple[0]
        elif "irq" in item and item["irq"] is not None:
            irq_single = parse_int(item["irq"], f"regions[{name}].irq")
            irq_tuple = (irq_single,)

        raw_regs = item.get("registers", item.get("regs", []))
        if raw_regs is None:
            raw_regs = []
        if not isinstance(raw_regs, list):
            raise ValueError(f"regions[{name}].registers must be an array")
        regs: list[Register] = []
        for ridx, ritem in enumerate(raw_regs):
            if not isinstance(ritem, dict):
                raise ValueError(f"regions[{name}].registers[{ridx}] must be an object")
            rname = str(ritem.get("name", "")).strip()
            if not rname:
                raise ValueError(f"regions[{name}].registers[{ridx}] missing 'name'")
            offset = parse_int(ritem.get("offset"), f"regions[{name}].registers[{rname}].offset")
            width_bits = parse_int(ritem.get("width", ritem.get("width_bits", 32)), f"regions[{name}].registers[{rname}].width")
            if width_bits <= 0:
                raise ValueError(f"regions[{name}].registers[{rname}].width must be > 0")
            reset_val = parse_int(ritem.get("reset", 0), f"regions[{name}].registers[{rname}].reset")
            regs.append(
                Register(
                    name=rname,
                    offset=offset,
                    width_bits=width_bits,
                    access=str(ritem.get("access", "RW")).upper(),
                    reset=reset_val,
                    description=str(ritem.get("description", "")),
                )
            )

        regions.append(
            Region(
                name=name,
                base=base,
                size=size,
                bus=bus_name,
                alignment=alignment,
                compatible=str(item.get("compatible", f"xlnx,{name.replace('_', '-')}-1.0")),
                irq=irq_single,
                irqs=irq_tuple,
                irq_type=int(item.get("irq_type", 0)),
                irq_flags=int(item.get("irq_flags", 4)),
                description=str(item.get("description", "")),
                registers=tuple(regs),
            )
        )

    metadata = {k: v for k, v in raw.items() if k not in {"buses", "regions", "peripherals", "ips", "irq_ranges"}}
    return MemoryMap(
        name=str(raw.get("name", path.stem)),
        target=device.name,
        buses=buses,
        regions=tuple(regions),
        irq_ranges=irq_ranges,
        source_path=str(path),
        metadata=metadata,
    )

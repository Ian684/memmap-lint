"""Real parsers for C headers, Python constants, and Device Tree sources to detect drift."""

from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .model import MemoryMap, normalize_ident

# ---------------------------------------------------------------------------
# Safe arithmetic evaluator (for C #define expressions and Python AST nodes)
# ---------------------------------------------------------------------------

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Div: operator.floordiv,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.BitOr: operator.or_,
    ast.BitAnd: operator.and_,
    ast.BitXor: operator.xor,
}

_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
    ast.Invert: operator.invert,
}


def _eval_ast_int(node: ast.AST, env: dict[str, int]) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return int(node.value)
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        val = _eval_ast_int(node.operand, env)
        if val is not None:
            return _UNARY_OPS[type(node.op)](val)
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left = _eval_ast_int(node.left, env)
        right = _eval_ast_int(node.right, env)
        if left is not None and right is not None:
            if isinstance(node.op, (ast.Div, ast.FloorDiv)) and right == 0:
                return None
            if isinstance(node.op, ast.LShift) and right > 64:
                return None
            return _BIN_OPS[type(node.op)](left, right)
    return None


def _strip_c_comments(text: str) -> str:
    # Remove /* ... */ then // ...
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r"//[^\n]*", "", text)
    return text


_C_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(?!\()\s+(.+?)\s*$", re.M)
_C_CAST_RE = re.compile(r"\(\s*(?:unsigned|signed|const|volatile|u?int(?:8|16|32|64)_t|long|int|short|size_t|uintptr_t)\s*\*?\s*\)")
_C_INT_SUFFIX_RE = re.compile(r"\b(0[xX][0-9a-fA-F]+|0[bB][01]+|[0-9]+)(?:[uUlL]{1,3})\b")


def parse_c_header(path: Path) -> dict[str, int]:
    """Parse numeric `#define` macros from a C header file."""
    if not path.exists():
        raise ValueError(f"C header not found: {path}")
    raw = path.read_text(encoding="utf-8", errors="replace")
    # Handle line continuations
    raw = re.sub(r"\\\r?\n", " ", raw)
    cleaned = _strip_c_comments(raw)

    exprs: list[tuple[str, str]] = []
    for match in _C_DEFINE_RE.finditer(cleaned):
        name, body = match.group(1), match.group(2).strip()
        if not body or body.startswith('"'):
            continue
        exprs.append((name, body))

    resolved: dict[str, int] = {}
    # Multi-pass resolution so forward references work
    for _ in range(4):
        progressed = False
        for name, body in exprs:
            if name in resolved:
                continue
            sanitized = _C_CAST_RE.sub("", body)
            sanitized = _C_INT_SUFFIX_RE.sub(r"\1", sanitized)
            sanitized = sanitized.replace("'", "")
            try:
                tree = ast.parse(sanitized, mode="eval")
            except SyntaxError:
                continue
            val = _eval_ast_int(tree.body, resolved)
            if val is not None:
                resolved[name] = val
                progressed = True
        if not progressed:
            break
    return resolved


def parse_python_constants(path: Path) -> dict[str, int]:
    """Safely parse module-level integer constants from a Python file using AST."""
    if not path.exists():
        raise ValueError(f"Python file not found: {path}")
    source = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        raise ValueError(f"Syntax error in Python file {path}: {exc}") from exc

    resolved: dict[str, int] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            val = _eval_ast_int(stmt.value, resolved)
            if val is None:
                continue
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    resolved[target.id] = val
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            val = _eval_ast_int(stmt.value, resolved)
            if val is not None:
                resolved[stmt.target.id] = val
    return resolved


@dataclass(frozen=True)
class DtsNode:
    name: str
    label: str | None
    address_cells: int
    size_cells: int
    reg_pairs: tuple[tuple[int, int], ...]
    interrupts: tuple[tuple[int, ...], ...]
    raw_interrupts: tuple[int, ...]


_NODE_OPEN_RE = re.compile(r"^\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s*:\s*)?([A-Za-z0-9_.,+-]+(?:@[0-9a-fA-FxX]+)?)\s*\{")
_PROP_CELLS_RE = re.compile(r"^\s*([#A-Za-z0-9_.,-]+)\s*=\s*<([^>]*)>\s*;")


def _parse_dts_cells(text: str) -> list[int]:
    vals: list[int] = []
    for tok in text.replace(",", " ").split():
        tok = tok.strip()
        if not tok:
            continue
        try:
            vals.append(int(tok, 0))
        except ValueError:
            # Skip symbolic macros like GIC_SPI or IRQ_TYPE_LEVEL_HIGH gracefully
            if tok.upper() in {"GIC_SPI", "SPI"}:
                vals.append(0)
            elif tok.upper() in {"GIC_PPI", "PPI"}:
                vals.append(1)
            elif tok.upper() == "IRQ_TYPE_LEVEL_HIGH":
                vals.append(4)
            elif tok.upper() == "IRQ_TYPE_EDGE_RISING":
                vals.append(1)
            else:
                vals.append(0)
    return vals


def parse_dts(path: Path) -> list[DtsNode]:
    """Parse Device Tree nodes containing `reg` and/or `interrupts` properties."""
    if not path.exists():
        raise ValueError(f"DTS file not found: {path}")
    raw = _strip_c_comments(path.read_text(encoding="utf-8", errors="replace"))
    # Normalize braces onto separate lines for clean stack-based parsing
    normalized = raw.replace("{", "{\n").replace("}", "\n}\n").replace(";", ";\n")

    stack: list[dict[str, Any]] = []
    nodes: list[DtsNode] = []

    for line in normalized.splitlines():
        s = line.strip()
        if not s or s.startswith("/") and not s.startswith("/ {"):
            continue
        if s == "}":
            if not stack:
                continue
            cur = stack.pop()
            ac = cur["address_cells"]
            sc = cur["size_cells"]
            reg_pairs: list[tuple[int, int]] = []
            reg_cells: list[int] = cur["reg"]
            stride = ac + sc
            if stride > 0 and reg_cells:
                for i in range(0, len(reg_cells) - stride + 1, stride):
                    addr = 0
                    for c in reg_cells[i : i + ac]:
                        addr = (addr << 32) | c
                    size = 0
                    for c in reg_cells[i + ac : i + ac + sc]:
                        size = (size << 32) | c
                    reg_pairs.append((addr, size))

            intr_cells: list[int] = cur["interrupts"]
            intr_tuples: list[tuple[int, ...]] = []
            if intr_cells:
                if len(intr_cells) % 3 == 0:
                    for i in range(0, len(intr_cells), 3):
                        intr_tuples.append((intr_cells[i], intr_cells[i + 1], intr_cells[i + 2]))
                else:
                    intr_tuples.append(tuple(intr_cells))

            if reg_pairs or intr_tuples:
                nodes.append(
                    DtsNode(
                        name=cur["name"],
                        label=cur["label"],
                        address_cells=cur["parent_ac"],
                        size_cells=cur["parent_sc"],
                        reg_pairs=tuple(reg_pairs),
                        interrupts=tuple(intr_tuples),
                        raw_interrupts=tuple(intr_cells),
                    )
                )
            continue

        m_open = _NODE_OPEN_RE.match(s)
        if m_open:
            parent_ac = stack[-1]["child_ac"] if stack else 1
            parent_sc = stack[-1]["child_sc"] if stack else 1
            stack.append(
                {
                    "label": m_open.group(1),
                    "name": m_open.group(2),
                    "parent_ac": parent_ac,
                    "parent_sc": parent_sc,
                    "address_cells": parent_ac,
                    "size_cells": parent_sc,
                    "child_ac": parent_ac,
                    "child_sc": parent_sc,
                    "reg": [],
                    "interrupts": [],
                }
            )
            continue

        if stack:
            m_prop = _PROP_CELLS_RE.match(s)
            if m_prop:
                pname = m_prop.group(1)
                cells = _parse_dts_cells(m_prop.group(2))
                top = stack[-1]
                if pname == "#address-cells" and cells:
                    top["child_ac"] = cells[0]
                elif pname == "#size-cells" and cells:
                    top["child_sc"] = cells[0]
                elif pname == "reg":
                    top["reg"].extend(cells)
                elif pname == "interrupts":
                    top["interrupts"].extend(cells)
    return nodes


def _lookup_first(constants: dict[str, int], candidates: list[str]) -> tuple[str, int] | None:
    upper_map = {k.upper(): (k, v) for k, v in constants.items()}
    for cand in candidates:
        hit = upper_map.get(cand.upper())
        if hit is not None:
            return hit
    return None


def check_kv_drift(
    mmap: MemoryMap,
    constants: dict[str, int],
    code: str,
    artifact_label: str,
    location: str,
) -> list[dict[str, str]]:
    """Check drift between MemoryMap and extracted C/Python key-value constants."""
    findings: list[dict[str, str]] = []
    for region in mmap.regions:
        prefix = normalize_ident(region.name)

        base_hit = _lookup_first(
            constants,
            [f"{prefix}_BASE", f"{prefix}_BASEADDR", f"{prefix}_BASE_ADDR", f"XPAR_{prefix}_BASEADDR", f"BASE_{prefix}"],
        )
        if base_hit is not None:
            sym, actual = base_hit
            if actual != region.base:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": code,
                        "message": (
                            f"{artifact_label} base drift for {region.name} ({sym}): "
                            f"expected 0x{region.base:08X}, found 0x{actual:08X}"
                        ),
                        "location": f"{location}:{sym}",
                    }
                )
        else:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": code,
                    "message": f"{artifact_label} missing base address constant for region {region.name} ({prefix}_BASE)",
                    "location": location,
                }
            )

        size_hit = _lookup_first(
            constants,
            [f"{prefix}_SIZE", f"{prefix}_HIGHADDR", f"XPAR_{prefix}_HIGHADDR"],
        )
        if size_hit is not None:
            sym, actual = size_hit
            if sym.upper().endswith("HIGHADDR"):
                expected_high = region.end
                if actual != expected_high:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": code,
                            "message": (
                                f"{artifact_label} highaddr drift for {region.name} ({sym}): "
                                f"expected 0x{expected_high:08X}, found 0x{actual:08X}"
                            ),
                            "location": f"{location}:{sym}",
                        }
                    )
            elif actual != region.size:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": code,
                        "message": (
                            f"{artifact_label} size drift for {region.name} ({sym}): "
                            f"expected 0x{region.size:X}, found 0x{actual:X}"
                        ),
                        "location": f"{location}:{sym}",
                    }
                )

        if region.all_irqs:
            irq_hit = _lookup_first(
                constants,
                [f"{prefix}_IRQ", f"{prefix}_IRQ_ID", f"{prefix}_INTR", f"IRQ_{prefix}"],
            )
            if irq_hit is not None:
                sym, actual = irq_hit
                if actual != region.all_irqs[0]:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": code,
                            "message": (
                                f"{artifact_label} IRQ drift for {region.name} ({sym}): "
                                f"expected {region.all_irqs[0]}, found {actual}"
                            ),
                            "location": f"{location}:{sym}",
                        }
                    )

        for reg in region.registers:
            rname = normalize_ident(reg.name)
            off_hit = _lookup_first(
                constants,
                [f"{prefix}_REG_{rname}_OFFSET", f"{prefix}_{rname}_OFFSET", f"{prefix}_{rname}_OFF", f"{prefix}_REG_{rname}"],
            )
            if off_hit is not None:
                sym, actual = off_hit
                if actual != reg.offset:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": code,
                            "message": (
                                f"{artifact_label} register offset drift for {region.name}.{reg.name} ({sym}): "
                                f"expected 0x{reg.offset:04X}, found 0x{actual:04X}"
                            ),
                            "location": f"{location}:{sym}",
                        }
                    )
            abs_hit = _lookup_first(constants, [f"{prefix}_REG_{rname}_ADDR", f"{prefix}_{rname}_ADDR"])
            if abs_hit is not None:
                sym, actual = abs_hit
                expected_abs = region.base + reg.offset
                if actual != expected_abs:
                    findings.append(
                        {
                            "severity": "ERROR",
                            "code": code,
                            "message": (
                                f"{artifact_label} register address drift for {region.name}.{reg.name} ({sym}): "
                                f"expected 0x{expected_abs:08X}, found 0x{actual:08X}"
                            ),
                            "location": f"{location}:{sym}",
                        }
                    )
    return findings


def _match_dts_node(region_name: str, nodes: list[DtsNode]) -> DtsNode | None:
    norm = normalize_ident(region_name).lower()
    for node in nodes:
        if node.label and normalize_ident(node.label).lower() == norm:
            return node
        base_name = node.name.split("@", 1)[0]
        if normalize_ident(base_name).lower() == norm:
            return node
    return None


def _dts_irq_to_gic_id(intr: tuple[int, ...]) -> int:
    """Convert a DTS interrupt tuple to a GIC interrupt ID (SPI offset + 32 for 3-cell GIC)."""
    if len(intr) == 3:
        itype, num, _flags = intr
        if itype == 0:  # GIC_SPI
            return num + 32
        if itype == 1:  # GIC_PPI
            return num + 16
        return num
    return intr[0]


def check_dts_drift(mmap: MemoryMap, nodes: list[DtsNode], location: str) -> list[dict[str, str]]:
    """Check drift between MemoryMap and parsed Device Tree nodes."""
    findings: list[dict[str, str]] = []
    for region in mmap.regions:
        node = _match_dts_node(region.name, nodes)
        if node is None:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "MM_DRIFT_DTS",
                    "message": f"DTS missing node for region {region.name}",
                    "location": location,
                }
            )
            continue

        if node.reg_pairs:
            addr, size = node.reg_pairs[0]
            if addr != region.base:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_DRIFT_DTS",
                        "message": (
                            f"DTS base address drift for {region.name} ({node.name}): "
                            f"expected 0x{region.base:08X}, found 0x{addr:08X}"
                        ),
                        "location": f"{location}:{node.name}",
                    }
                )
            if size != region.size:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_DRIFT_DTS",
                        "message": (
                            f"DTS size drift for {region.name} ({node.name}): "
                            f"expected 0x{region.size:X}, found 0x{size:X}"
                        ),
                        "location": f"{location}:{node.name}",
                    }
                )
        else:
            findings.append(
                {
                    "severity": "WARNING",
                    "code": "MM_DRIFT_DTS",
                    "message": f"DTS node {node.name} has no `reg` property",
                    "location": f"{location}:{node.name}",
                }
            )

        if region.all_irqs:
            if not node.interrupts:
                findings.append(
                    {
                        "severity": "ERROR",
                        "code": "MM_DRIFT_DTS",
                        "message": f"DTS node {node.name} missing `interrupts` property (expected IRQ {region.all_irqs})",
                        "location": f"{location}:{node.name}",
                    }
                )
            else:
                dts_ids = [_dts_irq_to_gic_id(t) for t in node.interrupts]
                raw_ids = [t[1] if len(t) == 3 else t[0] for t in node.interrupts]
                for idx, expected_irq in enumerate(region.all_irqs):
                    if idx >= len(dts_ids):
                        findings.append(
                            {
                                "severity": "ERROR",
                                "code": "MM_DRIFT_DTS",
                                "message": f"DTS node {node.name} missing IRQ[{idx}]={expected_irq}",
                                "location": f"{location}:{node.name}",
                            }
                        )
                    elif dts_ids[idx] != expected_irq and raw_ids[idx] != expected_irq:
                        findings.append(
                            {
                                "severity": "ERROR",
                                "code": "MM_DRIFT_DTS",
                                "message": (
                                    f"DTS IRQ drift for {region.name} ({node.name}): "
                                    f"expected {expected_irq}, found GIC {dts_ids[idx]} (raw {raw_ids[idx]})"
                                ),
                                "location": f"{location}:{node.name}",
                            }
                        )
    return findings

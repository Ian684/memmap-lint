"""CLI entry point for memmap-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .audit import audit_memory_map
from .diff import diff_memory_maps
from .gen import generate_outputs
from .model import load_memory_map
from .render import build_envelope, render_output


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memmap-lint",
        description="Audit, generate, and diff FPGA SoC memory maps, IRQs, and SW/DT constants.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Validate memory map, IRQs, registers, and SW/DT drift")
    p_audit.add_argument("map", type=Path, help="Memory map JSON file")
    p_audit.add_argument("--c-header", type=Path, default=None, help="C header file (regs.h) for drift check")
    p_audit.add_argument("--py-file", type=Path, default=None, help="Python constants file (regs.py) for drift check")
    p_audit.add_argument("--dts", type=Path, default=None, help="Device Tree file (system.dts) for drift check")
    p_audit.add_argument("--target", default=None, help="Target FPGA preset (e.g. xc7z020, pynq-z2)")
    p_audit.add_argument("--format", choices=("text", "json", "md"), default="text", help="Output format")
    p_audit.add_argument("--strict", action="store_true", help="Exit 1 on errors")
    p_audit.add_argument("--fail-on-warn", action="store_true", help="Treat warnings as failures with --strict")

    p_gen = sub.add_parser("gen", help="Generate synchronized memmap.h, memmap.py, memmap.dtsi, and memmap.md")
    p_gen.add_argument("map", type=Path, help="Memory map JSON file")
    p_gen.add_argument("--out", type=Path, required=True, help="Output directory")
    p_gen.add_argument("--target", default=None, help="Target FPGA preset override")
    p_gen.add_argument("--format", choices=("text", "json", "md"), default="text", help="Output format")

    p_diff = sub.add_parser("diff", help="Diff base vs candidate memory map revisions")
    p_diff.add_argument("base", type=Path, help="Baseline memory map JSON")
    p_diff.add_argument("candidate", type=Path, help="Candidate memory map JSON")
    p_diff.add_argument("--target", default=None, help="Target FPGA preset override")
    p_diff.add_argument("--format", choices=("text", "json", "md"), default="text", help="Output format")
    p_diff.add_argument("--strict", action="store_true", help="Exit 2 on breaking changes")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "audit":
            mmap = load_memory_map(args.map, target_override=args.target)
            result = audit_memory_map(mmap, c_header=args.c_header, py_file=args.py_file, dts_file=args.dts)
            env = build_envelope("audit", mmap.target, result)
            print(render_output(env, args.format))
            if args.strict:
                if result["metrics"]["error_count"] > 0:
                    return 1
                if args.fail_on_warn and result["metrics"]["warning_count"] > 0:
                    return 1
            return 0

        if args.command == "gen":
            mmap = load_memory_map(args.map, target_override=args.target)
            result = generate_outputs(mmap, args.out)
            env = build_envelope("gen", mmap.target, result)
            print(render_output(env, args.format))
            return 0

        if args.command == "diff":
            base = load_memory_map(args.base, target_override=args.target)
            cand = load_memory_map(args.candidate, target_override=args.target)
            result = diff_memory_maps(base, cand)
            env = build_envelope("diff", cand.target, result)
            print(render_output(env, args.format))
            if args.strict and result["metrics"]["breaking_count"] > 0:
                return 2
            return 0

    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 1

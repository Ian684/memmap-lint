# `memmap-lint` Plan

Zero-dependency Python 3.10+ CLI for validating multi-IP FPGA SoC memory maps, IRQ assignments, register layouts, and hardware/software address drift across C headers, Python constants, and Device Tree sources.

## Commands

- `audit <map.json> [--c-header regs.h] [--py-file regs.py] [--dts system.dts] [--target xc7z020] [--format text|json|md] [--strict] [--fail-on-warn]`
- `gen <map.json> --out <dir> [--format text|json|md]`
- `diff <base.json> <cand.json> [--format text|json|md] [--strict]`

## Checks

- `MM_OVERLAP`: overlapping IP address windows
- `MM_ALIGN`: base address alignment vs region size and bus minimum alignment
- `MM_RANGE`: region outside bus aperture (e.g. Zynq-7020 `M_AXI_GP0`: `0x4000_0000..0x7FFF_FFFF`)
- `MM_IRQ_CONFLICT`: duplicate IRQ lines or out-of-range PL-PS IRQ IDs (`61..68`, `84..91`)
- `MM_REG_OVERLAP`, `MM_REG_ALIGN`, `MM_REG_OOB`: intra-IP register offset checks
- `MM_DRIFT_C`, `MM_DRIFT_PY`, `MM_DRIFT_DTS`: cross-artifact address, size, register offset, and IRQ drift checks

## Contract

Follows `schema_version = "1.0"` JSON envelope, exit codes `0` / `1` / `2`, and unified target presets (`xc7z020` / `pynq-z2`, `xc7a35t`, `xc7a100t`, `ice40up5k`, `ecp5-85f`).

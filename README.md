<!-- banner:start -->
<p align="center"><img src="docs/images/banner.png" alt="memmap-lint" width="100%"></p>
<!-- banner:end -->

# memmap-lint

`memmap-lint` is a zero-dependency Python 3.10+ CLI that audits multi-IP FPGA SoC memory maps, IRQ lines, and register tables, detects drift against C headers (`regs.h`), Python constants (`regs.py`), and Device Tree files (`system.dts`), generates synchronized SW/DT outputs, and diffs revisions for breaking ABI changes.

### Quick start

```sh
git clone https://github.com/Ian684/memmap-lint.git
cd memmap-lint

# 1. Audit a clean PYNQ-Z2 SoC map
python -m memmap_lint audit examples/pynq_z2_soc_map.json --strict

# 2. Catch overlaps, alignment, range, IRQ, and register bugs
python -m memmap_lint audit examples/buggy_soc_map.json --format md

# 3. Detect C header drift against the canonical memory map
python -m memmap_lint audit examples/pynq_z2_soc_map.json --c-header examples/drifted_regs.h --strict

# 4. Generate synchronized memmap.h, memmap.py, memmap.dtsi, and memmap.md
python -m memmap_lint gen examples/pynq_z2_soc_map.json --out build/memmap

# 5. Diff two memory map revisions (exit 2 on breaking changes with --strict)
python -m memmap_lint diff examples/pynq_z2_soc_map.json examples/buggy_soc_map.json --strict
```

## Features

- **Memory Map & IRQ Checks**: `MM_OVERLAP`, `MM_ALIGN`, `MM_RANGE`, `MM_IRQ_CONFLICT`, `MM_REG_OVERLAP`, `MM_REG_ALIGN`, `MM_REG_OOB`.
- **Cross-Artifact Drift Detection**: Parses real C `#define` macros (`MM_DRIFT_C`), Python AST constants (`MM_DRIFT_PY`), and Device Tree `reg`/`interrupts` properties (`MM_DRIFT_DTS`).
- **Synchronized Code Generation**: Emits `memmap.h`, `memmap.py`, `memmap.dtsi`, and a Markdown address map table stamped with a canonical SHA-256 fingerprint.
- **Breaking-Change Diff**: Highlights added, removed, moved, resized regions, register shifts, and IRQ changes (exit code `2` with `--strict`).
- **Built-in Targets**: `xc7z020` (`pynq-z2`), `xc7a35t` (`arty-a7-35t`), `xc7a100t` (`arty-a7-100t`), `ice40up5k`, `ecp5-85f`.
- **CI-Ready Outputs**: `--format text|json|md` with unified `schema_version: "1.0"` JSON envelope.

## Development

Requires Python 3.10 or later; standard library only.

```sh
python -m unittest discover -s tests -v
python -m compileall -q memmap_lint tests
```

## License

Copyright © 2026 Ian684. Licensed under the MIT License; see [LICENSE](LICENSE).

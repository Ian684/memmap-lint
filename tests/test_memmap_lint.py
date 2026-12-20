"""Comprehensive unit tests for memmap-lint."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from memmap_lint.audit import audit_memory_map
from memmap_lint.cli import main
from memmap_lint.diff import diff_memory_maps
from memmap_lint.gen import generate_outputs
from memmap_lint.model import load_memory_map, parse_int

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples"


class TestMemmapLint(unittest.TestCase):
    def test_parse_int_variants(self) -> None:
        self.assertEqual(parse_int("0x4000_0000"), 0x40000000)
        self.assertEqual(parse_int("64K"), 65536)
        self.assertEqual(parse_int("4KB"), 4096)
        self.assertEqual(parse_int("2MiB"), 2 * 1024 * 1024)
        self.assertEqual(parse_int(4096), 4096)
        with self.assertRaises(ValueError):
            parse_int(True)

    def test_clean_example_passes_strict(self) -> None:
        mmap = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json")
        res = audit_memory_map(mmap)
        self.assertEqual(res["status"], "pass")
        self.assertEqual(res["metrics"]["error_count"], 0)
        self.assertEqual(res["metrics"]["region_count"], 4)
        self.assertEqual(main(["audit", str(EXAMPLES / "pynq_z2_soc_map.json"), "--strict", "--format", "json"]), 0)

    def test_buggy_example_catches_all_defect_classes(self) -> None:
        mmap = load_memory_map(EXAMPLES / "buggy_soc_map.json")
        res = audit_memory_map(mmap)
        self.assertEqual(res["status"], "fail")
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("MM_OVERLAP", codes)
        self.assertIn("MM_ALIGN", codes)
        self.assertIn("MM_RANGE", codes)
        self.assertIn("MM_IRQ_CONFLICT", codes)
        self.assertIn("MM_REG_OVERLAP", codes)
        self.assertIn("MM_REG_ALIGN", codes)
        self.assertIn("MM_REG_OOB", codes)
        self.assertEqual(main(["audit", str(EXAMPLES / "buggy_soc_map.json"), "--strict"]), 1)

    def test_c_header_drift_detection(self) -> None:
        mmap = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json")
        res = audit_memory_map(mmap, c_header=EXAMPLES / "drifted_regs.h")
        self.assertEqual(res["status"], "fail")
        drift_msgs = [f["message"] for f in res["findings"] if f["code"] == "MM_DRIFT_C"]
        self.assertTrue(any("base drift" in m and "dot4_accel_0" in m for m in drift_msgs))
        self.assertTrue(any("IRQ drift" in m and "dot4_accel_0" in m for m in drift_msgs))
        self.assertTrue(any("offset drift" in m and "CYCLE_LO" in m for m in drift_msgs))

    def test_gen_roundtrip_zero_drift(self) -> None:
        mmap = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json")
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            gen_res = generate_outputs(mmap, out_dir)
            self.assertEqual(gen_res["status"], "pass")
            for name in ("memmap.h", "memmap.py", "memmap.dtsi", "memmap.md"):
                self.assertTrue((out_dir / name).exists())

            audit_res = audit_memory_map(
                mmap,
                c_header=out_dir / "memmap.h",
                py_file=out_dir / "memmap.py",
                dts_file=out_dir / "memmap.dtsi",
            )
            self.assertEqual(audit_res["status"], "pass", msg=json.dumps(audit_res["findings"], indent=2))
            self.assertEqual(audit_res["metrics"]["error_count"], 0)
            self.assertEqual(audit_res["metrics"]["warning_count"], 0)

    def test_py_and_dts_drift_detected(self) -> None:
        mmap = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            py_file = p / "regs.py"
            py_file.write_text(
                "AXI_DMA_0_BASE = 0x40400000\n"
                "DOT4_ACCEL_0_BASE = 0x43C90000\n"
                "DOT4_ACCEL_0_IRQ = 63\n"
                "AXI_GPIO_0_BASE = 0x41200000\n"
                "PERF_CTR_0_BASE = 0x43C10000\n",
                encoding="utf-8",
            )
            dts_file = p / "system.dts"
            dts_file.write_text(
                "/ {\n"
                "  amba_pl {\n"
                "    #address-cells = <1>;\n"
                "    #size-cells = <1>;\n"
                "    dot4_accel_0: dot4_accel_0@43c00000 {\n"
                "      reg = <0x43c00000 0x00020000>;\n"
                "      interrupts = <0 35 4>;\n"  # GIC 67 != 63
                "    };\n"
                "  };\n"
                "};\n",
                encoding="utf-8",
            )
            res = audit_memory_map(mmap, py_file=py_file, dts_file=dts_file)
            codes = {f["code"] for f in res["findings"] if f["severity"] == "ERROR"}
            self.assertIn("MM_DRIFT_PY", codes)
            self.assertIn("MM_DRIFT_DTS", codes)

    def test_diff_exit_code_2_on_breaking(self) -> None:
        base = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json")
        cand = load_memory_map(EXAMPLES / "buggy_soc_map.json")
        res = diff_memory_maps(base, cand)
        self.assertGreater(res["metrics"]["breaking_count"], 0)
        rc = main(["diff", str(EXAMPLES / "pynq_z2_soc_map.json"), str(EXAMPLES / "buggy_soc_map.json"), "--strict"])
        self.assertEqual(rc, 2)

    def test_diff_clean_identical(self) -> None:
        rc = main(
            [
                "diff",
                str(EXAMPLES / "pynq_z2_soc_map.json"),
                str(EXAMPLES / "pynq_z2_soc_map.json"),
                "--strict",
                "--format",
                "md",
            ]
        )
        self.assertEqual(rc, 0)

    def test_target_alias_resolution(self) -> None:
        mmap = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json", target_override="pynq-z2")
        self.assertEqual(mmap.target, "xc7z020")
        mmap_arty = load_memory_map(EXAMPLES / "pynq_z2_soc_map.json", target_override="arty-a7-35t")
        self.assertEqual(mmap_arty.target, "xc7a35t")


if __name__ == "__main__":
    unittest.main()

"""Unified FPGA target presets, bus apertures, and PL-PS IRQ ranges."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class BusAperture:
    """Address window and alignment rule for a memory-mapped bus."""

    name: str
    start: int
    end: int  # inclusive
    min_alignment: int = 0x1000  # 4 KiB default


@dataclass(frozen=True)
class DeviceSpec:
    """Unified FPGA target specification."""

    name: str
    lut: int
    ff: int
    bram: int
    dsp: int
    io: int
    default_fmax_mhz: float
    peak_bw_gbps: float
    aliases: tuple[str, ...] = ()
    default_bus: str | None = None
    buses: dict[str, BusAperture] = field(default_factory=dict)
    pl_ps_irq_ranges: tuple[tuple[int, int], ...] = ()  # inclusive GIC/IRQ ranges


ZYNQ_7020_BUSES: dict[str, BusAperture] = {
    "M_AXI_GP0": BusAperture("M_AXI_GP0", 0x4000_0000, 0x7FFF_FFFF, min_alignment=0x1000),
    "M_AXI_GP1": BusAperture("M_AXI_GP1", 0x8000_0000, 0xBFFF_FFFF, min_alignment=0x1000),
}

MICROBLAZE_BUSES: dict[str, BusAperture] = {
    "AXI4_LITE": BusAperture("AXI4_LITE", 0x4000_0000, 0x4FFF_FFFF, min_alignment=0x1000),
    "MIG_DDR": BusAperture("MIG_DDR", 0x8000_0000, 0x8FFF_FFFF, min_alignment=0x1000),
}

SOFT_SOC_BUSES: dict[str, BusAperture] = {
    "WB_PERI": BusAperture("WB_PERI", 0x0000_0000, 0xFFFF_FFFF, min_alignment=0x100),
}

DEVICE_PRESETS: dict[str, DeviceSpec] = {
    "xc7z020": DeviceSpec(
        name="xc7z020",
        lut=53200,
        ff=106400,
        bram=140,
        dsp=220,
        io=200,
        default_fmax_mhz=100.0,
        peak_bw_gbps=3.2,
        aliases=("pynq-z2", "pynq_z2", "zynq-7020", "xc7z020clg400-1"),
        default_bus="M_AXI_GP0",
        buses=ZYNQ_7020_BUSES,
        pl_ps_irq_ranges=((61, 68), (84, 91)),
    ),
    "xc7a35t": DeviceSpec(
        name="xc7a35t",
        lut=20800,
        ff=41600,
        bram=50,
        dsp=90,
        io=210,
        default_fmax_mhz=100.0,
        peak_bw_gbps=1.6,
        aliases=("arty-a7-35t", "xc7a35ticsg324-1l"),
        default_bus="AXI4_LITE",
        buses=MICROBLAZE_BUSES,
        pl_ps_irq_ranges=(),
    ),
    "xc7a100t": DeviceSpec(
        name="xc7a100t",
        lut=63400,
        ff=126800,
        bram=135,
        dsp=240,
        io=210,
        default_fmax_mhz=100.0,
        peak_bw_gbps=1.6,
        aliases=("arty-a7-100t", "xc7a100tcsg324-1"),
        default_bus="AXI4_LITE",
        buses=MICROBLAZE_BUSES,
        pl_ps_irq_ranges=(),
    ),
    "ice40up5k": DeviceSpec(
        name="ice40up5k",
        lut=5280,
        ff=5280,
        bram=30,
        dsp=8,
        io=39,
        default_fmax_mhz=48.0,
        peak_bw_gbps=0.1,
        aliases=("ice40-up5k",),
        default_bus="WB_PERI",
        buses=SOFT_SOC_BUSES,
        pl_ps_irq_ranges=(),
    ),
    "ecp5-85f": DeviceSpec(
        name="ecp5-85f",
        lut=83640,
        ff=83640,
        bram=208,
        dsp=156,
        io=365,
        default_fmax_mhz=100.0,
        peak_bw_gbps=1.6,
        aliases=("ecp5_85f", "lfe5u-85f"),
        default_bus="WB_PERI",
        buses=SOFT_SOC_BUSES,
        pl_ps_irq_ranges=(),
    ),
}

_ALIAS_MAP: dict[str, str] = {}
for _key, _spec in DEVICE_PRESETS.items():
    _ALIAS_MAP[_key.lower()] = _key
    for _alias in _spec.aliases:
        _ALIAS_MAP[_alias.lower()] = _key


def resolve_device(name: str | None) -> DeviceSpec:
    """Resolve a target name or alias to its canonical DeviceSpec."""
    if not name:
        return DEVICE_PRESETS["xc7z020"]
    norm = name.strip().lower()
    if norm in _ALIAS_MAP:
        return DEVICE_PRESETS[_ALIAS_MAP[norm]]
    supported = ", ".join(sorted(DEVICE_PRESETS))
    raise ValueError(f"Unknown target device {name!r} (supported: {supported})")

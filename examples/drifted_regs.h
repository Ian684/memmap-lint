/* Intentionally drifted C register header for pynq_z2_soc_map.json */
#ifndef PYNQ_Z2_DRIFTED_REGS_H
#define PYNQ_Z2_DRIFTED_REGS_H

#include <stdint.h>

#define AXI_DMA_0_BASE      0x40400000U
#define AXI_DMA_0_SIZE      0x00010000U
#define AXI_DMA_0_IRQ       61U

/* Drifted base address: moved by +0x10000 compared to canonical map (0x43C00000) */
#define DOT4_ACCEL_0_BASE   ((uint32_t)0x43C10000U)
#define DOT4_ACCEL_0_SIZE   0x00010000U
/* Drifted IRQ: 65 instead of 63 */
#define DOT4_ACCEL_0_IRQ    65U
/* Drifted register offset: 0x0018 instead of 0x0010 */
#define DOT4_ACCEL_0_REG_CYCLE_LO_OFFSET 0x0018U
#define DOT4_ACCEL_0_REG_CTRL_OFFSET     0x0000U

#define AXI_GPIO_0_BASE     0x41200000U
#define AXI_GPIO_0_SIZE     0x00010000U

#define PERF_CTR_0_BASE     0x43C10000U
#define PERF_CTR_0_SIZE     0x00010000U
#define PERF_CTR_0_IRQ      64U

#endif

# AES-128 FPGA Hardware Cryptography Accelerator using ZedBoard

## Project Overview

This project implements AES-128 encryption using VHDL on the ZedBoard FPGA.

The AES hardware is connected to the ARM Cortex-A9 processor through an AXI4-Lite interface.

The project also includes an AES-128 software implementation to compare hardware and software performance.

## Tools Used

- Vivado 2020.1
- Vitis 2020.1
- Cadence Xcelium
- VHDL
- C
- ZedBoard FPGA (XC7Z020)

## Project Results

- 10 out of 10 AES simulation tests passed
- 1,000 out of 1,000 FPGA encryption tests passed
- 1,000 out of 1,000 ARM software encryption tests passed
- FPGA average encryption transaction time: 4.860 microseconds
- ARM software average encryption time: 39.216 microseconds
- Measured speedup: 8.07x under the tested build settings

## FPGA Resource Utilization

- Slice LUTs: 1,177
- Slice Registers: 1,167
- Slices: 425
- Block RAM Tiles: 4.5

## FPGA Timing

- Clock frequency: 50 MHz
- Worst Negative Slack: +10.549 ns
- Timing constraints: Met

## Project Structure

- rtl/: AES-128 VHDL hardware
- simulation/: Testbench and simulation results
- ip_repo/: AXI4-Lite peripheral
- software/: ARM and FPGA benchmark programs
- vivado/: FPGA block design and constraints
- hardware/: FPGA bitstream and XSA
- docs/: Project documentation and screenshots

## Running the Project

1. Open Vivado 2020.1 and create a project for the ZedBoard XC7Z020
2. Add the custom AXI IP from ip_repo/
3. Import the block design and add the required VHDL sources
4. Generate the bitstream and export the hardware platform
5. Open Vitis 2020.1 and create a standalone ARM application
6. Add main.c and aes_software.c
7. Program the ZedBoard and run the application
8. Use the debugger to check the encryption results

## Limitations

The implementation supports AES-128 block encryption only.

The FPGA timing measurement includes AXI communication overhead.
The software comparison was measured using the development build.

## References

- NIST FIPS 197: https://doi.org/10.6028/NIST.FIPS.197-upd1
- AMD Zynq-7000 Tutorial: https://docs.amd.com/r/en-US/ug1165-zynq-embedded-design-tutorial

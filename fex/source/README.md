# HyperBridge (based on FEX-Emu) · MacRunner 1.1.5

- [fex32](fex32) is the source tree for the x86 Windows translator (s28l). It includes the Tier 2A source and table data. The shipped configuration uses `MACRUNNER_FEX32_TIER2A=0` and `MACRUNNER_FEX32_WARM=2`.
- [fex64-src](fex64-src) is the source tree for the x86-64 Windows translator (S64). The shipped configuration uses Tier 2 mode 7 and leaves global register allocation and SCCP off.

Each tree retains its FEX-Emu license and vendored component licenses. See the [MacRunner release](https://github.com/t0b1kent/macrunner-app/releases/tag/v1.1.5) for the accepted package.

The export omits local backup copies and the optional unordered_dense fuzz corpus. The vendored build inputs are retained.

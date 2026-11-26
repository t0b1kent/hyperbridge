// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// TMP1 contains the saved FPSR. Called immediately after speculative FP.
auto HBRestoreFPSR = [&]() {
  static const bool conditional=FEXCore::HBX87::Gate("MACRUNNER_HB_X87_CONDITIONAL_FPSR");
  if(conditional) {
    ARMEmitter::ForwardLabel Unchanged;
    mrs(TMP3,ARMEmitter::SystemRegister::FPSR);
    eor(ARMEmitter::Size::i64Bit,TMP3,TMP3,TMP1);
    (void)cbz(ARMEmitter::Size::i64Bit,TMP3,&Unchanged);
    msr(ARMEmitter::SystemRegister::FPSR,TMP1);
    (void)Bind(&Unchanged);
  } else {
    msr(ARMEmitter::SystemRegister::FPSR,TMP1);
  }
};

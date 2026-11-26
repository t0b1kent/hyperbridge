// SPDX-License-Identifier: MIT
// MacRunner CLAUDE-EXC 11.10.2026: реализация PE-половины журнала. Включается ОДИН раз в КОНЦЕ Module.cpp (нужны CTX, GetFrontendThreadData, Exception::...).
// Все функции — cold (на горячем пути только проверка MRJournal::On); без печати, выделений и загрузчика.
namespace FEX::Windows::MRJournal {
namespace {

inline void ExtWrite(uint64_t Idx, unsigned Off, const void* Src, size_t Bytes) {
  const auto* S = static_cast<const uint8_t*>(Src);
  while (Bytes) {
    const unsigned Slot = 1 + Off / MRJ_SLOT, In = Off % MRJ_SLOT;
    const size_t N = Bytes < MRJ_SLOT - In ? Bytes : MRJ_SLOT - In;
    memcpy(reinterpret_cast<uint8_t*>(mrj_slot0(&Ring, Idx + Slot)) + In, S, N);
    S += N; Off += static_cast<unsigned>(N); Bytes -= N;
  }
}

struct Cost {
  uint64_t T0 {mrj_now()};
  ~Cost() { __atomic_fetch_add(&CostTicks, mrj_now() - T0, __ATOMIC_RELAXED); __atomic_fetch_add(&CostCount, 1, __ATOMIC_RELAXED); }
};

inline mrj_rec* Open(unsigned Type, unsigned Slots, unsigned Flags, int32_t Status, uint32_t Aux, uint64_t& Idx) {
  Idx = mrj_claim(&Ring, Slots);
  return mrj_begin(&Ring, Idx, Type, Slots, Flags | MRJ_F_PE, Tid(), Status, Aux);
}

// Образ из состояния переводчика (то, из чего строится контекст, отдаваемый программе / принимаемый от неё).
void FromThread(mrj_ctx64& O, FEXCore::Core::InternalThreadState* T) {
  memset(&O, 0, sizeof O);
  auto& S = T->CurrentFrame->State;
  O.flags = 0x10001F; O.mxcsr = S.mxcsr;
  O.cs = 0x33; O.ds = O.es = O.gs = O.ss = 0x2b; O.fs = 0x53;
  O.eflags = CTX->ReconstructCompactedEFLAGS(T, false, nullptr, 0);
  O.rax = S.gregs[FEXCore::X86State::REG_RAX]; O.rcx = S.gregs[FEXCore::X86State::REG_RCX]; O.rdx = S.gregs[FEXCore::X86State::REG_RDX]; O.rbx = S.gregs[FEXCore::X86State::REG_RBX];
  O.rsp = S.gregs[FEXCore::X86State::REG_RSP]; O.rbp = S.gregs[FEXCore::X86State::REG_RBP]; O.rsi = S.gregs[FEXCore::X86State::REG_RSI]; O.rdi = S.gregs[FEXCore::X86State::REG_RDI];
  O.r8 = S.gregs[FEXCore::X86State::REG_R8]; O.r9 = S.gregs[FEXCore::X86State::REG_R9]; O.r10 = S.gregs[FEXCore::X86State::REG_R10]; O.r11 = S.gregs[FEXCore::X86State::REG_R11];
  O.r12 = S.gregs[FEXCore::X86State::REG_R12]; O.r13 = S.gregs[FEXCore::X86State::REG_R13]; O.r14 = S.gregs[FEXCore::X86State::REG_R14]; O.r15 = S.gregs[FEXCore::X86State::REG_R15];
  O.rip = S.rip;
  const unsigned Top = S.flags[FEXCore::X86State::X87FLAG_TOP_LOC] & 7;
  O.x87_cw = S.FCW; O.x87_sw = static_cast<uint16_t>(Top << 11); O.x87_tw = S.AbridgedFTW;
  alignas(16) __uint128_t Low[16], High[16];
  CTX->ReconstructXMMRegisters(T, Low, High);
  O.xmm_fp = mrj_fp(Low, 256);
  uint8_t St[8][10];
  for (unsigned I = 0; I < 8; ++I) memcpy(St[I], S.mm[(Top + I) & 7], 10);
  O.st_fp = mrj_fp(St, 80);
  O.ymm_fp = (::CPUFeatures && ::CPUFeatures->IsFeaturePresent(PF_AVX2_INSTRUCTIONS_AVAILABLE)) ? mrj_fp(High, 256) : 0;
}

// Образ из x64 CONTEXT (то, что программа получила или передала).
void FromContext(mrj_ctx64& O, const CONTEXT& C) {
  memset(&O, 0, sizeof O);
  O.flags = C.ContextFlags; O.mxcsr = C.MxCsr;
  O.cs = C.SegCs; O.ds = C.SegDs; O.es = C.SegEs; O.fs = C.SegFs; O.gs = C.SegGs; O.ss = C.SegSs; O.eflags = C.EFlags;
  O.dr0 = C.Dr0; O.dr1 = C.Dr1; O.dr2 = C.Dr2; O.dr3 = C.Dr3; O.dr6 = C.Dr6; O.dr7 = C.Dr7;
  O.rax = C.Rax; O.rcx = C.Rcx; O.rdx = C.Rdx; O.rbx = C.Rbx; O.rsp = C.Rsp; O.rbp = C.Rbp; O.rsi = C.Rsi; O.rdi = C.Rdi;
  O.r8 = C.R8; O.r9 = C.R9; O.r10 = C.R10; O.r11 = C.R11; O.r12 = C.R12; O.r13 = C.R13; O.r14 = C.R14; O.r15 = C.R15; O.rip = C.Rip;
  O.x87_cw = C.FltSave.ControlWord; O.x87_sw = C.FltSave.StatusWord; O.x87_tw = C.FltSave.TagWord;
  O.x87_errop = C.FltSave.ErrorOpcode; O.x87_erroff = C.FltSave.ErrorOffset; O.x87_errsel = C.FltSave.ErrorSelector;
  O.x87_dataoff = C.FltSave.DataOffset; O.x87_datasel = C.FltSave.DataSelector;
  O.xmm_fp = mrj_fp(&C.FltSave.XmmRegisters[0], 256);
  uint8_t St[8][10];
  for (unsigned I = 0; I < 8; ++I) memcpy(St[I], &C.FltSave.FloatRegisters[I], 10);
  O.st_fp = mrj_fp(St, 80);
}

}  // namespace

bool Init(const char* Env) {
  if (!Env || Env[0] != '1' || Env[1]) return false;
  mrj_register Reg {};
  const NTSTATUS Status = NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(MRJ_CLASS_REGISTER), &Reg, sizeof(Reg), nullptr);
  if (Status || Reg.version != MRJ_VERSION || !Reg.file_base || !Reg.mask) return false;
  Ring.f = reinterpret_cast<mrj_file*>(Reg.file_base);
  Ring.slots = reinterpret_cast<uint8_t*>(Reg.file_base) + MRJ_FILE_HDR;
  Ring.mask = Reg.mask;
  __atomic_fetch_or(&Ring.f->halves, 2ULL, __ATOMIC_RELAXED);
  On = 1;
  return true;
}

// X64_ORIGIN47: p0 kind|flags<<32, p1 signal16|trap16|err32,
// p2 raw guest RIP, p3 full RAX; flags bit0 generated, bit1 consumed service.
__attribute__((cold, noinline)) void WriteOrigin(uint32_t Kind, uint32_t Flags, uint64_t FaultBits, uint64_t GuestRip, uint64_t Rax, uint32_t Ser) {
  Cost JCost;
  uint64_t Idx;
  auto* Q = Open(MRJ_T_X64_ORIGIN, 1, 0, 0, Ser, Idx);
  Q->p[0] = static_cast<uint64_t>(Kind) | (static_cast<uint64_t>(Flags) << 32);
  Q->p[1] = FaultBits; Q->p[2] = GuestRip; Q->p[3] = Rax;
  mrj_commit(&Ring, Idx);
}

__attribute__((cold, noinline)) void WriteExc(const EXCEPTION_RECORD& Rec, const ThreadView& View, uint32_t Ser, bool First) {
  NoteMxcsr(View.Thread, 5);
  Cost JCost;
  uint64_t Idx;
  auto* Q = Open(MRJ_T_X64_EXC, 8, First ? MRJ_F_FIRST : 0, static_cast<int32_t>(Rec.ExceptionCode), Ser, Idx);
  Q->p[0] = static_cast<uint64_t>(Rec.ExceptionCode) | (static_cast<uint64_t>(Rec.ExceptionFlags) << 32);
  Q->p[1] = reinterpret_cast<uint64_t>(Rec.ExceptionAddress); Q->p[2] = Rec.NumberParameters; Q->p[3] = Rec.NumberParameters ? Rec.ExceptionInformation[0] : 0;
  ExtWrite(Idx, 0, &Rec, sizeof(EXCEPTION_RECORD));
  mrj_ctx64 C; FromThread(C, View.Thread);
  ExtWrite(Idx, 192, &C, sizeof C);
  mrj_commit(&Ring, Idx);
}

__attribute__((cold, noinline)) void WriteGetFP(uint32_t Mxcsr, uint32_t Fcw, uint32_t Fsw, uint32_t Ftw, const uint8_t (*X87)[10], const ThreadView& View) {
  NoteMxcsr(View.Thread, 6);
  Cost JCost;
  uint64_t Idx;
  auto* Q = Open(MRJ_T_X64_GETCTX, 5, MRJ_F_SELF, 0, 0, Idx);
  Q->p[0] = Tid(); Q->p[1] = 0x100008ULL | (0x100008ULL << 32);
  mrj_ctx64 C; FromThread(C, View.Thread);
  C.flags = 0x100008; C.mxcsr = Mxcsr; C.x87_cw = static_cast<uint16_t>(Fcw); C.x87_sw = static_cast<uint16_t>(Fsw); C.x87_tw = static_cast<uint8_t>(Ftw);
  C.st_fp = mrj_fp(X87, 80);
  ExtWrite(Idx, 0, &C, sizeof C);
  mrj_commit(&Ring, Idx);
}

__attribute__((cold, noinline)) void WriteAbsorb(uint32_t Reason, uint64_t FaultAddress, uint64_t GuestRip, uint32_t Protect, uint32_t Access, uint32_t Decision) {
  { auto CA = GetCPUArea(); if (CA.Area) NoteMxcsr(CA.ThreadState(), 4); }
  Cost JCost;
  uint64_t Idx;
  auto* Q = Open(MRJ_T_ABSORB_P, 2, 0, 0, Decision, Idx);
  Q->p[0] = Reason; Q->p[1] = FaultAddress; Q->p[2] = GuestRip; Q->p[3] = static_cast<uint64_t>(Protect) | (static_cast<uint64_t>(Access) << 32);
  mrj_commit(&Ring, Idx);
}

__attribute__((cold, noinline)) void Mark(const char* Tag16, uint32_t Code, bool Sync) {
  uint64_t Idx;
  auto* Q = Open(MRJ_T_MARK, 1, 0, 0, static_cast<uint32_t>(CostCount), Idx);
  Q->p[3] = CostTicks;
  char Tag[16] {};
  for (unsigned I = 0; I < 15 && Tag16[I]; ++I) Tag[I] = Tag16[I];
  memcpy(&Q->p[0], Tag, 16); Q->p[2] = Code;   // p3 = тики CNTVCT, потраченные PE-половиной на записи; aux = число записей
  mrj_commit(&Ring, Idx);
  if (Sync) {
    mrj_sync S {};
    memcpy(S.tag, Tag, 16); S.code = Code;
    NtQuerySystemInformation(static_cast<SYSTEM_INFORMATION_CLASS>(MRJ_CLASS_SYNC), &S, sizeof(S), nullptr);
  }
}

// ---- контекст применён к потоку (SyncThreadContext): Set / Continue / возобновление. Свой serial — продолжение после исключения (43), иначе Set (41).
__attribute__((cold, noinline)) void ApplyDone(const mrj_ctx64& Before, const CONTEXT& Given, uint32_t FlagsIn, FEXCore::Core::InternalThreadState* T) {
  Cost JCost;
  NoteMxcsr(T, 2);
  mrj_ctx64 After; FromThread(After, T);
  After.cs = Given.SegCs; After.ds = Given.SegDs; After.es = Given.SegEs; After.fs = Given.SegFs; After.gs = Given.SegGs; After.ss = Given.SegSs;
  After.dr0 = Given.Dr0; After.dr1 = Given.Dr1; After.dr2 = Given.Dr2; After.dr3 = Given.Dr3; After.dr6 = Given.Dr6; After.dr7 = Given.Dr7;
  After.flags = FlagsIn;
  uint32_t Ser = 0;
  if (auto* D = GetFrontendThreadData(T)) { Ser = D->JournalSerial; D->JournalSerial = 0; }
  uint64_t Idx;
  if (Ser) {
    Open(MRJ_T_X64_CONT, 5, MRJ_F_SELF, 0, Ser, Idx);
    ExtWrite(Idx, 0, &After, sizeof After);
  } else {
    auto* Q = Open(MRJ_T_X64_SETCTX, 9, MRJ_F_SELF, 0, 0, Idx);
    Q->p[0] = Tid(); Q->p[1] = FlagsIn;
    ExtWrite(Idx, 0, &Before, sizeof Before);
    ExtWrite(Idx, 256, &After, sizeof After);
  }
  mrj_commit(&Ring, Idx);
}

__attribute__((cold, noinline)) void NoteMxcsr(FEXCore::Core::InternalThreadState* T, uint32_t Cause) {
  if (!On || !T) return;
  auto* D = GetFrontendThreadData(T);
  if (!D) return;
  const auto& F = *T->CurrentFrame;
  const uint32_t Cur = F.State.mxcsr, Seq = F.MxcsrTraceSeq;
  const bool First = !D->JournalMxcsrInit;
  const bool SeqChanged = Seq != D->JournalMxcsrSeq;
  const bool CtlChanged = ((Cur ^ D->JournalMxcsrSeen) & 0xffc0u) != 0;
  if (!First && !SeqChanged && !CtlChanged) return;
  Cost JCost;
  uint64_t Idx;
  auto* Q = Open(MRJ_T_X64_MXCSR, 1, MRJ_F_SELF, 0, F.MxcsrTraceOld, Idx);
  Q->p[0] = static_cast<uint64_t>(First ? 7U : Cause) | (static_cast<uint64_t>(F.MxcsrTraceKind) << 8) | (SeqChanged ? 1ULL << 16 : 0) | (CtlChanged ? 1ULL << 17 : 0) | (static_cast<uint64_t>(F.MxcsrTraceNew) << 32);
  Q->p[1] = D->JournalMxcsrInit ? D->JournalMxcsrSeen : 0xffffffffULL;
  Q->p[2] = Cur;
  Q->p[3] = SeqChanged ? F.MxcsrTraceRip : 0;
  mrj_commit(&Ring, Idx);
  D->JournalMxcsrInit = true; D->JournalMxcsrSeen = Cur; D->JournalMxcsrSeq = Seq;
}

__attribute__((cold, noinline)) void Snapshot(mrj_ctx64& Out, FEXCore::Core::InternalThreadState* T) { NoteMxcsr(T, 1); FromThread(Out, T); }

}  // namespace FEX::Windows::MRJournal

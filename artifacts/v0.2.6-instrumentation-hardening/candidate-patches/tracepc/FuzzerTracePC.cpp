//===- FuzzerTracePC.cpp - PC tracing--------------------------------------===//
//
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//
//===----------------------------------------------------------------------===//
// Trace PCs.
// This module implements __sanitizer_cov_trace_pc_guard[_init],
// the callback required for -fsanitize-coverage=trace-pc-guard instrumentation.
//
//===----------------------------------------------------------------------===//

#include "FuzzerTracePC.h"
#include "FuzzerBuiltins.h"
#include "FuzzerBuiltinsMsvc.h"
#include "FuzzerCorpus.h"
#include "FuzzerDefs.h"
#include "FuzzerDictionary.h"
#include "FuzzerExtFunctions.h"
#include "FuzzerIO.h"
#include "FuzzerPlatform.h"
#include "FuzzerUtil.h"
#include "FuzzerValueBitMap.h"
#include "HardenedRangeValidation.h"
#include <new>
#include <set>
#include <vector>
#if LIBFUZZER_WINDOWS
#include <windows.h>
#endif

// Used by -fsanitize-coverage=stack-depth to track stack depth
ATTRIBUTES_INTERFACE_TLS_INITIAL_EXEC uintptr_t __sancov_lowest_stack;

namespace fuzzer {

TracePC TPC;

size_t TracePC::GetTotalPCCoverage() {
  return ObservedPCs.size();
}


namespace {

inline bool CheckedAddSize(size_t A, size_t B, size_t &Out) {
  if (A > SIZE_MAX - B) return false;
  Out = A + B;
  return true;
}

inline uintptr_t AddrOf(const void *P) {
  return reinterpret_cast<uintptr_t>(P);
}

// Address validity check: ensure every byte in [Start, Stop) belongs to
// committed Windows pages with suitable protection. Pure numeric validation
// cannot prove an address is mapped; this check prevents dereferencing or
// clearing fabricated/unmapped ranges on the supported platform.
bool IsAddressRangeUsable(uintptr_t Start, uintptr_t Stop, bool Writable) {
  if (Start == Stop) return true;
  if (Stop <= Start) return false;
#if LIBFUZZER_WINDOWS
  uintptr_t Cur = Start;
  while (Cur < Stop) {
    MEMORY_BASIC_INFORMATION MBI;
    SIZE_T Got = VirtualQuery(reinterpret_cast<LPCVOID>(Cur), &MBI, sizeof(MBI));
    if (Got == 0) return false;
    if (MBI.State != MEM_COMMIT) return false;
    DWORD Prot = MBI.Protect & 0xFF;
    if (MBI.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
    bool Readable = (Prot == PAGE_READONLY || Prot == PAGE_READWRITE ||
                     Prot == PAGE_WRITECOPY || Prot == PAGE_EXECUTE_READ ||
                     Prot == PAGE_EXECUTE_READWRITE ||
                     Prot == PAGE_EXECUTE_WRITECOPY);
    bool WritableProt = (Prot == PAGE_READWRITE || Prot == PAGE_WRITECOPY ||
                         Prot == PAGE_EXECUTE_READWRITE ||
                         Prot == PAGE_EXECUTE_WRITECOPY);
    if (!Readable) return false;
    if (Writable && !WritableProt) return false;
    uintptr_t RegionBase = reinterpret_cast<uintptr_t>(MBI.BaseAddress);
    uintptr_t RegionEnd = RegionBase + MBI.RegionSize;
    if (RegionEnd <= Cur) return false; // malformed query/non-progress
    if (RegionEnd >= Stop) return true;
    Cur = RegionEnd;
  }
  return true;
#else
  (void)Writable;
  return true; // non-Windows contract is defined by caller instrumentation
#endif
}

} // namespace

// Validate that module regions form a contiguous, ordered, non-empty partition
// of [base, base + totalLength) without pointer relational comparisons.
bool TracePC::ValidateModuleRegions(const Module &M, uintptr_t &OutStart,
                                   uintptr_t &OutStop, size_t &OutSize) {
  if (!M.Regions || M.NumRegions == 0 ||
      M.NumRegions > v26::kMaxRegionsPerModule)
    return false;
  uintptr_t Base = AddrOf(M.Regions[0].Start);
  size_t Offset = 0;
  for (size_t r = 0; r < M.NumRegions; r++) {
    uintptr_t RS = AddrOf(M.Regions[r].Start);
    uintptr_t RE = AddrOf(M.Regions[r].Stop);
    if (RS == 0 || RE <= RS) return false;
    uintptr_t Expected = Base + Offset;
    if (Expected < Base || RS != Expected) return false; // overflow/order/gap
    size_t Len = static_cast<size_t>(RE - RS);
    size_t Next = 0;
    if (!CheckedAddSize(Offset, Len, Next)) return false;
    if (Next > v26::kMaxCounterRangeBytes) return false;
    Offset = Next;
  }
  uintptr_t End = Base + Offset;
  if (End < Base) return false;
  OutStart = Base;
  OutStop = End;
  OutSize = Offset;
  return true;
}

const char *TracePC::LayoutErrorText() const {
  return v26::RangeStatusName(LayoutError);
}

void TracePC::HandleInline8bitCountersInit(uint8_t *Start, uint8_t *Stop) {
  uintptr_t S = AddrOf(Start);
  uintptr_t E = AddrOf(Stop);
  if (S == E) return; // empty registration is a safe no-op
  if (LayoutError != 0) return; // already rejected; keep first error
  if (LayoutFinalized) {
    if (!LayoutValid) return;
    LayoutError = v26::RS_ERR_INIT_ORDER;
    LayoutValid = false;
    return;
  }
  if (NumModules >= v26::kMaxModules) {
    LayoutError = v26::RS_ERR_TOO_MANY_MODULES;
    return;
  }
  if (NumModules > 0) {
    uintptr_t LastS = AddrOf(Modules[NumModules - 1].Start());
    uintptr_t LastE = AddrOf(Modules[NumModules - 1].Stop());
    if (LastS == S && LastE == E) return; // identical duplicate callback
    if (LastS == S) { LayoutError = v26::RS_ERR_INIT_ORDER; return; }
  }
  v26::CounterRangePlan Plan;
  int Status = v26::ValidateCounterRange(S, E, PageSize(), Plan);
  if (Status != v26::RS_OK) { LayoutError = Status; return; }
  if (Plan.empty) return;
  if (!IsAddressRangeUsable(S, E, /*Writable=*/true)) {
    LayoutError = v26::RS_ERR_UNMAPPED_RANGE;
    return;
  }

  Module &M = Modules[NumModules];
  Module::Region *Regions = new (std::nothrow) Module::Region[Plan.regionCount];
  if (!Regions) { LayoutError = v26::RS_ERR_REGION_COUNT; return; }
  size_t R = 0;
  size_t Off = 0;
  auto AddRegion = [&](size_t Len, bool Full) {
    uint8_t *RS = Start + Off;
    Regions[R++] = {RS, RS + Len, true, Full};
    Off += Len;
  };
  bool FirstFull = (Plan.firstLen == Plan.pageSize) &&
                   (static_cast<size_t>(S % Plan.pageSize) == 0);
  AddRegion(Plan.firstLen, FirstFull);
  for (size_t P = 0; P < Plan.fullPages; P++) AddRegion(Plan.pageSize, true);
  if (Plan.lastLen) AddRegion(Plan.lastLen, false);
  if (R != Plan.regionCount || Off != Plan.length) {
    delete[] Regions;
    LayoutError = v26::RS_ERR_REGION_LIST;
    return;
  }
  size_t NewTotal = 0;
  if (!CheckedAddSize(NumInline8bitCounters, Plan.length, NewTotal)) {
    delete[] Regions;
    LayoutError = v26::RS_ERR_RANGE_TOO_LARGE;
    return;
  }
  M.Regions = Regions;
  M.NumRegions = R;
  NumInline8bitCounters = NewTotal;
  NumModules++;
}

void TracePC::HandlePCsInit(const uintptr_t *Start, const uintptr_t *Stop) {
  uintptr_t S = AddrOf(Start);
  uintptr_t E = AddrOf(Stop);
  if (S == E) return; // empty registration is a safe no-op
  if (LayoutError != 0) return;
  if (LayoutFinalized) {
    if (!LayoutValid) return;
    LayoutError = v26::RS_ERR_INIT_ORDER;
    LayoutValid = false;
    return;
  }
  if (NumPCTables >= v26::kMaxPCTables) {
    LayoutError = v26::RS_ERR_TOO_MANY_PCTABLES;
    return;
  }
  if (NumPCTables > 0 &&
      AddrOf(ModulePCTable[NumPCTables - 1].Start) == S) {
    if (AddrOf(ModulePCTable[NumPCTables - 1].Stop) == E) return;
    LayoutError = v26::RS_ERR_INIT_ORDER;
    return;
  }
  v26::PCRangePlan Plan;
  int Status = v26::ValidatePCRange(S, E, Plan);
  if (Status != v26::RS_OK) { LayoutError = Status; return; }
  if (Plan.empty) return;
  if (!IsAddressRangeUsable(S, E, /*Writable=*/false)) {
    LayoutError = v26::RS_ERR_UNMAPPED_RANGE;
    return;
  }
  size_t NewTotal = 0;
  if (!CheckedAddSize(NumPCsInPCTables, Plan.entries, NewTotal)) {
    LayoutError = v26::RS_ERR_PC_TOO_LARGE;
    return;
  }
  ModulePCTable[NumPCTables].Start =
      reinterpret_cast<const PCTableEntry *>(Start);
  ModulePCTable[NumPCTables].Stop =
      reinterpret_cast<const PCTableEntry *>(Stop);
  NumPCTables++;
  NumPCsInPCTables = NewTotal;
}

bool TracePC::FinalizeLayout() {
  if (LayoutFinalized) return LayoutValid;
  LayoutFinalized = true;
  LayoutValid = false;
  if (LayoutError != 0) return false;
  if (NumModules == 0 && NumPCTables == 0) {
    LayoutValid = true;
    return true;
  }
  // Layout contract: modules and PC tables are paired one-to-one.
  if (NumModules != NumPCTables || NumModules > v26::kMaxModules ||
      NumPCTables > v26::kMaxPCTables) {
    LayoutError = v26::RS_ERR_MODULE_TABLE_MISMATCH;
    return false;
  }
  std::vector<size_t> Excess(NumModules, 0);
  std::vector<size_t> RawSizes(NumModules, 0);
  // Validation pass: no mutations until every module pair is proven valid.
  for (size_t i = 0; i < NumModules; i++) {
    Module &M = Modules[i];
    uintptr_t RawStart = 0, RawStop = 0;
    size_t RawSize = 0;
    if (!ValidateModuleRegions(M, RawStart, RawStop, RawSize)) {
      LayoutError = v26::RS_ERR_REGION_LIST;
      return false;
    }
    uintptr_t PS = AddrOf(ModulePCTable[i].Start);
    uintptr_t PE = AddrOf(ModulePCTable[i].Stop);
    if (PS == 0 || PE <= PS || ((PE - PS) % 16) != 0) {
      LayoutError = v26::RS_ERR_MODULE_TABLE_MISMATCH;
      return false;
    }
    size_t PCEntries = static_cast<size_t>((PE - PS) / 16);
    if (PCEntries > v26::kMaxPCTableEntries) {
      LayoutError = v26::RS_ERR_PC_TOO_LARGE;
      return false;
    }
    v26::PaddingPlan Pad;
    int Status = v26::ValidateGnuLdPaddingContract(
        RawStart, RawStop, RawSize, PCEntries, Pad);
    if (Status != v26::RS_OK) {
      LayoutError = Status;
      return false;
    }
    if (Pad.hasPadding) {
      const auto &Last = M.Regions[M.NumRegions - 1];
      uintptr_t LS = AddrOf(Last.Start);
      uintptr_t LE = AddrOf(Last.Stop);
      if (LE <= LS) { LayoutError = v26::RS_ERR_REGION_LIST; return false; }
      size_t LastLen = static_cast<size_t>(LE - LS);
      if (LastLen < Pad.excess) {
        LayoutError = v26::RS_ERR_LAST_REGION_TOO_SMALL;
        return false;
      }
    }
    Excess[i] = Pad.excess;
    RawSizes[i] = RawSize;
  }
  // Apply validated trims only after all module pairs passed.
  for (size_t i = 0; i < NumModules; i++) {
    size_t ExcessBytes = Excess[i];
    if (ExcessBytes == 0) continue;
    Module &M = Modules[i];
    Module::Region &Last = M.Regions[M.NumRegions - 1];
    uintptr_t LS = AddrOf(Last.Start);
    uintptr_t LE = AddrOf(Last.Stop);
    size_t LastLen = static_cast<size_t>(LE - LS);
    if (ExcessBytes > LastLen) {
      LayoutError = v26::RS_ERR_LAST_REGION_TOO_SMALL;
      return false;
    }
    if (ExcessBytes == LastLen) {
      // Zero-length tail region: remove it rather than keeping an empty region.
      M.NumRegions--;
    } else {
      Last.Stop = Last.Start + (LastLen - ExcessBytes);
    }
    if (NumInline8bitCounters < ExcessBytes) {
      LayoutError = v26::RS_ERR_COUNTER_PC_DEFICIT;
      return false;
    }
    NumInline8bitCounters -= ExcessBytes;
  }
  // Post-trim verification: every module equals its PC table exactly.
  size_t TotalCounters = 0;
  for (size_t i = 0; i < NumModules; i++) {
    Module &M = Modules[i];
    uintptr_t RawStart = 0, RawStop = 0;
    size_t RawSize = 0;
    if (!ValidateModuleRegions(M, RawStart, RawStop, RawSize)) {
      LayoutError = v26::RS_ERR_REGION_LIST;
      return false;
    }
    uintptr_t PS = AddrOf(ModulePCTable[i].Start);
    uintptr_t PE = AddrOf(ModulePCTable[i].Stop);
    size_t PCEntries = static_cast<size_t>((PE - PS) / 16);
    if (RawSize != PCEntries) {
      LayoutError = v26::RS_ERR_MODULE_TABLE_MISMATCH;
      return false;
    }
    if (!CheckedAddSize(TotalCounters, RawSize, TotalCounters)) {
      LayoutError = v26::RS_ERR_RANGE_TOO_LARGE;
      return false;
    }
  }
  if (TotalCounters != NumPCsInPCTables ||
      NumInline8bitCounters != TotalCounters) {
    LayoutError = v26::RS_ERR_MODULE_TABLE_MISMATCH;
    return false;
  }
  LayoutValid = true;
  return true;
}

void TracePC::ResetMaps() {
  if (!FinalizeLayout()) {
    RawPrint("ERROR: hardened libFuzzer coverage layout rejected: ");
    RawPrint(LayoutErrorText());
    RawPrint("\n");
    _Exit(1);
  }
  if (ExtraCountersValidate() != 0) {
    RawPrint("ERROR: hardened libFuzzer extra counters rejected: ");
    RawPrint(ExtraCountersError());
    RawPrint("\n");
    _Exit(1);
  }
  ValueProfileMap.Reset();
  ClearExtraCounters();
  ClearInlineCounters();
}

void TracePC::PrintModuleInfo() {
  if (!FinalizeLayout()) {
    Printf("ERROR: hardened libFuzzer coverage layout rejected: %s\n",
           LayoutErrorText());
    _Exit(1);
  }
  if (ExtraCountersValidate() != 0) {
    Printf("ERROR: hardened libFuzzer extra counters rejected: %s\n",
           ExtraCountersError());
    _Exit(1);
  }
  if (NumModules) {
    Printf("INFO: Loaded %zd modules   (%zd inline 8-bit counters): ",
           NumModules, NumInline8bitCounters);
    for (size_t i = 0; i < NumModules; i++)
      Printf("%zd [%p, %p), ", Modules[i].Size(), Modules[i].Start(),
             Modules[i].Stop());
    Printf("\n");
  }
  if (NumPCTables) {
    Printf("INFO: Loaded %zd PC tables (%zd PCs): ", NumPCTables,
           NumPCsInPCTables);
    for (size_t i = 0; i < NumPCTables; i++) {
      size_t Entries = static_cast<size_t>(
          (AddrOf(ModulePCTable[i].Stop) - AddrOf(ModulePCTable[i].Start)) / 16);
      Printf("%zd [%p,%p), ", Entries, ModulePCTable[i].Start,
             ModulePCTable[i].Stop);
    }
    Printf("\n");
  }
  if (size_t NumExtraCounters = ExtraCountersLogicalCount())
    Printf("INFO: %zd Extra Counters\n", NumExtraCounters);

  size_t MaxFeatures = CollectFeatures([](uint32_t) {});
  if (MaxFeatures > std::numeric_limits<uint32_t>::max())
    Printf("WARNING: The coverage PC tables may produce up to %zu features.\n"
           "This exceeds the maximum 32-bit value. Some features may be\n"
           "ignored, and fuzzing may become less precise. If possible,\n"
           "consider refactoring the fuzzer into several smaller fuzzers\n"
           "linked against only a portion of the current target.\n",
           MaxFeatures);
}

ATTRIBUTE_NO_SANITIZE_ALL
void TracePC::HandleCallerCallee(uintptr_t Caller, uintptr_t Callee) {
  const uintptr_t kBits = 12;
  const uintptr_t kMask = (1 << kBits) - 1;
  uintptr_t Idx = (Caller & kMask) | ((Callee & kMask) << kBits);
  ValueProfileMap.AddValueModPrime(Idx);
}

/// \return the address of the previous instruction.
/// Note: the logic is copied from `sanitizer_common/sanitizer_stacktrace.h`
inline ALWAYS_INLINE uintptr_t GetPreviousInstructionPc(uintptr_t PC) {
#if defined(__arm__)
  // T32 (Thumb) branch instructions might be 16 or 32 bit long,
  // so we return (pc-2) in that case in order to be safe.
  // For A32 mode we return (pc-4) because all instructions are 32 bit long.
  return (PC - 3) & (~1);
#elif defined(__sparc__) || defined(__mips__)
  return PC - 8;
#elif defined(__riscv__)
  return PC - 2;
#elif defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)
  return PC - 1;
#else
  return PC - 4;
#endif
}

/// \return the address of the next instruction.
/// Note: the logic is copied from `sanitizer_common/sanitizer_stacktrace.cpp`
ALWAYS_INLINE uintptr_t TracePC::GetNextInstructionPc(uintptr_t PC) {
#if defined(__mips__)
  return PC + 8;
#elif defined(__powerpc__) || defined(__sparc__) || defined(__arm__) ||        \
    defined(__aarch64__) || defined(__loongarch__)
  return PC + 4;
#else
  return PC + 1;
#endif
}

void TracePC::UpdateObservedPCs() {
  if (!FinalizeLayout() || !LayoutValid) return;
  std::vector<uintptr_t> CoveredFuncs;
  auto ObservePC = [&](const PCTableEntry *TE) {
    if (ObservedPCs.insert(TE).second && DoPrintNewPCs) {
      PrintPC("\tNEW_PC: %p %F %L", "\tNEW_PC: %p",
              GetNextInstructionPc(TE->PC));
      Printf("\n");
    }
  };

  auto Observe = [&](const PCTableEntry *TE) {
    if (PcIsFuncEntry(TE))
      if (++ObservedFuncs[TE->PC] == 1 && NumPrintNewFuncs)
        CoveredFuncs.push_back(TE->PC);
    ObservePC(TE);
  };

  if (NumPCsInPCTables && NumInline8bitCounters == NumPCsInPCTables) {
    const size_t NumPairs = Min(NumModules, NumPCTables);
    for (size_t i = 0; i < NumPairs; i++) {
      auto &M = Modules[i];
      const auto &T = ModulePCTable[i];
      uintptr_t TS = AddrOf(T.Start);
      uintptr_t TE = AddrOf(T.Stop);
      if (TE <= TS || ((TE - TS) % 16) != 0) continue;
      size_t PCEntries = static_cast<size_t>((TE - TS) / 16);
      uintptr_t MS = AddrOf(M.Start());
      size_t MSize = M.Size();
      if (MSize != PCEntries) continue; // validated layout should match
      for (size_t r = 0; r < M.NumRegions; r++) {
        auto &R = M.Regions[r];
        if (!R.Enabled) continue;
        uintptr_t RS = AddrOf(R.Start);
        uintptr_t RE = AddrOf(R.Stop);
        if (RE <= RS) continue;
        for (uintptr_t P = RS; P < RE; P++) {
          uint8_t *Byte = reinterpret_cast<uint8_t *>(P);
          if (*Byte) {
            size_t Idx = static_cast<size_t>(P - MS);
            if (Idx < PCEntries) Observe(T.Start + Idx);
          }
        }
      }
    }
  }

  for (size_t i = 0, N = Min(CoveredFuncs.size(), NumPrintNewFuncs); i < N;
       i++) {
    Printf("\tNEW_FUNC[%zd/%zd]: ", i + 1, CoveredFuncs.size());
    PrintPC("%p %F %L", "%p", GetNextInstructionPc(CoveredFuncs[i]));
    Printf("\n");
  }
}

uintptr_t TracePC::PCTableEntryIdx(const PCTableEntry *TE) {
  if (!LayoutValid) return 0;
  uintptr_t Target = AddrOf(TE);
  size_t TotalTEs = 0;
  for (size_t i = 0; i < NumPCTables; i++) {
    const auto &M = ModulePCTable[i];
    uintptr_t S = AddrOf(M.Start);
    uintptr_t E = AddrOf(M.Stop);
    if (E <= S) continue;
    size_t Size = static_cast<size_t>((E - S) / 16);
    if (Target >= S && Target < E) {
      return TotalTEs + static_cast<size_t>((Target - S) / 16);
    }
    TotalTEs += Size;
  }
  return 0;
}

const TracePC::PCTableEntry *TracePC::PCTableEntryByIdx(uintptr_t Idx) {
  if (!LayoutValid) return nullptr;
  for (size_t i = 0; i < NumPCTables; i++) {
    auto &M = ModulePCTable[i];
    uintptr_t S = AddrOf(M.Start);
    uintptr_t E = AddrOf(M.Stop);
    if (E <= S) continue;
    size_t Size = static_cast<size_t>((E - S) / 16);
    if (Idx < Size) return &M.Start[Idx];
    Idx -= Size;
  }
  return nullptr;
}

static std::string GetModuleName(uintptr_t PC) {
  char ModulePathRaw[4096] = "";  // What's PATH_MAX in portable C++?
  void *OffsetRaw = nullptr;
  if (!EF->__sanitizer_get_module_and_offset_for_pc(
      reinterpret_cast<void *>(PC), ModulePathRaw,
      sizeof(ModulePathRaw), &OffsetRaw))
    return "";
  return ModulePathRaw;
}

template<class CallBack>
void TracePC::IterateCoveredFunctions(CallBack CB) {
  if (!FinalizeLayout() || !LayoutValid) return;
  for (size_t i = 0; i < NumPCTables; i++) {
    auto &M = ModulePCTable[i];
    uintptr_t S = AddrOf(M.Start);
    uintptr_t E = AddrOf(M.Stop);
    if (E <= S || ((E - S) % 16) != 0) continue;
    size_t Entries = static_cast<size_t>((E - S) / 16);
    if (Entries == 0) continue;
    auto ModuleName = GetModuleName(M.Start->PC);
    size_t NextIdx = 0;
    while (NextIdx < Entries) {
      size_t FeIdx = NextIdx;
      const PCTableEntry *FE = M.Start + FeIdx;
      if (!PcIsFuncEntry(FE)) { NextIdx++; continue; }
      do {
        NextIdx++;
      } while (NextIdx < Entries && !(PcIsFuncEntry(M.Start + NextIdx)));
      CB(FE, M.Start + NextIdx, ObservedFuncs[FE->PC]);
    }
  }
}

void TracePC::SetFocusFunction(const std::string &FuncName) {
  // This function should be called once.
  assert(!FocusFunctionCounterPtr);
  // "auto" is not a valid function name. If this function is called with "auto"
  // that means the auto focus functionality failed.
  if (FuncName.empty() || FuncName == "auto")
    return;
  const size_t NumPairs = Min(NumModules, NumPCTables);
  for (size_t M = 0; M < NumPairs; M++) {
    auto &PCTE = ModulePCTable[M];
    uintptr_t S = AddrOf(PCTE.Start);
    uintptr_t E = AddrOf(PCTE.Stop);
    if (E <= S || ((E - S) % 16) != 0) continue;
    size_t N = static_cast<size_t>((E - S) / 16);
    for (size_t I = 0; I < N; I++) {
      if (!(PcIsFuncEntry(&PCTE.Start[I]))) continue;  // not a function entry.
      auto Name = DescribePC("%F", GetNextInstructionPc(PCTE.Start[I].PC));
      if (Name.size() >= 3 && Name[0] == 'i' && Name[1] == 'n' && Name[2] == ' ')
        Name = Name.substr(3, std::string::npos);
      if (FuncName != Name) continue;
      if (M >= NumModules || I >= Modules[M].Size()) continue;
      Printf("INFO: Focus function is set to '%s'\n", Name.c_str());
      FocusFunctionCounterPtr = Modules[M].Start() + I;
      return;
    }
  }

  Printf("ERROR: Failed to set focus function. Make sure the function name is "
         "valid (%s) and symbolization is enabled.\n", FuncName.c_str());
  exit(1);
}

bool TracePC::ObservedFocusFunction() {
  return FocusFunctionCounterPtr && *FocusFunctionCounterPtr;
}

void TracePC::PrintCoverage(bool PrintAllCounters) {
  if (!EF->__sanitizer_symbolize_pc ||
      !EF->__sanitizer_get_module_and_offset_for_pc) {
    Printf("INFO: __sanitizer_symbolize_pc or "
           "__sanitizer_get_module_and_offset_for_pc is not available,"
           " not printing coverage\n");
    return;
  }
  Printf(PrintAllCounters ? "FULL COVERAGE:\n" : "COVERAGE:\n");
  auto CoveredFunctionCallback = [&](const PCTableEntry *First,
                                     const PCTableEntry *Last,
                                     uintptr_t Counter) {
    assert(First < Last);
    auto VisualizePC = GetNextInstructionPc(First->PC);
    std::string FileStr = DescribePC("%s", VisualizePC);
    if (!IsInterestingCoverageFile(FileStr))
      return;
    std::string FunctionStr = DescribePC("%F", VisualizePC);
    if (FunctionStr.find("in ") == 0)
      FunctionStr = FunctionStr.substr(3);
    std::string LineStr = DescribePC("%l", VisualizePC);
    size_t NumEdges = Last - First;
    std::vector<uintptr_t> UncoveredPCs;
    std::vector<uintptr_t> CoveredPCs;
    for (auto TE = First; TE < Last; TE++)
      if (!ObservedPCs.count(TE))
        UncoveredPCs.push_back(TE->PC);
      else
        CoveredPCs.push_back(TE->PC);

    if (PrintAllCounters) {
      Printf("U");
      for (auto PC : UncoveredPCs)
        Printf(DescribePC(" %l", GetNextInstructionPc(PC)).c_str());
      Printf("\n");

      Printf("C");
      for (auto PC : CoveredPCs)
        Printf(DescribePC(" %l", GetNextInstructionPc(PC)).c_str());
      Printf("\n");
    } else {
      Printf("%sCOVERED_FUNC: hits: %zd", Counter ? "" : "UN", Counter);
      Printf(" edges: %zd/%zd", NumEdges - UncoveredPCs.size(), NumEdges);
      Printf(" %s %s:%s\n", FunctionStr.c_str(), FileStr.c_str(),
             LineStr.c_str());
      if (Counter)
        for (auto PC : UncoveredPCs)
          Printf("  UNCOVERED_PC: %s\n",
                 DescribePC("%s:%l", GetNextInstructionPc(PC)).c_str());
    }
  };

  IterateCoveredFunctions(CoveredFunctionCallback);
}

// Value profile.
// We keep track of various values that affect control flow.
// These values are inserted into a bit-set-based hash map.
// Every new bit in the map is treated as a new coverage.
//
// For memcmp/strcmp/etc the interesting value is the length of the common
// prefix of the parameters.
// For cmp instructions the interesting value is a XOR of the parameters.
// The interesting value is mixed up with the PC and is then added to the map.

ATTRIBUTE_NO_SANITIZE_ALL
void TracePC::AddValueForMemcmp(void *caller_pc, const void *s1, const void *s2,
                                size_t n, bool StopAtZero) {
  if (!n) return;
  size_t Len = std::min(n, Word::GetMaxSize());
  const uint8_t *A1 = reinterpret_cast<const uint8_t *>(s1);
  const uint8_t *A2 = reinterpret_cast<const uint8_t *>(s2);
  uint8_t B1[Word::kMaxSize];
  uint8_t B2[Word::kMaxSize];
  // Copy the data into locals in this non-msan-instrumented function
  // to avoid msan complaining further.
  size_t Hash = 0;  // Compute some simple hash of both strings.
  for (size_t i = 0; i < Len; i++) {
    B1[i] = A1[i];
    B2[i] = A2[i];
    size_t T = B1[i];
    Hash ^= (T << 8) | B2[i];
  }
  size_t I = 0;
  uint8_t HammingDistance = 0;
  for (; I < Len; I++) {
    if (B1[I] != B2[I] || (StopAtZero && B1[I] == 0)) {
      HammingDistance = static_cast<uint8_t>(Popcountll(B1[I] ^ B2[I]));
      break;
    }
  }
  size_t PC = reinterpret_cast<size_t>(caller_pc);
  size_t Idx = (PC & 4095) | (I << 12);
  Idx += HammingDistance;
  ValueProfileMap.AddValue(Idx);
  TORCW.Insert(Idx ^ Hash, Word(B1, Len), Word(B2, Len));
}

template <class T>
ATTRIBUTE_TARGET_POPCNT ALWAYS_INLINE
ATTRIBUTE_NO_SANITIZE_ALL
void TracePC::HandleCmp(uintptr_t PC, T Arg1, T Arg2) {
  uint64_t ArgXor = Arg1 ^ Arg2;
  if (sizeof(T) == 4)
      TORC4.Insert(ArgXor, Arg1, Arg2);
  else if (sizeof(T) == 8)
      TORC8.Insert(ArgXor, Arg1, Arg2);
  uint64_t HammingDistance = Popcountll(ArgXor);  // [0,64]
  uint64_t AbsoluteDistance = (Arg1 == Arg2 ? 0 : Clzll(Arg1 - Arg2) + 1);
  ValueProfileMap.AddValue(PC * 128 + HammingDistance);
  ValueProfileMap.AddValue(PC * 128 + 64 + AbsoluteDistance);
}

ATTRIBUTE_NO_SANITIZE_MEMORY
static size_t InternalStrnlen(const char *S, size_t MaxLen) {
  size_t Len = 0;
  for (; Len < MaxLen && S[Len]; Len++) {}
  return Len;
}

// Finds min of (strlen(S1), strlen(S2)).
// Needed because one of these strings may actually be non-zero terminated.
ATTRIBUTE_NO_SANITIZE_MEMORY
static size_t InternalStrnlen2(const char *S1, const char *S2) {
  size_t Len = 0;
  for (; S1[Len] && S2[Len]; Len++)  {}
  return Len;
}

void TracePC::ClearInlineCounters() {
  if (!LayoutFinalized || !LayoutValid) return; // never clear unvalidated metadata
  IterateCounterRegions([](const Module::Region &R) {
    if (!R.Enabled) return;
    uintptr_t S = reinterpret_cast<uintptr_t>(R.Start);
    uintptr_t E = reinterpret_cast<uintptr_t>(R.Stop);
    if (E <= S) return; // empty region: no write
    size_t Len = static_cast<size_t>(E - S);
    if (Len > v26::kMaxCounterRangeBytes) return; // defensive: never huge clear
    memset(R.Start, 0, Len);
  });
}

ATTRIBUTE_NO_SANITIZE_ALL
void TracePC::RecordInitialStack() {
  int stack;
  __sancov_lowest_stack = InitialStack = reinterpret_cast<uintptr_t>(&stack);
}

uintptr_t TracePC::GetMaxStackOffset() const {
  return InitialStack - __sancov_lowest_stack;  // Stack grows down
}

void WarnAboutDeprecatedInstrumentation(const char *flag) {
  // Use RawPrint because Printf cannot be used on Windows before OutputFile is
  // initialized.
  RawPrint(flag);
  RawPrint(
      " is no longer supported by libFuzzer.\n"
      "Please either migrate to a compiler that supports -fsanitize=fuzzer\n"
      "or use an older version of libFuzzer\n");
  exit(1);
}

} // namespace fuzzer

extern "C" {
ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
void __sanitizer_cov_trace_pc_guard(uint32_t *Guard) {
  fuzzer::WarnAboutDeprecatedInstrumentation(
      "-fsanitize-coverage=trace-pc-guard");
}

// Best-effort support for -fsanitize-coverage=trace-pc, which is available
// in both Clang and GCC.
ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
void __sanitizer_cov_trace_pc() {
  fuzzer::WarnAboutDeprecatedInstrumentation("-fsanitize-coverage=trace-pc");
}

ATTRIBUTE_INTERFACE
void __sanitizer_cov_trace_pc_guard_init(uint32_t *Start, uint32_t *Stop) {
  fuzzer::WarnAboutDeprecatedInstrumentation(
      "-fsanitize-coverage=trace-pc-guard");
}

ATTRIBUTE_INTERFACE
void __sanitizer_cov_8bit_counters_init(uint8_t *Start, uint8_t *Stop) {
  fuzzer::TPC.HandleInline8bitCountersInit(Start, Stop);
}

ATTRIBUTE_INTERFACE
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg,
                              const uintptr_t *pcs_end) {
  fuzzer::TPC.HandlePCsInit(pcs_beg, pcs_end);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
void __sanitizer_cov_trace_pc_indir(uintptr_t Callee) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCallerCallee(PC, Callee);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_cmp8(uint64_t Arg1, uint64_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
// Now the __sanitizer_cov_trace_const_cmp[1248] callbacks just mimic
// the behaviour of __sanitizer_cov_trace_cmp[1248] ones. This, however,
// should be changed later to make full use of instrumentation.
void __sanitizer_cov_trace_const_cmp8(uint64_t Arg1, uint64_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_cmp4(uint32_t Arg1, uint32_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_const_cmp4(uint32_t Arg1, uint32_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_cmp2(uint16_t Arg1, uint16_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_const_cmp2(uint16_t Arg1, uint16_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_cmp1(uint8_t Arg1, uint8_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_const_cmp1(uint8_t Arg1, uint8_t Arg2) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Arg1, Arg2);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_switch(uint64_t Val, uint64_t *Cases) {
  uint64_t N = Cases[0];
  uint64_t ValSizeInBits = Cases[1];
  uint64_t *Vals = Cases + 2;
  // Skip the most common and the most boring case: all switch values are small.
  // We may want to skip this at compile-time, but it will make the
  // instrumentation less general.
  if (Vals[N - 1]  < 256)
    return;
  // Also skip small inputs values, they won't give good signal.
  if (Val < 256)
    return;
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  size_t i;
  uint64_t Smaller = 0;
  uint64_t Larger = ~(uint64_t)0;
  // Find two switch values such that Smaller < Val < Larger.
  // Use 0 and 0xfff..f as the defaults.
  for (i = 0; i < N; i++) {
    if (Val < Vals[i]) {
      Larger = Vals[i];
      break;
    }
    if (Val > Vals[i]) Smaller = Vals[i];
  }

  // Apply HandleCmp to {Val,Smaller} and {Val, Larger},
  // use i as the PC modifier for HandleCmp.
  if (ValSizeInBits == 16) {
    fuzzer::TPC.HandleCmp(PC + 2 * i, static_cast<uint16_t>(Val),
                          (uint16_t)(Smaller));
    fuzzer::TPC.HandleCmp(PC + 2 * i + 1, static_cast<uint16_t>(Val),
                          (uint16_t)(Larger));
  } else if (ValSizeInBits == 32) {
    fuzzer::TPC.HandleCmp(PC + 2 * i, static_cast<uint32_t>(Val),
                          (uint32_t)(Smaller));
    fuzzer::TPC.HandleCmp(PC + 2 * i + 1, static_cast<uint32_t>(Val),
                          (uint32_t)(Larger));
  } else {
    fuzzer::TPC.HandleCmp(PC + 2*i, Val, Smaller);
    fuzzer::TPC.HandleCmp(PC + 2*i + 1, Val, Larger);
  }
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_div4(uint32_t Val) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Val, (uint32_t)0);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_div8(uint64_t Val) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Val, (uint64_t)0);
}

ATTRIBUTE_INTERFACE
ATTRIBUTE_NO_SANITIZE_ALL
ATTRIBUTE_TARGET_POPCNT
void __sanitizer_cov_trace_gep(uintptr_t Idx) {
  uintptr_t PC = reinterpret_cast<uintptr_t>(GET_CALLER_PC());
  fuzzer::TPC.HandleCmp(PC, Idx, (uintptr_t)0);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_memcmp(void *caller_pc, const void *s1,
                                  const void *s2, size_t n, int result) {
  if (!fuzzer::RunningUserCallback) return;
  if (result == 0) return;  // No reason to mutate.
  if (n <= 1) return;  // Not interesting.
  fuzzer::TPC.AddValueForMemcmp(caller_pc, s1, s2, n, /*StopAtZero*/false);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strncmp(void *caller_pc, const char *s1,
                                   const char *s2, size_t n, int result) {
  if (!fuzzer::RunningUserCallback) return;
  if (result == 0) return;  // No reason to mutate.
  size_t Len1 = fuzzer::InternalStrnlen(s1, n);
  size_t Len2 = fuzzer::InternalStrnlen(s2, n);
  n = std::min(n, Len1);
  n = std::min(n, Len2);
  if (n <= 1) return;  // Not interesting.
  fuzzer::TPC.AddValueForMemcmp(caller_pc, s1, s2, n, /*StopAtZero*/true);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strcmp(void *caller_pc, const char *s1,
                                   const char *s2, int result) {
  if (!fuzzer::RunningUserCallback) return;
  if (result == 0) return;  // No reason to mutate.
  size_t N = fuzzer::InternalStrnlen2(s1, s2);
  if (N <= 1) return;  // Not interesting.
  fuzzer::TPC.AddValueForMemcmp(caller_pc, s1, s2, N, /*StopAtZero*/true);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strncasecmp(void *called_pc, const char *s1,
                                       const char *s2, size_t n, int result) {
  if (!fuzzer::RunningUserCallback) return;
  return __sanitizer_weak_hook_strncmp(called_pc, s1, s2, n, result);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strcasecmp(void *called_pc, const char *s1,
                                      const char *s2, int result) {
  if (!fuzzer::RunningUserCallback) return;
  return __sanitizer_weak_hook_strcmp(called_pc, s1, s2, result);
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strstr(void *called_pc, const char *s1,
                                  const char *s2, char *result) {
  if (!fuzzer::RunningUserCallback) return;
  fuzzer::TPC.MMT.Add(reinterpret_cast<const uint8_t *>(s2), strlen(s2));
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_strcasestr(void *called_pc, const char *s1,
                                      const char *s2, char *result) {
  if (!fuzzer::RunningUserCallback) return;
  fuzzer::TPC.MMT.Add(reinterpret_cast<const uint8_t *>(s2), strlen(s2));
}

ATTRIBUTE_INTERFACE ATTRIBUTE_NO_SANITIZE_MEMORY
void __sanitizer_weak_hook_memmem(void *called_pc, const void *s1, size_t len1,
                                  const void *s2, size_t len2, void *result) {
  if (!fuzzer::RunningUserCallback) return;
  fuzzer::TPC.MMT.Add(reinterpret_cast<const uint8_t *>(s2), len2);
}
}  // extern "C"

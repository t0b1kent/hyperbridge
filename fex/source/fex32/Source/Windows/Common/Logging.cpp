// SPDX-License-Identifier: MIT
#include <FEXCore/fextl/fmt.h>
#include <FEXCore/Config/Config.h>
#include <FEXCore/Utils/LogManager.h>

#include <cstdio>
#include <cstring>
#include <limits>
#include <ntstatus.h>
#include <windef.h>
#include <winternl.h>
#include <winnt.h>
#include <libloaderapi.h>
#include "Priv.h"
#include "../../../FEXCore/Source/Interface/Core/HBX87Coverage.h"

namespace {
using WineDebugWrite = int (WINAPI*)(const char* Message, unsigned int Length);
WineDebugWrite WineDbgWrite;
FILE* LogFile;

// FEX messages are complete records. Wine's __wine_dbg_output instead appends
// to a fixed-size per-thread buffer and raises STATUS_BUFFER_OVERFLOW on long
// records (or when another trace has left a partial record in that buffer).
// Keep diagnostics out of that buffer and preserve every byte of the record.
static void WriteDebugMessage(WineDebugWrite Write, const char* Message, size_t Length) {
  constexpr auto MaxLength = std::numeric_limits<unsigned int>::max();
  while (Length) {
    const auto Chunk = static_cast<unsigned int>(Length > MaxLength ? MaxLength : Length);
    Write(Message, Chunk);
    Message += Chunk;
    Length -= Chunk;
  }
}

static void MsgHandler(LogMan::DebugLevels Level, const char* Message) {
  const auto Output = fextl::fmt::format("{} {:X} {}\n", LogMan::DebugLevelStr(Level), GetCurrentThreadId(), Message);
  if (WineDbgWrite) {
    WriteDebugMessage(WineDbgWrite, Output.c_str(), Output.size());
  } else if (LogFile) {
    fwrite(Output.c_str(), 1, Output.size(), LogFile);
  }
}

static void AssertHandler(const char* Message) {
  const auto Output = fextl::fmt::format("A {}\n", Message);
  if (WineDbgWrite) {
    WriteDebugMessage(WineDbgWrite, Output.c_str(), Output.size());
  } else if (LogFile) {
    fwrite(Output.c_str(), 1, Output.size(), LogFile);
  }
}
} // namespace

namespace FEX::Windows::Logging {
// ★ MacRunner N2b: разбор — в Logging.h. Отдельный указатель, а не общий WineDbgWrite:
// тот заводится только в Init() и молчит при SilentLog, а этот обязан работать всегда,
// в том числе до Init() и в самом раннем отказе.
void Raw(const char* Message) {
  static WineDebugWrite RawOut = nullptr;
  static bool Resolved = false;
  if (!Resolved) {
    Resolved = true;
    RawOut = reinterpret_cast<decltype(RawOut)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "__wine_dbg_write"));
  }
  if (RawOut) {
    WriteDebugMessage(RawOut, Message, std::strlen(Message));
  }
}

void InitCoverage() {
  // Initialise before guest execution, including SilentLog runs. No CRT file
  // I/O from the PE translator: use the existing ntdll boundary instead.
  if ((FEXCore::HBX87::Coverage::Enabled() || FEXCore::HBX87::Stats::Enabled()) && !FEXCore::HBX87::Coverage::Shared) {
    const char* Dir = getenv("MACRUNNER_HB_X87_COVERAGE_DIR");
    const auto Fail = [](const char* Message) {
      Raw(Message);
      NtTerminateProcess(NtCurrentProcess(), STATUS_UNSUCCESSFUL);
      __fastfail(0);
    };
    if (!Dir || !*Dir) {
      Fail("[hb-x87-coverage] missing owned output directory\n");
      return;
    }
#ifdef ARCHITECTURE_arm64ec
    constexpr unsigned Backend = 2;
    constexpr const char* BackendName = "arm64ec";
#else
    constexpr unsigned Backend = 1;
    constexpr const char* BackendName = "wow64";
#endif
    const auto Path = fextl::fmt::format("{}\\x87-{}-{}.bin", Dir, BackendName, GetCurrentProcessId());
    ScopedUnicodeString DosPath {Path.c_str()};
    ScopedUnicodeString NTPath;
    if (!RtlDosPathNameToNtPathName_U(DosPath->Buffer, &*NTPath, nullptr, nullptr)) {
      Fail("[hb-x87-coverage] path conversion failed\n");
      return;
    }
    OBJECT_ATTRIBUTES Attr;
    InitializeObjectAttributes(&Attr, &*NTPath, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    HANDLE File {}, Section {};
    IO_STATUS_BLOCK IOSB {};
    LARGE_INTEGER Size;
    Size.QuadPart = sizeof(FEXCore::HBX87::Coverage::Storage);
    auto Status = NtCreateFile(&File, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &Attr, &IOSB, &Size,
                              FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_CREATE,
                              FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
    if (Status < 0 || !File) {
      Fail(fextl::fmt::format("[hb-x87-coverage] exclusive create failed: {:x}\n", Status).c_str());
      return;
    }
    Status = NtCreateSection(&Section, SECTION_MAP_READ | SECTION_MAP_WRITE, nullptr, &Size, PAGE_READWRITE, SEC_COMMIT, File);
    NtClose(File);
    if (Status < 0 || !Section) {
      Fail(fextl::fmt::format("[hb-x87-coverage] section failed: {:x}\n", Status).c_str());
      return;
    }
    void* Base {};
    SIZE_T ViewSize = Size.QuadPart;
    // Ex has the standard ABI in both Windows and Darwin Wine. The selected
    // Darwin NtMapViewOfSection export instead takes a packed extra pointer
    // as argument eight; calling that export with Windows' inherit enum faults.
    // No extended parameters are needed for this private data mapping.
    Status = NtMapViewOfSectionEx(Section, NtCurrentProcess(), &Base, nullptr, &ViewSize,
                                 0, PAGE_READWRITE, nullptr, 0);
    NtClose(Section);
    if (Status < 0 || !Base || ViewSize < sizeof(FEXCore::HBX87::Coverage::Storage)) {
      Fail(fextl::fmt::format("[hb-x87-coverage] map failed: {:x}; invalid base or view\n", Status).c_str());
      return;
    }
    auto* Shared = static_cast<FEXCore::HBX87::Coverage::Storage*>(Base);
    Shared->version = 2;
    Shared->pid = GetCurrentProcessId();
    Shared->bytes = sizeof(*Shared);
    Shared->backend = Backend;
    Shared->magic = FEXCore::HBX87::Coverage::Magic;
    FEXCore::HBX87::Coverage::Shared = Shared;
    FEXCore::HBX87::Stats::Values = Shared->stats;
    Raw(fextl::fmt::format("[hb-x87-coverage] pid={} backend={} bytes={} mapped HX87COV1; diagnostic only\n",
                         Shared->pid, BackendName, Shared->bytes).c_str());
  }
}

void Init() {
  FEX_CONFIG_OPT(SilentLog, SILENTLOG);
  if (SilentLog()) {
    return;
  }

  WineDbgWrite = reinterpret_cast<decltype(WineDbgWrite)>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "__wine_dbg_write"));
  if (!WineDbgWrite) {
    const auto Path = fextl::fmt::format("{}\\fex-{}.log", getenv("LOCALAPPDATA"), GetCurrentProcessId());
    LogFile = fopen(Path.c_str(), "a");
  }
  LogMan::Throw::InstallHandler(AssertHandler);
  LogMan::Msg::InstallHandler(MsgHandler);
}
} // namespace FEX::Windows::Logging

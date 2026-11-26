// SPDX-License-Identifier: MIT
#pragma once

#include <array>
#include <FEXCore/fextl/string.h>
#include <winternl.h>

namespace FEX::Windows {
inline fextl::string GetExecutableFilePath() {
  std::array<WCHAR, PATH_MAX> Buf;
  UNICODE_STRING PathW {.Length = 0, .MaximumLength = Buf.size() * sizeof(WCHAR), .Buffer = Buf.data()};

  if (LdrGetDllFullName(nullptr, &PathW)) {
    return {};
  }

  STRING PathA;
  RtlUnicodeStringToAnsiString(&PathA, &PathW, TRUE);
  fextl::string Path(PathA.Buffer);
  RtlFreeAnsiString(&PathA);

  return Path;
}

inline fextl::string GetSectionFilePath(uint64_t Address) {
  struct {
    MEMORY_SECTION_NAME Info;
    std::array<WCHAR, PATH_MAX> PathW;
  } Buffer;

  if (NtQueryVirtualMemory(NtCurrentProcess(), reinterpret_cast<void*>(Address), MemoryMappedFilenameInformation, &Buffer, sizeof(Buffer), NULL)) {
    return {};
  }

  // ★ MacRunner Claude 28.09.2026: no RtlUnicodeStringToAnsiString(..., TRUE) here. It allocates from the process heap,
  // and this runs under ThreadCreationMutex (NotifyMapViewOfSection -> HandleImageMap). A thread that grows the heap
  // holds the heap lock and then waits for that mutex in NotifyMemoryAlloc, so the two threads deadlock. Elden Ring
  // game116: LoadLibraryW on one thread, HeapAlloc on the main thread, black screen; FEX mutex waits also in runs 102,
  // 106 and 107. The path is converted into a stack buffer instead.
  char PathA[PATH_MAX * 3 + 1];
  ULONG Written = 0;
  if (RtlUnicodeToMultiByteN(PathA, sizeof(PathA) - 1, &Written, Buffer.Info.SectionFileName.Buffer, Buffer.Info.SectionFileName.Length)) {
    return {};
  }

  return fextl::string(PathA, Written);
}

inline std::string_view BaseName(std::string_view Path) {
  return Path.substr(Path.find_last_of('\\') + 1);
}
} // namespace FEX::Windows

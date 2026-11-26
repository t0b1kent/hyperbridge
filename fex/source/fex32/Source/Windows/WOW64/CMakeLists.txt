add_library(wow64fex SHARED
  Module.cpp
  libwow64fex.def
  $<TARGET_OBJECTS:FEXCore_object>)

# MacRunner N3 2026-09-07: Wine выбирает CPU-модуль по имени из реестра
# HKLM\Software\Microsoft\Wow64\x86 = "xtajit.dll" (loader/wine.inf.in:398), а нативного
# спутника ищет в ТОМ ЖЕ корне WINEDLLPATH с заменой расширения на .so
# (dlls/ntdll/unix/loader.c:2110-2121,2143-2146). Поэтому PE обязан называться xtajit.dll.
set_target_properties(wow64fex PROPERTIES OUTPUT_NAME "xtajit" PREFIX "" SUFFIX ".dll")

patch_library_wine(wow64fex)

target_include_directories(wow64fex PRIVATE
  "${CMAKE_SOURCE_DIR}/Source/Windows/include/"
  "${CMAKE_SOURCE_DIR}/Source/Windows/"
  "${CMAKE_SOURCE_DIR}/Source/")

target_link_libraries(wow64fex PRIVATE
  FEXCore_Base
  Common
  CommonTools
  CommonWindows
  CommonWindowsRuntime
  wow64_ex
  ntdll_ex)

target_link_options(wow64fex PRIVATE -static -nostdlib -nostartfiles -nodefaultlibs -lc++ -lc++abi -lunwind)
target_link_libraries(wow64fex PRIVATE ${LIBGCC_PATH})
install(TARGETS wow64fex RUNTIME
  DESTINATION ${CMAKE_INSTALL_LIBDIR}
  COMPONENT Runtime)

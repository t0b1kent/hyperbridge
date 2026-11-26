add_library(arm64ecfex SHARED
  Module.cpp
  Module.S
  libarm64ecfex.def
  $<TARGET_OBJECTS:FEXCore_object>)

# MacRunner N3 2026-09-07: HKLM\Software\Microsoft\Wow64\amd64 = "xtajit64.dll"
# (loader/wine.inf.in:396). Имя цели сборки arm64ecfex оставлено как есть.
set_target_properties(arm64ecfex PROPERTIES OUTPUT_NAME "xtajit64" PREFIX "" SUFFIX ".dll")

patch_library_wine(arm64ecfex)

target_include_directories(arm64ecfex PRIVATE
  "${CMAKE_SOURCE_DIR}/Source/Windows/include/"
  "${CMAKE_SOURCE_DIR}/Source/"
  "${CMAKE_SOURCE_DIR}/Source/Windows/")

target_link_libraries(arm64ecfex PRIVATE
  FEXCore_Base
  Common
  CommonTools
  CommonWindows
  CommonWindowsRuntime
  ntdll_ex)

target_link_options(arm64ecfex PRIVATE -static -nostdlib -nostartfiles -nodefaultlibs -lc++ -lc++abi -lunwind)
target_link_libraries(arm64ecfex PRIVATE ${LIBGCC_PATH})
install(TARGETS arm64ecfex RUNTIME
  DESTINATION ${CMAKE_INSTALL_LIBDIR}
  COMPONENT Runtime)

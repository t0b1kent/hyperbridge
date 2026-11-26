cmake_minimum_required(VERSION 3.14)
project(FEXUnixLib CXX)

include(GNUInstallDirs)

if (APPLE)
  add_library(macrunner_hwtso SHARED MacRunnerHardwareTSO.cpp)
  target_compile_options(macrunner_hwtso PRIVATE -fno-exceptions -fno-rtti)
  set_target_properties(macrunner_hwtso PROPERTIES
    OUTPUT_NAME macrunner-hwtso INSTALL_NAME_DIR "@rpath" BUILD_WITH_INSTALL_NAME_DIR ON)
  install(TARGETS macrunner_hwtso LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Runtime)
endif()

function(CreateLib TargetName LibName)
  add_library(${TargetName} SHARED FEXUnixLib.cpp)
  set_target_properties(${TargetName} PROPERTIES OUTPUT_NAME ${LibName} PREFIX "" SUFFIX ".so")
  if (NOT APPLE)
    target_link_libraries(${TargetName} PRIVATE rt)
  else()
    # MacRunner N2: клей грузится dlopen'ом внутрь Wine. Исключения и RTTI ему не нужны,
    # а тянут за собой libc++abi — снимаем, чтобы список импортов остался коротким.
    target_compile_options(${TargetName} PRIVATE -fno-exceptions -fno-rtti)
    target_link_libraries(${TargetName} PRIVATE macrunner_hwtso)
    set_target_properties(${TargetName} PROPERTIES BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "@loader_path")
  endif()
  install(TARGETS ${TargetName} LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT Runtime)
endfunction()

# MacRunner N3 2026-09-07: basename спутника обязан совпадать с PE.
CreateLib(wow64fex_unixlib xtajit)
CreateLib(arm64ecfex_unixlib xtajit64)

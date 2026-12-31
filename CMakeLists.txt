cmake_minimum_required(VERSION 3.16)
project(rawsock VERSION 0.4.0 LANGUAGES NONE)

add_library(rawsock INTERFACE)
add_library(rawsock::rawsock ALIAS rawsock)
target_include_directories(rawsock INTERFACE
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>"
  "$<INSTALL_INTERFACE:include>")

# A consuming project may have only one language enabled. Avoid adding
# compilers, tests and install rules to its build via FetchContent.
if(NOT CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  return()
endif()

include(CTest)
if(BUILD_TESTING)
  enable_language(C)
  enable_language(CXX)
  foreach(suite IN ITEMS unit stats if pcap proto cpp)
    set(test_name offline_${suite}_test)
    if(suite STREQUAL "cpp")
      add_executable(${test_name} tests/${test_name}.cpp)
    else()
      add_executable(${test_name} tests/${test_name}.c)
    endif()
    target_link_libraries(${test_name} PRIVATE rawsock::rawsock)
    set_target_properties(${test_name} PROPERTIES
      C_STANDARD 99 C_STANDARD_REQUIRED YES C_EXTENSIONS NO
      CXX_STANDARD 11 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
    # The offline tests rely on assert even when built in Release mode.
    target_compile_options(${test_name} PRIVATE -UNDEBUG)
    add_test(NAME ${test_name} COMMAND ${test_name})
    set_tests_properties(${test_name} PROPERTIES TIMEOUT 30)
  endforeach()
endif()

include(CMakePackageConfigHelpers)
set(config_dir lib/cmake/rawsock)
write_basic_package_version_file(
  "${CMAKE_CURRENT_BINARY_DIR}/rawsockConfigVersion.cmake"
  COMPATIBILITY SameMinorVersion ARCH_INDEPENDENT)
install(TARGETS rawsock EXPORT rawsockTargets)
install(EXPORT rawsockTargets NAMESPACE rawsock:: DESTINATION "${config_dir}")
install(FILES rawsock.h rawsock.hpp rawsock_if.h rawsock_pcap.h rawsock_proto.h DESTINATION include)
install(FILES LICENSE DESTINATION share/licenses/rawsock)
install(FILES cmake/rawsockConfig.cmake
  "${CMAKE_CURRENT_BINARY_DIR}/rawsockConfigVersion.cmake"
  DESTINATION "${config_dir}")

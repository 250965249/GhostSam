cmake_minimum_required(VERSION 3.22)
project(gsdfr_app C ASM)

set(DFR_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../exploit/src/chains/dirtyfrag/src")
if(NOT EXISTS "${DFR_SRC_DIR}/dfr_core.c")
    message(FATAL_ERROR "missing dirtyfrag single source (exploit tree): ${DFR_SRC_DIR}")
endif()

add_library(gsdfr_app SHARED
    gsdfr_app_jni.c
    ${DFR_SRC_DIR}/dfr_core.c
    ${DFR_SRC_DIR}/dfr_crypto.c
    ${DFR_SRC_DIR}/dfr_kmi.c
    ${DFR_SRC_DIR}/dfr_pin_probe.c
    ${DFR_SRC_DIR}/elf_hook.c
    ${DFR_SRC_DIR}/dfr_loader.c
    ${DFR_SRC_DIR}/hook_blob.S)

target_include_directories(gsdfr_app PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${DFR_SRC_DIR})
target_compile_options(gsdfr_app PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter
    -DDFR_WITH_EXEC_NOVERIFY
    -fvisibility=hidden -ffunction-sections -fdata-sections)
target_link_options(gsdfr_app PRIVATE -Wl,--gc-sections)
target_link_libraries(gsdfr_app log)

set(EXPLOIT_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../exploit/src")
add_executable(gsuar
    uar_app_main.c
    ${EXPLOIT_SRC_DIR}/chains/uar/uar_umh.c
    ${EXPLOIT_SRC_DIR}/chains/uar/uar_profile.c
    ${EXPLOIT_SRC_DIR}/series/s9380/bootclaim.c
    ${EXPLOIT_SRC_DIR}/common/bootlog.c
    ${EXPLOIT_SRC_DIR}/common/ksu_client.c)
target_include_directories(gsuar PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${EXPLOIT_SRC_DIR}/chains/uar
    ${EXPLOIT_SRC_DIR}/series/s9380
    ${EXPLOIT_SRC_DIR}/common)
target_compile_definitions(gsuar PRIVATE
    ANDROID_TARGET=1
    LOG_PR_ERROR_EXITS=0
    LOG_MIRROR=0
    LOG_HAS_DEBUG=0)
target_compile_options(gsuar PRIVATE
    -O2 -g0 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare
    -Wno-unused-function -pthread)
target_link_options(gsuar PRIVATE -pthread -Wl,-z,max-page-size=16384)
target_link_libraries(gsuar log)
set_target_properties(gsuar PROPERTIES
    OUTPUT_NAME "gsuar"
    PREFIX "lib"
    SUFFIX ".so"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_LIBRARY_OUTPUT_DIRECTORY}")

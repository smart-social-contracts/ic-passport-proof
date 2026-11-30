# libippjp2.so: OpenJPEG's decoder (the sources of app/third_party/openjpeg, fetched and checked by tools/fetch-openjpeg.sh)
# and the small JNI function that reads a face picture with it (jpeg2000.c). Built by Gradle's :openjpeg module with the
# pinned NDK, and by openjpeg/test-host.sh for this machine, from this one file.
#
# OpenJPEG's own CMake files are not used: they would also configure its command line tools, tests, packaging and the
# Java and JPIP parts, and probe the build machine. This file compiles the decoder's sources, listed here, with the two
# configuration headers written out in full. When OpenJPEG is updated, compare the list with
# third_party/openjpeg/src/lib/openjp2/CMakeLists.txt (OPENJPEG_SRCS, without the JPIP files) and the version below.
cmake_minimum_required(VERSION 3.22)
project(ippjp2 C)

get_filename_component(OPENJPEG "${CMAKE_CURRENT_LIST_DIR}/../../../../third_party/openjpeg/src/lib/openjp2" ABSOLUTE)
if(NOT EXISTS "${OPENJPEG}/openjpeg.h")
  message(FATAL_ERROR "OpenJPEG is not fetched: run app/tools/fetch-openjpeg.sh")
endif()

# opj_config.h and opj_config_private.h as OpenJPEG's configuration makes them for a little-endian machine with none of
# the optional allocation functions: it then uses its own aligned allocation, and no threads (MUTEX_stub below).
set(CONFIG "${CMAKE_BINARY_DIR}/openjpeg-config")
file(MAKE_DIRECTORY "${CONFIG}")
file(WRITE "${CONFIG}/opj_config.h"
"#ifndef OPJ_CONFIG_H_INCLUDED
#define OPJ_CONFIG_H_INCLUDED
#define OPJ_VERSION_MAJOR 2
#define OPJ_VERSION_MINOR 5
#define OPJ_VERSION_BUILD 4
#endif
")
file(WRITE "${CONFIG}/opj_config_private.h"
"#define OPJ_PACKAGE_VERSION \"2.5.4\"
")

# ht_dec.c (HTJ2K) is left out on purpose: ht_stub.c, ours, answers for its one entry point that such a code-block cannot be
# decoded. Everything else of upstream's list is here.
set(DECODER_SOURCES
  thread.c bio.c cio.c dwt.c event.c image.c invert.c j2k.c jp2.c mct.c mqc.c openjpeg.c opj_clock.c pi.c
  t1.c t2.c tcd.c tgt.c function_list.c opj_malloc.c sparse_array.c)
list(TRANSFORM DECODER_SOURCES PREPEND "${OPENJPEG}/")
list(APPEND DECODER_SOURCES "${CMAKE_CURRENT_LIST_DIR}/ht_stub.c")

add_library(openjp2 STATIC ${DECODER_SOURCES})
target_include_directories(openjp2 PUBLIC "${OPENJPEG}" "${CONFIG}")
set_target_properties(openjp2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_definitions(openjp2 PRIVATE MUTEX_stub)
# One section per function, so that the linker drops what the decoder never calls: OpenJPEG's helpers that open files and
# print to the terminal are then not in the library at all (check-apk.sh looks for them).
target_compile_options(openjp2 PRIVATE -O2 -fstack-protector-strong -ffunction-sections -fdata-sections)
# Upstream's warnings are upstream's; this build does not fail on them.
target_compile_options(openjp2 PRIVATE -w)

add_library(ippjp2 SHARED jpeg2000.c)
target_compile_options(ippjp2 PRIVATE -O2 -fstack-protector-strong -fvisibility=hidden -Wall -Wextra -Werror)
if(ANDROID)
  # jni.h comes with the NDK.
else()
  find_package(JNI REQUIRED)
  target_include_directories(ippjp2 PRIVATE ${JNI_INCLUDE_DIRS})
endif()
target_link_libraries(ippjp2 PRIVATE openjp2 m)
if(IPP_FUZZ)
  # openjpeg/fuzz.sh: the libFuzzer target (host builds only). Not part of the library and never built for the app.
  add_executable(fuzz_decode "${CMAKE_CURRENT_LIST_DIR}/../../../fuzz/fuzz_decode.c")
  target_include_directories(fuzz_decode PRIVATE "${CMAKE_CURRENT_LIST_DIR}" ${JNI_INCLUDE_DIRS})
  target_link_libraries(fuzz_decode PRIVATE openjp2 m)
  target_link_options(fuzz_decode PRIVATE -fsanitize=address,undefined,fuzzer)
endif()
# Only the JNI function is visible from outside; nothing of OpenJPEG is. No build id: it would differ between machines.
target_link_options(ippjp2 PRIVATE -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -Wl,--build-id=none)

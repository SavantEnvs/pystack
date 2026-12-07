#!/usr/bin/env bash
#
# mayhem/build.sh — build pystack's native core-analysis engine (src/pystack/_pystack) into three
# libFuzzer harnesses (+ standalone reproducers), upstream's Python package for its pytest suite, and a
# known-answer KAT probe.
#
# Upstream builds the engine as the nanobind extension `pystack._pystack` via scikit-build-core.
# Only bindings.cpp (nanobind glue) and logging.cpp (forwards to Python's logging) need Python;
# every other source is plain C++20 on libdw/libelf, so the harnesses compile those sources
# directly with mayhem/logstub.cpp in place of logging.cpp. Dependencies are the pinned apt
# packages libdw-dev/libelf-dev (no network access needed).
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
ENGINE="$SRC/src/pystack/_pystack"
SRCS="corefile.cpp elf_common.cpp maps_parser.cpp mem.cpp native_frame.cpp process.cpp pycode.cpp
      pyframe.cpp pythread.cpp pytypes.cpp thread_builder.cpp unwinder.cpp version.cpp
      version_detector.cpp interpreter.cpp"
# -I the engine dir only: its cpython/ headers are included as "cpython/...", and putting that
# subdir on the path would shadow the system pthread.h.
CXXSTD="-std=c++20 -D_FILE_OFFSET_BITS=64 -I$ENGINE -I$SRC/mayhem/harnesses"
LIBS="$(pkg-config --libs libdw libelf) -pthread"

# compile <objdir> <flags> [<mem.cpp extra flags>] : every engine source + the logging stub, in parallel.
compile() {
  local objdir="$1" flags="$2" memflags="${3:-}"
  mkdir -p "$objdir"
  { for s in $SRCS; do echo "$ENGINE/$s"; done; echo "$SRC/mayhem/logstub.cpp"; } |
    OBJDIR="$objdir" FLAGS="$flags" MEMFLAGS="$memflags" CXXSTD="$CXXSTD" \
    xargs -P "$MAYHEM_JOBS" -I{} sh -c 'X=; case "$1" in */mem.cpp) X="$MEMFLAGS";; esac
      $CXX $CXXSTD $FLAGS $X -c "$1" -o "$OBJDIR/$(basename "$1" .cpp).o"' _ {}
}

# build/ is gitignored upstream, so `git clean -ffdX` removes these trees.
FUZZ_OBJ="$SRC/build/mayhem-fuzz"
TEST_OBJ="$SRC/build/mayhem-test"

# 1) The engine with the sanitizers + DWARF 3, so the fuzzed code itself is instrumented.
FUZZ_FLAGS="-O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
[ -n "$SANITIZER_FLAGS" ] || FUZZ_FLAGS="-O1 $DEBUG_FLAGS -fsanitize=fuzzer-no-link"
# One UBSan check is relaxed, in mem.cpp only: CorefileRemoteMemoryManager::copyMemoryFromProcess
# memcpy()s into the caller's buffer, and FrameObject::resolveLocalVariables passes an empty
# std::vector's data() (NULL) for a frame with no locals -- the <module> frame of every Python core.
# `nonnull-attribute` fires on that zero-length copy for every valid core, before any frame is decoded.
# ASan and every other UBSan check stay on and halting.
compile "$FUZZ_OBJ/lib" "$FUZZ_FLAGS" "-fno-sanitize=nonnull-attribute"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$FUZZ_OBJ/lib/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$FUZZ_OBJ/standalone_main.o"

# 2) Each harness twice: libFuzzer binary and run-once standalone reproducer.
for h in fuzz_corefile fuzz_elf_info fuzz_core_threads; do
  $CXX $CXXSTD -O1 $SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link \
      -c "$SRC/mayhem/harnesses/$h.cpp" -o "$FUZZ_OBJ/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$FUZZ_OBJ/$h.o" "$FUZZ_OBJ"/lib/*.o \
      $LIBS -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$FUZZ_OBJ/$h.o" "$FUZZ_OBJ/standalone_main.o" "$FUZZ_OBJ"/lib/*.o $LIBS \
      -o "$SRC/$h-standalone"
done

# 3) The known-answer KAT probe (mayhem/core_selftest.cpp) with NORMAL flags (no sanitizers).
compile "$TEST_OBJ" "-O2 -g $COVERAGE_FLAGS"
$CXX $CXXSTD -O2 -g $COVERAGE_FLAGS -c "$SRC/mayhem/core_selftest.cpp" -o "$TEST_OBJ/core_selftest.o"
$CXX $COVERAGE_FLAGS "$TEST_OBJ"/*.o $LIBS -o "$SRC/build/mayhem-test/core_selftest"

# 4) Upstream's real Python package for its pytest suite (mayhem/test.sh), built the way upstream builds
#    it -- scikit-build-core + nanobind -> the `pystack._pystack` extension -- with NORMAL flags (no
#    sanitizers, no fuzzer instrumentation). The tools come from the image's pinned offline wheelhouse
#    (mayhem/requirements-test.txt), hence --no-index --no-build-isolation. The CMake tree is kept under
#    build/ so a re-run is incremental; both trees are gitignored (`git clean -ffdX` removes them).
PY_TARGET="$SRC/build/mayhem-py"
rm -rf "$PY_TARGET"
env -u CFLAGS -u CXXFLAGS -u LDFLAGS CMAKE_BUILD_PARALLEL_LEVEL="$MAYHEM_JOBS" \
  python3 -m pip install --no-index --no-build-isolation --no-deps --no-cache-dir --disable-pip-version-check \
    --target "$PY_TARGET" -C build-dir="$SRC/build/mayhem-skbuild" \
    ${COVERAGE_FLAGS:+-C cmake.define.CMAKE_CXX_FLAGS="$COVERAGE_FLAGS"} "$SRC"
[ -n "$(ls "$PY_TARGET"/pystack/_pystack*.so 2>/dev/null)" ] || { echo "pystack._pystack was not built" >&2; exit 1; }

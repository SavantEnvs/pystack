#!/usr/bin/env bash
#
# mayhem/test.sh — RUN upstream's pytest suite against the real `pystack` package (with its nanobind
# `_pystack` extension) that mayhem/build.sh built with normal flags into build/mayhem-py, then the
# known-answer KAT probe build/mayhem-test/core_selftest. The suite runs in the system /usr/bin/python3,
# so the probe is what proves the oracle sees a neutered program: it is a binary under /mayhem that
# makes 14 checks lifted from test_core_analyzer.py and prints one PASS/FAIL line per check.
# exit 0 = pass. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

PY_TARGET="$SRC/build/mayhem-py"
ls "$PY_TARGET"/pystack/_pystack*.so >/dev/null 2>&1 \
  || { echo "missing $PY_TARGET/pystack/_pystack*.so — run mayhem/build.sh first" >&2; emit_ctrf pytest 0 1; exit 1; }

# What runs: all of tests/unit and every test in tests/integration except those deselected below. That
# includes the live-process tests (`pystack remote` on a program the test starts with Popen, see
# tests/utils.py spawn_child_process): pystack runs inside the pytest process and PTRACE_ATTACHes to its
# own child, which Yama ptrace_scope 1 allows without CAP_SYS_PTRACE. test_core_analyzer.py's tests that
# read upstream's shipped cores (tests/integration/corefiles) run too, and test_process.py's no-process
# tests (test_elf_checker, test_invalid_method_for_get_process_threads).
#
# Deselected, each for the error seen when it ran in the image build (python3.13, no network):
#  * gcore: the test snapshots a live program with `gcore <pid>` (generate_core_file in tests/utils.py).
#    gdb is not the program's parent (pytest is), so Yama ptrace_scope 1 refuses gdb's attach and the
#    test blocks forever (it hit a 25 s per-test timeout every time).
#  * setuptools: the test builds a C extension at test time (`setup.py build_ext --inplace`), which fails
#    with "ModuleNotFoundError: No module named 'setuptools'"; the image ships no setuptools.
#  * PyInstaller: "No module named PyInstaller" (bundles single_thread_program.py with it).
# tests/conftest.py only aborts the session when gcore is missing or ptrace_scope != 0, hence
# --noconftest (it defines no fixtures). Entries are pytest node-id PREFIXES (--deselect prefix-matches).
I=tests/integration
DESELECT=(
  # test_core_analyzer.py: gcore of a live program
  $I/test_core_analyzer.py::test_single_thread_stack                 # gcore of single_thread_program.py
  $I/test_core_analyzer.py::test_single_thread_stack_from_elf_data   # gcore of single_thread_program.py
  $I/test_core_analyzer.py::test_unavailability_of_elf_data          # gcore of single_thread_program.py
  $I/test_core_analyzer.py::test_multiple_thread_stack_native        # gcore of multiple_thread_program.py
  $I/test_core_analyzer.py::test_thread_registered_with_python_with_other_threads  # setuptools + gcore
  $I/test_core_analyzer.py::test_inlined_python_calls                # gcore of inline_calls_program.py
  $I/test_core_analyzer.py::test_position_information                # gcore of position_information_program.py
  $I/test_core_analyzer.py::test_no_frames_at_shutdown               # gcore of no_frames_at_shutdown_program.py
  $I/test_core_analyzer.py::test_get_pid_from_core                   # runs `gcore <pid>` directly
  $I/test_core_analyzer.py::test_extract_executable                  # gcore of single_thread_program.py
  $I/test_core_analyzer.py::test_get_build_ids_from_core             # gcore of single_thread_program.py
  $I/test_core_analyzer.py::test_shim_frame_before_new_python_function_is_scheduled  # core of a process crashed under gdb
  # the *_for_core / "Core file" variants of the live tests: gcore (their live variants run)
  $I/test_gc.py::test_gc_status_is_reported_when_no_garbage_collecting_in_core               # gcore
  $I/test_gc.py::test_gc_status_is_reported_when_garbage_collecting_in_core                  # gcore
  $I/test_gil.py::test_gil_status_one_thread_among_many_holds_the_gil_for_core               # gcore
  $I/test_gil.py::test_gil_status_no_thread_among_many_holds_the_gil_for_core                # gcore
  $I/test_gil.py::test_gil_status_single_thread_holds_the_gil_for_core                       # gcore
  $I/test_gil.py::test_gil_status_single_thread_does_not_hold_the_gil_for_core               # gcore
  $I/test_smoke.py::test_simple_execution_for_core                   # gcore
  $I/test_smoke.py::test_extract_executable_from_core                # gcore
  $I/test_subinterpreters.py::test_subinterpreters_for_core          # gcore (also matches ..._with_native)
  $I/test_relocatable_cores.py::test_invalid_library_path            # gcore (both variants)
  "$I/test_local_variables.py::test_common_types[Core file"          # gcore
  "$I/test_local_variables.py::test_bytes[Core file"                 # gcore
  "$I/test_local_variables.py::test_bytes_with_binary_data[Core file"  # gcore
  "$I/test_local_variables.py::test_split_dict[Core file"            # gcore
  "$I/test_local_variables.py::test_dict_with_dummy_entries[Core file"  # gcore
  "$I/test_local_variables.py::test_gigantic_integer[Core file"      # gcore
  "$I/test_local_variables.py::test_custom_object[Core file"         # gcore
  "$I/test_local_variables.py::test_output_limiting[Core file"       # gcore
  "$I/test_local_variables.py::test_locals_not_resolved[Core file"   # gcore
  "$I/test_local_variables.py::test_trashed_locals[Core file"        # gcore
  # test-time C extension build: no setuptools in the image
  $I/test_gather_stacks.py::test_stack_of_thread_in_signal_handler   # setuptools (also matches ..._for_core)
  $I/test_gather_stacks.py::test_thread_registered_with_python_but_with_no_python_calls  # setuptools
  $I/test_gather_stacks.py::test_thread_registered_with_python_with_other_threads        # setuptools
  $I/test_gather_stacks.py::test_get_thread_name                     # setuptools
  # PyInstaller bundle + gcore: no PyInstaller in the image
  $I/test_relocatable_cores.py::test_single_thread_stack_for_relocated_core
)
args=()
for t in "${DESELECT[@]}"; do args+=(--deselect "$t"); done

SCRATCH="$(mktemp -d "${TMPDIR:-/tmp}/pystack-pytest.XXXXXX")"
trap 'rm -rf "$SCRATCH"' EXIT
PYTHONPATH="$PY_TARGET" PYTHONDONTWRITEBYTECODE=1 \
  python3 -m pytest -p no:cacheprovider --noconftest -q -rfE --basetemp "$SCRATCH/tmp" \
    --junitxml "$SCRATCH/junit.xml" "${args[@]}" \
    tests/unit tests/integration
rc=$?

# junit.xml -> passed failed skipped (errors count as failures).
counts="$(python3 -I - "$SCRATCH/junit.xml" <<'PY' 2>/dev/null
import sys, xml.etree.ElementTree as ET
t = f = e = s = 0
for ts in ET.parse(sys.argv[1]).getroot().iter("testsuite"):
    t += int(ts.get("tests", 0)); f += int(ts.get("failures", 0))
    e += int(ts.get("errors", 0)); s += int(ts.get("skipped", 0))
print(t - f - e - s, f + e, s)
PY
)" || counts=""
read -r passed failed skipped <<<"${counts:-0 1 0}"
# pytest failing (collection error, crash, nothing collected) without a recorded failure is a failure.
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1
[ "$passed" -eq 0 ] && [ "$failed" -eq 0 ] && failed=1

# KAT probe: a missing binary, a check that never reported, or a non-zero exit is a failure.
RUNNER="$SRC/build/mayhem-test/core_selftest"
EXPECTED=14   # number of checks core_selftest.cpp performs
if [ -x "$RUNNER" ]; then
  out="$("$RUNNER" "$SRC/tests/integration/corefiles" "$SCRATCH" 2>&1)"; krc=$?
  echo "$out"
  kp=$(grep -c '^PASS ' <<<"$out" || true)
  kf=$(grep -c '^FAIL ' <<<"$out" || true)
  missing=$(( EXPECTED - kp - kf ))
  [ "$missing" -gt 0 ] && kf=$(( kf + missing ))
  [ "$krc" -ne 0 ] && [ "$kf" -eq 0 ] && kf=1
else
  echo "missing $RUNNER — run mayhem/build.sh first" >&2; kp=0; kf=$EXPECTED
fi
echo "pytest: passed=$passed failed=$failed skipped=$skipped; core_selftest: passed=$kp failed=$kf"
emit_ctrf pytest+core_selftest $(( passed + kp )) $(( failed + kf )) "$skipped"

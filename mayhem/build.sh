#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# hnswlib is a header-only C++11 library (hnswlib/*.h); "building the project" means compiling
# its headers into each harness, which therefore carries $SANITIZER_FLAGS + $DEBUG_FLAGS.
OUT="$SRC/build/fuzz"          # build/ is gitignored upstream, so `git clean -ffdX` removes it
mkdir -p "$OUT"
# Upstream's own CMake disables software prefetch under ASan/UBSan (CMakeLists.txt); do the same.
# UBSan `alignment` is relaxed (only that check; ASan and the rest of UBSan stay halting): hnswlib
# packs each record as [links][vector of dim*elem bytes][8-byte label] in one byte buffer, so for any
# dim whose vector size is not a multiple of 8 every label/link-count read is misaligned by design
# (benign on x86) and the check fires on every execution, masking real findings.
RELAX_FLAGS="-fno-sanitize=alignment"
[ -n "$SANITIZER_FLAGS" ] || RELAX_FLAGS=""
HARNESS_FLAGS="-std=c++17 -O1 -DHNSWLIB_USE_PREFETCH=0 $RELAX_FLAGS -I$SRC"

# 1) The LSan-off hook and the standalone run-once driver (compiled as C so its
#    LLVMFuzzerTestOneInput reference keeps C linkage).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# 2) Each harness twice: libFuzzer binary + standalone reproducer.
for h in fuzz_hnsw_load fuzz_bruteforce_load fuzz_hnsw_ops fuzz_stop_condition; do
  # The library is header-only, so the harness TU IS the project code: compile it WITH the fuzzing
  # engine flag (SanCov edge instrumentation) for the fuzzer, and without it for the reproducer.
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $HARNESS_FLAGS $LIB_FUZZING_ENGINE \
       "$SRC/mayhem/harnesses/$h.cc" "$OUT/lsan_off.o" -o "$OUT/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $HARNESS_FLAGS \
       "$SRC/mayhem/harnesses/$h.cc" "$OUT/standalone_main.o" "$OUT/lsan_off.o" -o "$OUT/$h-standalone"
done

# 3) Upstream's own C++ test suite (CTest), with the project's NORMAL flags in a separate tree.
#    HNSWLIB_EXAMPLES=ON is upstream's default for a top-level build: it builds tests/cpp + examples.
cmake -S "$SRC" -B "$SRC/build/tests" -DCMAKE_BUILD_TYPE=RelWithDebInfo -DHNSWLIB_EXAMPLES=ON \
      -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$SRC/build/tests" -j"$MAYHEM_JOBS"

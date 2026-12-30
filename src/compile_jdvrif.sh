#!/usr/bin/env bash

# compile_jdvrif.sh — parallel incremental build wrapper for jdvrif

set -euo pipefail
umask 0022

CXX="${CXX:-g++}"
TARGET="${TARGET:-jdvrif}"
BUILD_MODE="${BUILD_MODE:-release}"
FORTIFY_LEVEL="${JDVRIF_FORTIFY_LEVEL:-3}"
SRCDIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

if [[ "$TARGET" == /* ]]; then
    TARGET_PATH="$TARGET"
else
    TARGET_PATH="$SRCDIR/$TARGET"
fi
TARGET_DIR="$(dirname -- "$TARGET_PATH")"
TARGET_NAME="$(basename -- "$TARGET_PATH")"

if [[ ! -d "$TARGET_DIR" ]]; then
    echo "Target directory does not exist: $TARGET_DIR" >&2
    exit 1
fi

SERIAL_CARRIERS="${JDVRIF_SERIAL_CARRIERS:-OFF}"
case "$SERIAL_CARRIERS" in
    ON|OFF) ;;
    *)
        echo "JDVRIF_SERIAL_CARRIERS must be ON or OFF." >&2
        exit 2
        ;;
esac

case "$BUILD_MODE" in
    release|compact|sanitize) ;;
    *)
        echo "Unknown BUILD_MODE: $BUILD_MODE" >&2
        exit 2
        ;;
esac

case "$FORTIFY_LEVEL" in
    2|3) ;;
    *)
        echo "Unsupported JDVRIF_FORTIFY_LEVEL: $FORTIFY_LEVEL (expected 2 or 3)." >&2
        exit 2
        ;;
esac

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "Missing required build tool: $1" >&2
        exit 1
    fi
}

need_cmd cmake
need_cmd flock
need_cmd "$CXX"

CXX_PATH="$(command -v "$CXX")"

COMPILER_NAME="$(basename -- "$CXX")"
BUILD_KEY="${COMPILER_NAME}-${BUILD_MODE}-F${FORTIFY_LEVEL}"
BUILD_KEY="${BUILD_KEY//[^[:alnum:]._-]/_}"
BUILD_DIR="${JDVRIF_BUILD_DIR:-$SRCDIR/build/$BUILD_KEY}"

JOBS="${JDVRIF_JOBS:-}"
if [[ -z "$JOBS" ]]; then
    if command -v nproc >/dev/null 2>&1; then
        JOBS="$(nproc)"
    else
        JOBS=4
    fi
    if (( JOBS > 8 )); then
        JOBS=8
    fi
fi
if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
    echo "JDVRIF_JOBS must be a positive integer." >&2
    exit 2
fi

cmake -E make_directory "$BUILD_DIR"
exec {BUILD_LOCK_FD}>"$BUILD_DIR/.jdvrif-build.lock"
flock "$BUILD_LOCK_FD"

GENERATOR_ARGS=()
if [[ ! -f "$BUILD_DIR/CMakeCache.txt" ]]; then
    if command -v ninja >/dev/null 2>&1; then
        GENERATOR_ARGS=(-G Ninja)
    elif command -v make >/dev/null 2>&1; then
        GENERATOR_ARGS=(-G "Unix Makefiles")
    else
        echo "Missing required build backend: install Ninja or Make." >&2
        exit 1
    fi
fi

echo "Compiling $TARGET_PATH ($BUILD_MODE, parallel incremental, $JOBS jobs)..."
env CXXFLAGS= LDFLAGS= cmake \
    "${GENERATOR_ARGS[@]}" \
    -S "$SRCDIR" \
    -B "$BUILD_DIR" \
    "-DCMAKE_CXX_COMPILER=$CXX_PATH" \
    "-DJDVRIF_BUILD_MODE=$BUILD_MODE" \
    "-DJDVRIF_FORTIFY_LEVEL=$FORTIFY_LEVEL" \
    "-DJDVRIF_SERIAL_CARRIERS=$SERIAL_CARRIERS"

cmake --build "$BUILD_DIR" --parallel "$JOBS" --target jdvrif

BUILT_BINARY="$BUILD_DIR/jdvrif"
if [[ ! -x "$BUILT_BINARY" ]]; then
    echo "Build Error: CMake did not produce an executable jdvrif binary." >&2
    exit 1
fi

if [[ ! -f "$TARGET_PATH" ]] || ! cmp -s -- "$BUILT_BINARY" "$TARGET_PATH"; then
    # Publish only a complete internal build. A configure, compile, or link
    # failure therefore leaves the previous public executable untouched.
    TEMP_TARGET="$(mktemp "$TARGET_DIR/.${TARGET_NAME}.tmp.XXXXXX")"
    trap 'rm -f -- "$TEMP_TARGET"' EXIT
    cp -- "$BUILT_BINARY" "$TEMP_TARGET"
    chmod 0755 "$TEMP_TARGET"
    mv -f -- "$TEMP_TARGET" "$TARGET_PATH"
    trap - EXIT
else
    chmod 0755 "$TARGET_PATH"
fi

echo ""
echo "Compilation successful. Executable '$TARGET_PATH' is up to date."
echo ""
TEST_DIR="$SRCDIR/tests"
[[ -f "$TEST_DIR/run_golden_tests.sh" ]] || TEST_DIR="$SRCDIR/../tests"
echo "Golden tests: bash \"$TEST_DIR/run_golden_tests.sh\" --bin \"$TARGET_PATH\""
echo "Round-trip tests: bash \"$TEST_DIR/run_roundtrip_tests.sh\" --bin \"$TARGET_PATH\""
echo "Security smoke tests: bash \"$TEST_DIR/run_security_smoke.sh\" --bin \"$TARGET_PATH\""
echo "Reddit tests: bash \"$TEST_DIR/run_reddit_tests.sh\" --bin \"$TARGET_PATH\""
echo "X-Twitter tests: bash \"$TEST_DIR/run_twitter_tests.sh\" --bin \"$TARGET_PATH\""
echo "Bluesky helper tests: bash \"$TEST_DIR/run_bsky_tests.sh\""
echo ""

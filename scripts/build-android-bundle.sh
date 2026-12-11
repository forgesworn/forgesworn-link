#!/usr/bin/env bash
# Build the exact Android hand-off consumed by KithMoot. The result contains
# two stripped JNI libraries, UniFFI Kotlin generated from an unstripped host
# cdylib, and a manifest that identifies every byte by SHA-256. No file in the
# bundle may name the builder's home folder or checkout.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

if (( $# != 0 )); then
    echo "usage: scripts/build-android-bundle.sh" >&2
    exit 2
fi

# The manifest makes a commit-level claim. Refuse tracked local changes rather
# than assigning the current HEAD to locally modified source.
if ! git diff --quiet || ! git diff --cached --quiet; then
    echo "error: build from a clean tracked worktree so the manifest commit is exact" >&2
    exit 1
fi

: "${ANDROID_NDK_HOME:=${ANDROID_NDK_ROOT:-}}"
if [[ -z "${ANDROID_NDK_HOME}" ]]; then
    echo "error: set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to an Android NDK" >&2
    exit 1
fi
export ANDROID_NDK_HOME

: "${CARGO_TARGET_DIR:=${REPO_ROOT}/target}"
export CARGO_TARGET_DIR

# Rust records absolute source paths for panic locations, and stripping keeps
# them. Map the dependency, toolchain and checkout roots to fixed names so the
# libraries do not carry the builder's home folder. These environment flags
# replace any configured rustflags; caller flags would also make the bundle
# differ from its source commit, so refuse them.
if [[ -n "${RUSTFLAGS:-}" || -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
    echo "error: unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS; the hand-off sets its own" >&2
    exit 1
fi
if [[ -z "${HOME:-}" || "${HOME}" == / ]]; then
    echo "error: HOME is unknown, so the bundle cannot be checked for the builder's home folder" >&2
    exit 1
fi
REMAP_FLAGS=(
    "--remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/cargo"
    "--remap-path-prefix=${RUSTUP_HOME:-${HOME}/.rustup}=/rustup"
    "--remap-path-prefix=${REPO_ROOT}=/forgesworn-link"
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${REMAP_FLAGS[*]}")"
export CARGO_ENCODED_RUSTFLAGS
: "${LINK_ANDROID_OUT_DIR:=${REPO_ROOT}/dist/link-ffi-android}"
export LINK_ANDROID_OUT_DIR

if [[ -e "${LINK_ANDROID_OUT_DIR}" ]]; then
    echo "error: output already exists: ${LINK_ANDROID_OUT_DIR}" >&2
    echo "       choose an empty LINK_ANDROID_OUT_DIR; existing bundles are immutable" >&2
    exit 1
fi

mkdir -p "$(dirname "${LINK_ANDROID_OUT_DIR}")"
mkdir "${LINK_ANDROID_OUT_DIR}"
JNI_OUT="${LINK_ANDROID_OUT_DIR}/jniLibs"
KOTLIN_OUT="${LINK_ANDROID_OUT_DIR}/kotlin"
mkdir -p "${JNI_OUT}" "${KOTLIN_OUT}"

echo "==> cargo ndk -t arm64-v8a -t x86_64 -P 26 -o ${JNI_OUT} build --release -p link-ffi"
cargo ndk -t arm64-v8a -t x86_64 -P 26 -o "${JNI_OUT}" build --release -p link-ffi

HOST_EXT=so
if [[ "$(uname -s)" == Darwin ]]; then
    HOST_EXT=dylib
fi
echo "==> cargo build -p link-ffi for UniFFI metadata"
cargo build -p link-ffi
HOST_LIBRARY="${CARGO_TARGET_DIR}/debug/liblink_ffi.${HOST_EXT}"
if [[ ! -s "${HOST_LIBRARY}" ]]; then
    echo "error: no host UniFFI library at ${HOST_LIBRARY}" >&2
    exit 1
fi

echo "==> generate Kotlin bindings"
cargo run -p link-ffi --bin uniffi-bindgen --features uniffi/cli -- \
    generate --library "${HOST_LIBRARY}" --language kotlin --no-format --out-dir "${KOTLIN_OUT}"
KOTLIN_FILE="${KOTLIN_OUT}/dev/forgesworn/link/ffi/link_ffi.kt"
if [[ ! -s "${KOTLIN_FILE}" ]]; then
    echo "error: UniFFI produced no Kotlin binding" >&2
    exit 1
fi
# Every UniFFI object already implements AutoCloseable.close() for native
# disposal. An exported method with that Kotlin signature produces duplicate
# overloads and makes the consumer uncompilable.
if grep -Eq '^[[:space:]]+fun `close`\(\)' "${KOTLIN_FILE}"; then
    echo "error: an exported FFI object method collides with Kotlin AutoCloseable.close()" >&2
    exit 1
fi
# Helpers that choose a route-retirement path or override the cadence deadline
# are Rust implementation details. UniFFI exports every method in an annotated
# impl block, regardless of Rust visibility, so fail the hand-off if either
# ever leaks into Kotlin again.
if grep -Eq '^[[:space:]]+fun `(deleteRoute|requestJsonWithTimeout)`\(' "${KOTLIN_FILE}"; then
    echo "error: a private LinkEngine helper leaked into the Kotlin API" >&2
    exit 1
fi

LLVM_STRIP="$(find "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" -path '*/bin/llvm-strip' -print | head -n1)"
if [[ -z "${LLVM_STRIP}" || ! -x "${LLVM_STRIP}" ]]; then
    echo "error: llvm-strip not found under ${ANDROID_NDK_HOME}" >&2
    exit 1
fi

for ABI in arm64-v8a x86_64; do
    LIBRARY="${JNI_OUT}/${ABI}/liblink_ffi.so"
    if [[ ! -s "${LIBRARY}" ]]; then
        echo "error: cargo-ndk produced no ${ABI} library" >&2
        exit 1
    fi
    "${LLVM_STRIP}" --strip-all "${LIBRARY}"
done

while IFS= read -r -d '' BUNDLE_FILE; do
    for BUILDER_PATH in "${HOME}" "${REPO_ROOT}"; do
        if LC_ALL=C grep -Fqa -- "${BUILDER_PATH}" "${BUNDLE_FILE}"; then
            echo "error: ${BUNDLE_FILE#"${LINK_ANDROID_OUT_DIR}/"} names the builder's home folder or checkout" >&2
            exit 1
        fi
    done
done < <(find "${LINK_ANDROID_OUT_DIR}" -type f -print0)

sha256() {
    shasum -a 256 "$1" | awk '{print $1}'
}

ARM64_LIBRARY="${JNI_OUT}/arm64-v8a/liblink_ffi.so"
X86_64_LIBRARY="${JNI_OUT}/x86_64/liblink_ffi.so"
MANIFEST="${LINK_ANDROID_OUT_DIR}/manifest.json"
SOURCE_COMMIT="$(git rev-parse HEAD)"

printf '%s\n' \
    '{' \
    '  "format": 1,' \
    "  \"source_commit\": \"${SOURCE_COMMIT}\"," \
    '  "min_sdk": 26,' \
    '  "files": [' \
    "    {\"path\": \"jniLibs/arm64-v8a/liblink_ffi.so\", \"sha256\": \"$(sha256 "${ARM64_LIBRARY}")\", \"bytes\": $(wc -c < "${ARM64_LIBRARY}" | tr -d ' ')}," \
    "    {\"path\": \"jniLibs/x86_64/liblink_ffi.so\", \"sha256\": \"$(sha256 "${X86_64_LIBRARY}")\", \"bytes\": $(wc -c < "${X86_64_LIBRARY}" | tr -d ' ')}," \
    "    {\"path\": \"kotlin/dev/forgesworn/link/ffi/link_ffi.kt\", \"sha256\": \"$(sha256 "${KOTLIN_FILE}")\", \"bytes\": $(wc -c < "${KOTLIN_FILE}" | tr -d ' ')}" \
    '  ]' \
    '}' > "${MANIFEST}"

echo "==> Android bundle: ${LINK_ANDROID_OUT_DIR}"
echo "    source commit: ${SOURCE_COMMIT}"
echo "    manifest SHA-256: $(sha256 "${MANIFEST}")"

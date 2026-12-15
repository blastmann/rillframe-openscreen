#!/usr/bin/env bash
# Prepares or reuses the isolated, pinned native Cast verifier toolchain.
set -euo pipefail

if [[ $# != 1 || "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
    printf 'Usage on x86-64 Linux: %s OPENSCREEN_WORKSPACE\n' "$0" >&2
    exit 2
fi

workspace="$(realpath -m "$1")"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
openscreen="$workspace/openscreen"
depot_tools="$workspace/depot_tools"
clang_dir="$openscreen/third_party/llvm-build/Release+Asserts"
tools="$workspace/gn-ninja"
openscreen_revision="$(python3 -c 'import json,re,sys; p=json.load(open(sys.argv[1])); assert p["repository"]=="blastmann/rillframe-openscreen" and re.fullmatch("[0-9a-f]{40}",p["linux"]); print(p["linux"])' "$repo/rillframe-dist/openscreen.lock.json")"
depot_revision=82ce5edfbbb5fceb92ad43f5a5f1c91cd2cbb2a5
clang_archive=clang-llvmorg-24-init-7747-g62397f8b-27.tar.xz
clang_sha=83f4a4ea3292bfc236d85575fa7af27d39180d88534bc3117b73ad1df34bb959

mkdir -p "$workspace"
exec 9>"$workspace/.rillframe-prepare.lock"
flock 9
cd "$workspace"

export DEPOT_TOOLS_UPDATE=0 DEPOT_TOOLS_METRICS=0 GIT_TERMINAL_PROMPT=0
export PATH="$depot_tools:$PATH"
export XDG_CACHE_HOME="$workspace/cache"
export CIPD_CACHE_DIR="$workspace/cipd-cache"
export VPYTHON_VIRTUALENV_ROOT="$workspace/vpython"
export GIT_CACHE_PATH="$workspace/git-cache"

pin_checkout() {
    local directory="$1" url="$2" revision="$3" actual=""
    if [[ ! -e "$directory/.git" ]]; then
        git init --quiet "$directory"
    fi
    actual="$(git -C "$directory" rev-parse --verify HEAD 2>/dev/null || true)"
    if [[ -z "$actual" ]]; then
        git -C "$directory" fetch --depth=1 "$url" "$revision"
        git -C "$directory" checkout --quiet --detach FETCH_HEAD
    elif [[ "$actual" != "$revision" ]]; then
        printf 'Unexpected Git revision in %s. Use a separate Open Screen workspace.\n' "$directory" >&2
        return 1
    fi
}

pin_checkout "$openscreen" https://github.com/blastmann/rillframe-openscreen.git "$openscreen_revision"
pin_checkout "$depot_tools" https://chromium.googlesource.com/chromium/tools/depot_tools.git "$depot_revision"

# gclient expects an origin even when the root is managed and pinned here.
if ! git -C "$openscreen" remote get-url origin >/dev/null 2>&1; then
    git -C "$openscreen" remote add origin https://github.com/blastmann/rillframe-openscreen.git
fi

if [[ ! -f "$workspace/.gclient" ]]; then
    cat > "$workspace/.gclient" <<'GCLIENT'
solutions = [
    {
        "name": "openscreen",
        "url": "https://github.com/blastmann/rillframe-openscreen.git",
        "managed": False,
        "custom_deps": {},
        "custom_vars": {
            "checkout_configuration": "minimal",
            "checkout_clang_coverage_tools": False,
            "checkout_instrumented_libraries": False,
        },
    },
]
GCLIENT
fi
if [[ ! -f "$openscreen/build/config/gclient_args.gni" ]]; then
    printf 'Preparing the pinned Open Screen dependencies in %s\n' "$workspace" >&2
    gclient sync --nohooks --ignore-dep-type=gcs --no-history --shallow --jobs 2
fi

if [[ ! -x "$tools/gn" || ! -x "$tools/ninja" ]]; then
    cat > "$workspace/rillframe-build-tools.ensure" <<'CIPD'
gn/gn/linux-amd64 git_revision:58933a7cdbc90f70f2381f0c72e76d29be1d43a9
infra/3pp/tools/ninja/linux-amd64 version:2@1.12.1.chromium.4
CIPD
    mkdir -p "$tools"
    "$depot_tools/cipd" ensure -root "$tools" -ensure-file "$workspace/rillframe-build-tools.ensure"
fi

if [[ ! -x "$clang_dir/bin/clang++" ]]; then
    url="https://commondatastorage.googleapis.com/chromium-browser-clang/Linux_x64/$clang_archive"
    archive="$workspace/$clang_archive"
    if ! printf '%s  %s\n' "$clang_sha" "$archive" | sha256sum --check --status; then
        curl --fail --location --retry 2 --output "$archive.download" "$url"
        printf '%s  %s\n' "$clang_sha" "$archive.download" | sha256sum --check
        mv -f "$archive.download" "$archive"
    fi
    mkdir -p "$clang_dir"
    tar -xJf "$archive" -C "$clang_dir"
fi

git -C "$openscreen" diff --quiet HEAD -- || { echo "Modified Open Screen fork checkout" >&2; exit 1; }
printf 'Prepared pinned Open Screen verifier at %s\n' "$openscreen"

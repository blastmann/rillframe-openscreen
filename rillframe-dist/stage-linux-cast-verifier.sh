#!/usr/bin/env bash
# Builds the pinned production-roots verifier and stages it beside a Linux host.
set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
    printf 'The Cast verifier requires Linux.\n' >&2
    exit 2
fi
if [[ $# == 3 && "$2" == --directory ]]; then
    output_directory="$(realpath -m "$3")"
elif [[ $# == 2 ]]; then
    host="$(realpath "$2")"
    if [[ ! -f "$host" || ! -x "$host" ]]; then
        printf 'A Linux host executable is required.\n' >&2
        exit 2
    fi
    output_directory="$(dirname "$host")"
else
    printf 'Usage: %s OPENSCREEN_CHECKOUT HOST_EXECUTABLE | OPENSCREEN_CHECKOUT --directory OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
checkout="$(realpath "$1")"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
pin="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["linux"])' "$repo/rillframe-dist/openscreen.lock.json")"
if [[ "$(git -C "$checkout" rev-parse HEAD)" != "$pin" ]] || ! git -C "$checkout" diff --quiet HEAD --; then
    printf 'The Open Screen checkout is not the pinned revision.\n' >&2
    exit 2
fi

output=out/rillframe-auth
cd "$checkout"
mkdir -p "$output"
exec 9>"$output/.rillframe-stage.lock"
flock 9
gn gen "$output" --args='is_debug=false symbol_level=0 use_sysroot=false use_custom_libcxx=false enable_rust=false treat_warnings_as_errors=false clang_use_chrome_plugins=false use_glib=false use_dbus=false use_perfetto=false rillframe_auth_only=true enable_rillframe_cast_auth_abi=true'
defines="$(gn desc "$output" //cast/sender:rillframe_cast_auth_abi_objects defines)"
if grep -q 'RILLFRAME_CAST_AUTH_TEST_FIXTURE_ROOTS' <<< "$defines"; then
    printf 'The production verifier target must not use fixture trust roots.\n' >&2
    exit 1
fi
ninja -C "$output" -j 2 rillframe_cast_auth

mkdir -p "$output_directory"
destination="$output_directory/librillframe_cast_auth.so"
if [[ -f "$destination" && ! -L "$destination" ]] &&
    cmp -s "$output/librillframe_cast_auth.so" "$destination" &&
    [[ "$(stat -c %a "$destination")" == 755 ]]; then
    printf '%s\n' "$destination"
    exit 0
fi
temp_file="$(mktemp "${destination}.XXXXXX")"
trap 'rm -f "$temp_file"' EXIT
install -m 0755 "$output/librillframe_cast_auth.so" "$temp_file"
mv -fT "$temp_file" "$destination"
printf '%s\n' "$destination"

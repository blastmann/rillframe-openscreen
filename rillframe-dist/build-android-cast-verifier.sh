#!/usr/bin/env bash
# Android CI build from the same independent, reviewed verifier source as Linux.
set -euo pipefail
if [[ $# != 3 || "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  echo "usage: $0 PINNED_OPENSCREEN ANDROID_NDK NEW_OUTPUT" >&2
  exit 2
fi
src="$(realpath "$1")"
ndk="$(realpath "$2")"
out="$(realpath -m "$3")"
dist="$(cd "$(dirname "$0")" && pwd -P)"
revision="$(python3 -c 'import json,re,sys; v=json.load(open(sys.argv[1])); assert v["repository"]=="blastmann/rillframe-openscreen" and re.fullmatch("[a-f0-9]{40}",v["linux"]); print(v["linux"])' "$dist/openscreen.lock.json")"
[[ "$(git -C "$src" rev-parse HEAD)" == "$revision" ]]
git -C "$src" diff --quiet HEAD --
grep -qE '^Pkg\.Revision[[:space:]]*=[[:space:]]*30\.0\.16248370[[:space:]]*$' "$ndk/source.properties"
[[ ! -e "$out" ]]
mkdir -p "$out"
# Use the same local Protobuf/Abseil sources for both host protoc and each NDK target.
cmake -S "$dist/android-cast-native/host-protoc" -B "$out/host" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DOPENSCREEN_CHECKOUT="$src"
cmake --build "$out/host" --target protoc --parallel 3
protoc="$out/host/bin/protoc"
[[ "$("$protoc" --version)" == "libprotoc 33.6" ]]
for abi in arm64-v8a armeabi-v7a x86_64; do
  cmake -S "$dist/android-cast-native" -B "$out/obj/$abi" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
    -DANDROID_PLATFORM=android-28 -DANDROID_STL=c++_static -DANDROID_ABI="$abi" \
    -DCMAKE_BUILD_TYPE=Release -DFETCHCONTENT_FULLY_DISCONNECTED=ON \
    -DOPENSCREEN_CHECKOUT="$src" -DRILLFRAME_HOST_PROTOC="$protoc"
  cmake --build "$out/obj/$abi" --target rillframe_cast_auth --parallel 3
  # Keep the linker output for diagnostics; publish only the NDK-stripped library.
  lib="$out/lib/$abi/librillframe_cast_auth.so"
  install -m 0644 -D "$out/obj/$abi/librillframe_cast_auth.so" "$lib"
  "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-unneeded "$lib"
done

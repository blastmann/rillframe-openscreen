#!/usr/bin/env python3
"""Verify and optionally promote hosted standalone Cast verifier ABI 1 packages."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import tempfile
from zipfile import ZipFile

from promotion import entry_digest, need, original_artifact, release, run_metadata, small, zipfiles

REPO = "blastmann/rillframe-openscreen"
CHANNELS = {
    "desktop": (".github/workflows/rillframe-verifier.yml", "rillframe-verifier-package", 454433018,
                ("windows-x64", "linux-x64")),
    "android": (".github/workflows/rillframe-verifier-android.yml", "rillframe-verifier-android", 454528539,
                ("android",)),
}
PINS = {
    "windows-x64": ("a525e37ae61db87919ae109d6593334d2b67c523", "e5dcf1a69ef266023e37fceb52a453c47bcfcd8c"),
    "linux-x64": ("1d60650641c35cd5f888f928bad24a21d1a314a7", "82edb658485c3714cc4bbbc26ff7df48c0a8a876"),
    "android": ("1d60650641c35cd5f888f928bad24a21d1a314a7", "82edb658485c3714cc4bbbc26ff7df48c0a8a876"),
}
ANDROID_MACHINES = {"arm64-v8a": 183, "armeabi-v7a": 40, "x86_64": 62}
LICENSES = {f"licenses/{name}.txt" for name in ("Open-Screen", "Abseil", "BoringSSL", "Protobuf", "utf8-range")}
SONAME = "librillframe_cast_auth.so"
ALLOWED_ANDROID_LIBS = {"libc.so", "libdl.so", "libm.so", "liblog.so"}


def check_elf(binary, machine, android):
    elf_class = 1 if machine == 40 else 2
    header = binary.read(64 if elf_class == 2 else 52)
    need(header[:6] == b"\x7fELF" + bytes([elf_class, 1]) and header[16:20] == bytes([3, 0, machine, 0]),
         "Wrong shared library ELF architecture")
    if android:
        off = struct.unpack_from("<Q" if elf_class == 2 else "<I", header, 32 if elf_class == 2 else 28)[0]
        entsize, count = struct.unpack_from("<HH", header, 54 if elf_class == 2 else 42)
        need(1 <= count <= 128 and entsize == (56 if elf_class == 2 else 32)
             and 0 < off <= 65536, "Invalid ELF program header table")
        binary.seek(off)
        loads = 0
        for _ in range(count):
            row = binary.read(entsize)
            if struct.unpack_from("<I", row)[0] == 1:
                loads += 1
                file_offset, virtual = struct.unpack_from("<QQ" if elf_class == 2 else "<II", row,
                                                          8 if elf_class == 2 else 4)
                alignment = struct.unpack_from("<Q" if elf_class == 2 else "<I", row,
                                               48 if elf_class == 2 else 28)[0]
                need(alignment >= 16384 and (file_offset - virtual) % 16384 == 0,
                     "Android Cast ELF LOAD segment is not 16 KiB compatible")
        need(loads > 0, "No Android Cast ELF LOAD segments")


def check_package(path, platform, run):
    expected_paths = ({"bin/rillframe_cast_auth.dll"} if platform == "windows-x64" else
                      {"bin/" + SONAME} if platform == "linux-x64" else
                      {f"lib/{abi}/{SONAME}" for abi in ANDROID_MACHINES})
    with ZipFile(path) as package:
        files = zipfiles(package)
        need(files.keys() == expected_paths | LICENSES | {"manifest.json"}, "Unexpected Cast package contents")
        manifest = json.loads(small(package, "manifest.json"))
        need(manifest["format"] == 1 and manifest["platform"] == platform and manifest["abi"] == 1 and
             (manifest["openScreenRevision"], manifest["openScreenTree"]) == PINS[platform],
             "Wrong Cast ABI or production source pins")
        expected_actions = {"hosted": True, "repository": REPO, "runId": str(run["id"]),
                            "runAttempt": str(run["run_attempt"]), "recipeRevision": run["head_sha"]}
        need(manifest["githubActions"] == expected_actions, "Cast package does not match the hosted build")
        entries = manifest["files"]
        need(entries.keys() == expected_paths | LICENSES, "Cast manifest does not cover exactly the files")
        for name, record in entries.items():
            need(record["sha256"] == entry_digest(package, name) and record["size"] == files[name].file_size,
                 f"Cast package size or digest mismatch: {name}")
        for name in expected_paths:
            with package.open(name) as binary:
                if platform == "windows-x64":
                    header = binary.read(64)
                    need(len(header) == 64 and header[:2] == b"MZ", "Wrong Cast PE header")
                    offset = struct.unpack_from("<I", header, 60)[0]
                    need(64 <= offset < 65536, "Invalid Cast PE offset")
                    binary.seek(offset)
                    need(binary.read(6) == b"PE\0\0\x64\x86", "Expected Windows x64 verifier")
                elif platform == "linux-x64":
                    check_elf(binary, 62, False)
                else:
                    need(manifest["androidApi"] == 28 and manifest["ndkVersion"] == "30.0.16248370" and
                         entries[name]["minimumLoadAlignment"] >= 16384 and
                         set(entries[name]["needed"]) <= ALLOWED_ANDROID_LIBS, "Wrong Android verifier contract")
                    check_elf(binary, ANDROID_MACHINES[name.split("/")[1]], True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--channel", choices=CHANNELS, required=True)
    p.add_argument("--revision", help="Positive release revision for ABI 1 (r2, r3, ...)", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--publish", action="store_true")
    args = p.parse_args()
    need(re.fullmatch(r"[1-9][0-9]{0,5}", args.revision), "Invalid release revision")
    workflow, branch, workflow_id, platforms = CHANNELS[args.channel]
    run = run_metadata(REPO, args.run_id, workflow, branch, "push", workflow_id)
    with tempfile.TemporaryDirectory(prefix="cast-promotion-") as tmp:
        out = Path(tmp).resolve()
        assets = []
        for platform in platforms:
            name = f"rillframe-cast-auth-{platform}"
            outer = out / f"{name}.actions"
            art = original_artifact(REPO, run, name, outer)
            package = out / f"{name}.zip"
            with ZipFile(outer) as archive:
                files = zipfiles(archive)
                need(files.keys() == {package.name}, "Unexpected Actions archive entries")
                with archive.open(package.name) as source, package.open("xb") as output:
                    shutil.copyfileobj(source, output)
            check_package(package, platform, run)
            assets.append(package)
            print(f"Verified original inner ZIP from Actions artifact {art['id']} ({platform})")
        tag = "cast-auth-android" if args.channel == "android" else "cast-auth"
        tag = f"{tag}-v1-r{args.revision}"
        release(REPO, tag, f"Rillframe Cast verifier ABI 1 ({args.channel}, r{args.revision})",
                run, assets, out, args.publish)


if __name__ == "__main__":
    main()

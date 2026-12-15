"""Verify standalone Android Cast auth libraries before making a release artifact."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

ABIS = {
    "arm64-v8a": ("ELF64", "AArch64"),
    "armeabi-v7a": ("ELF32", "ARM"),
    "x86_64": ("ELF64", "Advanced Micro Devices X86-64"),
}
FUNCTIONS = {
    f"rillframe_cast_auth_{name}@@RILLFRAME_CAST_AUTH_1"
    for name in ("abi_version", "begin", "free", "verify")
}
SYSTEM = {"libc.so", "libdl.so", "libm.so", "liblog.so"}
LIBRARY = "librillframe_cast_auth.so"


def verify_elf(info: str, abi: str) -> dict:
    elf_class, machine = ABIS[abi]
    for pattern in (
        rf"^\s*Class:\s+{elf_class}\s*$",
        rf"^\s*Machine:\s+{re.escape(machine)}\s*$",
        r"^\s*Type:\s+DYN\b",
        rf"\(SONAME\).*\[{re.escape(LIBRARY)}\]",
    ):
        if not re.search(pattern, info, re.M):
            raise ValueError(f"{abi}: unexpected ELF identity or SONAME")
    exports = re.findall(
        r"^\s*\d+:\s+\S+\s+\S+\s+(\w+)\s+(GLOBAL|WEAK)\s+"
        r"(DEFAULT|PROTECTED)\s+\d+\s+(\S+)\s*$", info, re.M
    )
    if len(exports) != len(FUNCTIONS) or {
        name for kind, bind, vis, name in exports if (kind, bind, vis) == ("FUNC", "GLOBAL", "DEFAULT")
    } != FUNCTIONS:
        raise ValueError(f"{abi}: unexpected exports")
    needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", info)
    if not set(needed) <= SYSTEM or re.search(r"\((?:RUNPATH|RPATH|TEXTREL)\)", info):
        raise ValueError(f"{abi}: unexpected native dependencies or loader flags")
    loads = [int(s, 16) for s in re.findall(r"^\s*LOAD\s+[^\n]*?\s+0x(\w+)\s*$", info, re.M)]
    if not loads or min(loads) < 16384:
        raise ValueError(f"{abi}: missing 16 KiB load segment alignment")
    return {"needed": sorted(needed), "minimumLoadAlignment": min(loads)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "source", "ndk", "out"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    opts = parser.parse_args()
    lock = json.loads(Path(__file__).with_name("openscreen.lock.json").read_text(encoding="utf-8"))
    revision = subprocess.check_output(
        ["git", "-C", str(opts.source), "rev-parse", "HEAD"], text=True,
    ).strip()
    if revision != lock["linux"]:
        raise ValueError("Wrong independent Open Screen source")
    subprocess.run(["git", "-C", str(opts.source), "diff", "--quiet", "HEAD", "--"], check=True)
    if not re.search(r"^Pkg\.Revision\s*=\s*30\.0\.16248370\s*$",
                     (opts.ndk / "source.properties").read_text(), re.M):
        raise ValueError("Wrong Android NDK")
    readelf = opts.ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
    files: dict[str, dict] = {}
    payload: dict[str, bytes] = {}
    for abi in ABIS:
        name = f"lib/{abi}/{LIBRARY}"
        path = opts.build / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"{abi}: missing regular verifier output")
        info = subprocess.check_output(
            [str(readelf), "--file-header", "--dyn-syms", "--dynamic", "--program-headers", "--wide", str(path)],
            text=True,
        )
        payload[name] = path.read_bytes()
        files[name] = {
            **verify_elf(info, abi),
            "sha256": hashlib.sha256(payload[name]).hexdigest(),
            "size": len(payload[name]),
        }
    manifest = {
        "format": 1, "platform": "android", "abiVersion": 1, "androidApi": 28,
        "ndkVersion": "30.0.16248370", "sourceRevision": revision, "files": files,
        "githubActions": {
            "repository": os.getenv("GITHUB_REPOSITORY"),
            "runId": os.getenv("GITHUB_RUN_ID"),
            "runAttempt": os.getenv("GITHUB_RUN_ATTEMPT"),
            "recipeRevision": os.getenv("GITHUB_SHA"),
        },
    }
    opts.out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(opts.out, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        for name, data in payload.items():
            archive.writestr(name, data)
    print(f"Verified {len(files)} Android Cast libraries in {opts.out}")


if __name__ == "__main__":
    main()

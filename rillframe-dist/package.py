#!/usr/bin/env python3
"""Package only the standalone production Cast verifier and its licenses."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile


PINS = {
    "windows-x64": ("a525e37ae61db87919ae109d6593334d2b67c523",
                    "e5dcf1a69ef266023e37fceb52a453c47bcfcd8c", "rillframe_cast_auth.dll"),
    "linux-x64": ("1d60650641c35cd5f888f928bad24a21d1a314a7",
                  "82edb658485c3714cc4bbbc26ff7df48c0a8a876", "librillframe_cast_auth.so"),
}
LICENSES = {
    "Open-Screen.txt": "LICENSE",
    "Abseil.txt": "third_party/abseil/src/LICENSE",
    "BoringSSL.txt": "third_party/boringssl/src/LICENSE",
    "Protobuf.txt": "third_party/protobuf/LICENSE",
    "utf8-range.txt": "third_party/protobuf/third_party/utf8_range/LICENSE",
}


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PINS, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    commit, tree, library = PINS[args.platform]
    source = args.source.resolve()
    expected_windows = args.platform == "windows-x64"
    if expected_windows != (os.name == "nt") or not expected_windows and not sys.platform.startswith("linux"):
        parser.error("Validate the native artifact on its target host")
    actual = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD", "HEAD^{tree}"],
                                     text=True).splitlines()
    if actual != [commit, tree]:
        raise ValueError("Unexpected Open Screen production fork revision")
    subprocess.run(["git", "-C", str(source), "diff", "--quiet", "HEAD", "--"], check=True)
    actual_lib = args.library.resolve()
    if actual_lib.name != library or not actual_lib.is_file():
        raise ValueError("Wrong Cast verifier filename")
    handle = ctypes.CDLL(str(actual_lib))
    abi = handle.rillframe_cast_auth_abi_version
    abi.argtypes = []
    abi.restype = ctypes.c_uint32
    if abi() != 1:
        raise ValueError("Unsupported Cast verifier ABI")
    for export in ("begin", "verify", "free"):
        getattr(handle, "rillframe_cast_auth_" + export)
    files = {"bin/" + library: actual_lib, **{"licenses/" + name: source / path for name, path in LICENSES.items()}}
    proof = {"format": 1, "openScreenRevision": commit, "openScreenTree": tree, "platform": args.platform,
             "abi": 1, "githubActions": {
                 "hosted": (os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"),
                 "repository": os.environ.get("GITHUB_REPOSITORY"), "runId": os.environ.get("GITHUB_RUN_ID"),
                 "runAttempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "recipeRevision": os.environ.get("GITHUB_SHA"),
             },
             "files": {name: {"sha256": sha(path), "size": path.stat().st_size} for name, path in files.items()}}
    if args.out.name != f"rillframe-cast-auth-{args.platform}.zip":
        raise ValueError("Unexpected output package name")
    with zipfile.ZipFile(args.out, "x", zipfile.ZIP_DEFLATED) as package:
        for name, path in sorted(files.items()):
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"Invalid payload: {path}")
            package.write(path, name)
        package.writestr("manifest.json", json.dumps(proof, indent=2) + "\n")
    print(f"{sha(args.out)}  {args.out.name}")


if __name__ == "__main__":
    main()

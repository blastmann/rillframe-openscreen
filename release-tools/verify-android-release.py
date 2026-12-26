#!/usr/bin/env python3
"""Independent, read-only proof of already published Android Cast ABI 1 r1."""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import urllib.request
from zipfile import ZipFile

from promotion import api, digest, need, run_metadata, small, zipfiles

REPO = "blastmann/rillframe-openscreen"
TAG = "cast-auth-android-v1-r1"
RELEASE_ID = 482650214
ASSET_ID = 883146555
ASSET = "rillframe-cast-auth-android.zip"
SIZE = 1887863
ZIP_SHA = "2fccb02e747458a35f017372a9d9f9ea3785b6fee27744051354908c5bfec432"
MANIFEST_SHA = "6ce82813ff13e07d031f61c2583b4265f743c4f3a275304d7bb116e3f78bfc75"
RUN_ID = "49456673655"
RECIPE = "2c4fb8f668de594503b0a88e5013fc423aa7f08a"
WORKFLOW = ".github/workflows/rillframe-verifier-android.yml"
BRANCH = "rillframe-verifier-android"
WORKFLOW_ID = 454528539
NDK = "30.0.16248370"
SONAME = "librillframe_cast_auth.so"
ABIS = {"arm64-v8a": ("ELF64", "AArch64", 16384),
        "armeabi-v7a": ("ELF32", "ARM", 4096),
        "x86_64": ("ELF64", "Advanced Micro Devices X86-64", 16384)}
EXPORTS = {f"rillframe_cast_auth_{name}@@RILLFRAME_CAST_AUTH_1"
           for name in ("abi_version", "begin", "free", "verify")}
SYSTEM = {"libc.so", "libdl.so", "libm.so", "liblog.so"}
REPORT_MAX = 2 * 1024 * 1024
STAGE_MAX = 32 * 1024 * 1024


def sha(data):
    return hashlib.sha256(data).hexdigest()


def exact_metadata(rel, asset, ref, run):
    expected = {"id": ASSET_ID, "name": ASSET, "state": "uploaded",
                "size": SIZE, "digest": "sha256:" + ZIP_SHA}
    need(rel["id"] == RELEASE_ID and rel["tag_name"] == TAG
         and rel["draft"] is False and rel["prerelease"] is False
         and len(rel["assets"]) == 1, "Unexpected fixed release")
    for actual in (rel["assets"][0], asset):
        need(all(actual.get(k) == v for k, v in expected.items()), "Unexpected release asset")
    need(ref["ref"] == "refs/tags/" + TAG and ref["object"]["type"] == "commit"
         and ref["object"]["sha"] == RECIPE, "Unexpected release tag object")
    need(run["id"] == int(RUN_ID) and run["head_sha"] == RECIPE
         and type(run["run_attempt"]) is int and run["run_attempt"] == 1,
         "Unexpected original producer run")


def identities():
    rel = api(f"repos/{REPO}/releases/tags/{TAG}")
    asset = api(f"repos/{REPO}/releases/assets/{ASSET_ID}")
    ref = api(f"repos/{REPO}/git/ref/tags/{TAG}")
    run = run_metadata(REPO, RUN_ID, WORKFLOW, BRANCH, "push", WORKFLOW_ID)
    exact_metadata(rel, asset, ref, run)
    return run


def original_zip(target):
    # Public fixed release; no credential header is sent to release CDN.
    url = f"https://github.com/{REPO}/releases/download/{TAG}/{ASSET}"
    with urllib.request.urlopen(url, timeout=60) as response:
        need(response.status == 200, "Release download not successful")
        data = response.read(SIZE + 1)
    need(len(data) == SIZE and sha(data) == ZIP_SHA, "Original release ZIP mismatch")
    with target.open("xb") as output:
        output.write(data)


def original_package(path, run):
    need(path.stat().st_size == SIZE and digest(path) == ZIP_SHA, "Original release ZIP mismatch")
    # Reuse the existing promotion package validator; never call its CLI or publisher.
    spec = importlib.util.spec_from_file_location("cast_package_check", Path(__file__).with_name("release-cast.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.check_package(path, "android", run)
    with ZipFile(path) as package:
        files = zipfiles(package)
        need(sum(x.file_size for x in files.values()) <= STAGE_MAX, "Excessive exact stage")
        raw = small(package, "manifest.json")
        need(sha(raw) == MANIFEST_SHA, "Original release manifest mismatch")
        return json.loads(raw)



def dynamic_symbols(info):
    # Parse the complete declared .dynsym table; no prefilter may discard a
    # malformed public row. readelf -W emits one logical symbol per line.
    lines=info.splitlines()
    headings=[(i,re.fullmatch(r"\s*Symbol table '\.dynsym' contains ([0-9]+) entries:\s*",line))
              for i,line in enumerate(lines) if re.search(r"Symbol table ['\"]\.dynsym['\"]",line)]
    need(len(headings)==1 and headings[0][1], "Missing/ambiguous .dynsym heading")
    begin,heading=headings[0]; count=int(heading.group(1))
    need(1<=count<=65536, "Invalid .dynsym entry count")
    need(begin+1<len(lines) and re.fullmatch(r"\s*Num:\s+Value\s+Size\s+Type\s+Bind\s+Vis\s+Ndx\s+Name\s*",lines[begin+1]),"Missing .dynsym columns")
    start=begin+2; rows=[]
    need(start+count<=len(lines),"Truncated .dynsym table")
    pattern=r"\s*([0-9]+):\s+([0-9a-fA-F]+)\s+([0-9]+)\s+(NOTYPE|OBJECT|FUNC|SECTION|FILE|COMMON|TLS|IFUNC|GNU_IFUNC)\s+(LOCAL|GLOBAL|WEAK|UNIQUE|GNU_UNIQUE)\s+(DEFAULT|INTERNAL|HIDDEN|PROTECTED)\s+(\S+)(?:\s+(.*?))?\s*"
    for expected,line in enumerate(lines[start:start+count]):
        row=re.fullmatch(pattern,line)
        need(row,"Malformed .dynsym row")
        ordinal,value,size,kind,bind,vis,index,name=row.groups()
        need(int(ordinal)==expected,"Duplicate or noncontiguous .dynsym index")
        name=name or ""
        need(re.fullmatch(r"[0-9]+",index) is not None or index in {"UND","ABS","COM"},"Unexpected .dynsym section index")
        if expected==0:
            need((int(value,16),int(size),kind,bind,vis,index,name)==(0,0,"NOTYPE","LOCAL","DEFAULT","UND",""),"Invalid null .dynsym entry")
        else:
            need(bool(name),"Missing .dynsym symbol name")
        rows.append((value,size,kind,bind,vis,index,name))
    # Numeric rows after the declared table would be an unaccounted symbol.
    need(not any(re.match(r"\s*\d+:",line) for line in lines[start+count:]),"Unexpected extra .dynsym row")
    return rows


def parse_report(info, abi):
    klass, machine, page = ABIS[abi]
    for pattern in (rf"^\s*Class:\s+{klass}\s*$",
                    rf"^\s*Machine:\s+{re.escape(machine)}\s*$",
                    r"^\s*Type:\s+DYN\b[^\n]*$",
                    r"^\s*Data:\s+2's complement, little endian\s*$"):
        need(len(re.findall(pattern, info, re.M)) == 1, f"{abi}: wrong ELF identity")
    need(re.findall(r"\(SONAME\).*\[([^\]]+)\]", info) == [SONAME], f"{abi}: wrong SONAME")
    needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", info)
    need(len(needed) == len(set(needed)) and set(needed) <= SYSTEM and not re.search(
        r"\((?:RUNPATH|RPATH|TEXTREL)\)|\(FLAGS\).*\bTEXTREL\b", info), f"{abi}: unexpected loader dependencies")
    exports = []
    nodes = 0
    for value,size,kind,bind,vis,index,name in dynamic_symbols(info):
        if bind not in {"GLOBAL","WEAK","UNIQUE","GNU_UNIQUE"} or vis not in {"DEFAULT","PROTECTED"}: continue
        if index == "UND":
            continue
        if (int(value, 16), int(size), kind, bind, vis, index, name) == (0, 0, "OBJECT", "GLOBAL", "DEFAULT", "ABS", "RILLFRAME_CAST_AUTH_1"):
            nodes += 1
            continue
        need(re.fullmatch(r"[0-9]+",index) is not None and int(index) > 0 and (kind, bind, vis) == ("FUNC", "GLOBAL", "DEFAULT")
             and name in EXPORTS, f"{abi}: unexpected public symbol")
        exports.append(name)
    need(nodes <= 1 and set(exports) == EXPORTS and len(exports) == len(EXPORTS), f"{abi}: wrong exports")
    rows = []
    for line in info.splitlines():
        if not re.match(r"^\s*(?:LOAD|GNU_RELRO)\b", line):
            continue
        row = re.fullmatch(r"\s*(LOAD|GNU_RELRO)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+([RWE ]*?)\s+(0x[0-9a-fA-F]+)\s*", line)
        need(row, f"{abi}: malformed program header")
        name, off, addr, _, filesz, memsz, flags, align = row.groups()
        off, addr, filesz, memsz, align = (int(v, 16) for v in (off, addr, filesz, memsz, align))
        need(filesz <= memsz, f"{abi}: invalid segment")
        if name == "LOAD":
            need(align >= 16384 and not align & (align - 1) and off % align == addr % align,
                 f"{abi}: LOAD not aligned")
        rows.append(dict(type=name, offset=off, virtual=addr, fileBytes=filesz,
                         memoryBytes=memsz, flags=flags.replace(" ", ""), alignment=align))
    loads = [x for x in rows if x["type"] == "LOAD"]
    relros = [x for x in rows if x["type"] == "GNU_RELRO"]
    need(loads and len(relros) == 1, f"{abi}: missing or duplicate RELRO")
    start = relros[0]["virtual"]
    end = start + relros[0]["memoryBytes"]
    containing = [x for x in loads if x["virtual"] <= start and end <= x["virtual"] + x["memoryBytes"]]
    need(end > start and len(containing) == 1 and "W" in containing[0]["flags"],
         f"{abi}: invalid writable RELRO extent")
    floor, ceil = start - start % page, end + (-end % page)
    for x in loads:
        a, b = x["virtual"], x["virtual"] + x["memoryBytes"]
        if "W" not in x["flags"] or a == b:
            continue
        need(not (floor < start and a < start and floor < b) and not (end < ceil and a < ceil and end < b),
             f"{abi}: writable RELRO padding")
    return dict(soname=SONAME, needed=sorted(needed), exports=sorted(exports), pageBytes=page,
                minimumLoadAlignment=min(x["alignment"] for x in loads), programHeaders=rows)


def tool_identity(ndk):
    properties = ndk / "source.properties"
    need(properties.is_file() and 0 < properties.stat().st_size <= 64 * 1024, "Missing/oversized NDK metadata")
    raw = properties.read_bytes()
    need(re.findall(rb"(?m)^\s*Pkg\.Revision\s*=\s*([^\r\n]+?)\s*$", raw) == [NDK.encode()],
         "Wrong NDK revision")
    tool = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
    resolved = tool.resolve(strict=True)
    need(resolved.parent == tool.parent.resolve(strict=True) and resolved.name in ("llvm-readelf", "llvm-readobj")
         and stat.S_ISREG(resolved.stat().st_mode), "Unexpected NDK readelf target")
    return tool, raw, resolved.name, digest(resolved)


def inspect(tool, target):
    command = [str(tool), "--file-header", "--dyn-syms", "--dynamic", "--program-headers", "--wide", str(target)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            out = pool.submit(process.stdout.read, REPORT_MAX+1)
            err = pool.submit(process.stderr.read, 65537)
            try:
                raw = out.result(timeout=15)
                stderr = err.result(timeout=15)
                need(0 < len(raw) <= REPORT_MAX and not stderr, "Oversized or unexpected readelf output")
                need(process.wait(timeout=5) == 0, "readelf failed")
                return raw
            except BaseException:
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise


def inventory_sha(files):
    canonical = "".join(f"{name}\0{record['size']}\0{record['sha256']}\n"
                        for name, record in sorted(files.items()))
    return sha(canonical.encode("utf-8"))


def proof(ndk, out):
    run = identities()
    # Token is only used for read-only GitHub metadata, never for local tool execution.
    os.environ.pop("GH_TOKEN", None)
    os.environ.pop("GITHUB_TOKEN", None)
    before = tool_identity(ndk)
    tool, properties, tool_name, tool_sha = before
    out.mkdir(parents=False, exist_ok=False)
    receipt = dict(schema=1, status="verified_existing_release_static_only", repository=REPO,
                   releaseId=RELEASE_ID, tag=TAG, assetId=ASSET_ID, assetBytes=SIZE,
                   archiveSha256=ZIP_SHA, manifestSha256=MANIFEST_SHA,
                   producerRun=int(RUN_ID), producerAttempt=1, producerRecipe=RECIPE,
                   ndkVersion=NDK, sourcePropertiesSha256=sha(properties),
                   resolvedReadelfName=tool_name, resolvedReadelfSha256=tool_sha,
                   readelfHashObservedNotSourceLock=True, reports={}, files={},
                   originalReleaseArchiveReverified=True, originalProducerExecutionReplayed=False,
                   actualDeviceAbiLoadVerified=False,
                   dsoExecuted=False, appPackaged=False, liveCastVerified=False, releaseChanged=False)
    with tempfile.TemporaryDirectory(prefix="cast-release-proof-") as scratch:
        stage = Path(scratch)
        archive = stage / ASSET
        original_zip(archive)
        manifest = original_package(archive, run)
        with ZipFile(archive) as package:
            raw_manifest = small(package, "manifest.json")
            need(sha(raw_manifest) == MANIFEST_SHA, "Manifest changed during inspection")
            receipt["openScreenRevision"] = manifest["openScreenRevision"]
            receipt["openScreenTree"] = manifest["openScreenTree"]
            receipt["androidApi"] = manifest["androidApi"]
            for name, record in manifest["files"].items():
                receipt["files"][name] = {"size": record["size"], "sha256": record["sha256"]}
            for abi in ABIS:
                name = f"lib/{abi}/{SONAME}"
                record = manifest["files"][name]
                data = package.read(name)
                need(len(data) == record["size"] and sha(data) == record["sha256"], "Stage digest mismatch")
                path = stage / abi
                with path.open("xb") as output:
                    output.write(data)
                raw = inspect(tool, path)
                result = parse_report(raw.decode("utf-8", errors="strict"), abi)
                need(result["needed"] == sorted(record["needed"])
                     and result["minimumLoadAlignment"] == record["minimumLoadAlignment"]
                     and digest(path) == record["sha256"], f"{abi}: proof differs from original manifest")
                report = abi + ".readelf.txt"
                (out / report).write_bytes(raw)
                receipt["reports"][abi] = dict(result, report=report, reportBytes=len(raw), reportSha256=sha(raw))
        need(digest(archive) == ZIP_SHA and tool_identity(ndk) == before, "Inputs changed during verification")
        # Canonical inventory covers the verified release payload and exact manifest.
        # This is not a producer filesystem hash or an installed-app receipt.
        receipt["files"]["manifest.json"] = {"size": len(raw_manifest), "sha256": MANIFEST_SHA}
        receipt["verifiedReleaseInventorySha256"] = inventory_sha(receipt["files"])
        receipt["extractedAbiInventorySha256"] = inventory_sha({
            name: record for name, record in receipt["files"].items() if name.startswith("lib/")})
        (out / "manifest.json").write_bytes(raw_manifest)
    (out / "source.properties").write_bytes(properties)
    (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Existing release static proof only: no library execution, build, APK or publication.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ndk", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    proof(a.ndk.absolute(), a.output.absolute())

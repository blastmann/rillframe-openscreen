"""Promote the exact Android verifier build without repackaging it."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import zipfile
from urllib.request import Request, urlopen

REPO = "blastmann/rillframe-openscreen"
RUN = 49456673655
RECIPE = "2c4fb8f668de594503b0a88e5013fc423aa7f08a"
TAG = "cast-auth-android-v1-r1"
ASSET = "rillframe-cast-auth-android.zip"
SOURCE_REV = "1d60650641c35cd5f888f928bad24a21d1a314a7"
SOURCE_TREE = "82edb658485c3714cc4bbbc26ff7df48c0a8a876"
LIBS = {f"lib/{abi}/librillframe_cast_auth.so" for abi in ("arm64-v8a", "armeabi-v7a", "x86_64")}
NOTICES = {f"licenses/{name}.txt" for name in ("Open-Screen", "Abseil", "BoringSSL", "Protobuf", "utf8-range")}
LIMIT = 64 * 1024 * 1024


def gh(*args):
    return subprocess.check_output(("gh", *args), text=True).strip()


def validate(path):
    if path.name != ASSET or not path.is_file() or path.is_symlink() or path.stat().st_size > LIMIT:
        raise ValueError("Unexpected hosted asset")
    run = json.loads(gh("api", f"repos/{REPO}/actions/runs/{RUN}"))
    if (run["conclusion"], run["run_attempt"], run["head_sha"], run["head_branch"], run["event"]) != (
        "success", 1, RECIPE, "rillframe-verifier-android", "push",
    ):
        raise ValueError("Exact trusted Android Cast build did not succeed")
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        paths = LIBS | NOTICES
        if (
            len(entries) != len(paths) + 1 or set(z.namelist()) != paths | {"manifest.json"}
            or sum(i.file_size for i in entries) > LIMIT
            or any(i.is_dir() or not i.file_size or stat.S_IFMT(i.external_attr >> 16) not in (0, stat.S_IFREG) for i in entries)
        ):
            raise ValueError(f"Unexpected Android verifier archive: {len(entries)} entries, {sum(i.file_size for i in entries)} unpacked bytes")
        manifest = json.loads(z.read("manifest.json"))
        if (
            (manifest["format"], manifest["platform"], manifest["abi"], manifest["androidApi"], manifest["ndkVersion"],
             manifest["openScreenRevision"], manifest["openScreenTree"])
            != (1, "android", 1, 28, "30.0.16248370", SOURCE_REV, SOURCE_TREE)
            or manifest["githubActions"] != {
                "hosted": True, "repository": REPO, "runId": str(RUN), "runAttempt": "1", "recipeRevision": RECIPE,
            } or set(manifest["files"]) != paths
        ):
            raise ValueError("Hosted Android Cast proof differs")
        for name in paths:
            data = z.read(name)
            entry = manifest["files"][name]
            if entry["sha256"] != hashlib.sha256(data).hexdigest() or entry["size"] != len(data):
                raise ValueError(f"Payload mismatch: {name}")
            if name in LIBS and (
                not data.startswith(b"\x7fELF") or entry["minimumLoadAlignment"] < 16384
                or not set(entry["needed"]) <= {"libc.so", "libdl.so", "libm.so", "liblog.so"}
            ):
                raise ValueError(f"ELF verification proof mismatch: {name}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    if os.getenv("GITHUB_ACTIONS") != "true" or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted" or os.getenv("GITHUB_REPOSITORY") != REPO:
        raise ValueError("Only the independent repository's hosted promotion can publish")
    path = Path(sys.argv[1])
    digest = validate(path)
    exists = gh("api", "--paginate", f"repos/{REPO}/releases", "--jq", f'.[] | select(.tag_name=="{TAG}") | .id')
    if exists:
        raise ValueError("Refusing to edit or replace an existing Android verifier release")
    route = f"repos/{REPO}/releases"
    draft = json.loads(gh(
        "api", "-X", "POST", route, "-F", "draft=true", "-f", f"tag_name={TAG}",
        "-f", f"target_commitish={RECIPE}", "-f", "name=Standalone Android Cast authentication verifier v1 r1",
        "-f", f"body=Three NDK ABIs, ABI v1 and 16 KiB alignment, independent build {RUN}.\n\nSHA-256: {digest}",
    ))
    if not draft["draft"] or draft["tag_name"] != TAG or draft["target_commitish"] != RECIPE:
        raise ValueError("New release draft did not match the pinned build")
    release_id = int(draft["id"])
    # Upload and publish by the confirmed draft ID; draft tags may not resolve immediately.
    upload = Request(
        f"https://uploads.github.com/repos/{REPO}/releases/{release_id}/assets?name={ASSET}",
        data=path.read_bytes(), method="POST",
        headers={"Authorization": f"Bearer {os.environ['GH_TOKEN']}", "Content-Type": "application/zip"},
    )
    with urlopen(upload, timeout=90) as response:
        asset = json.load(response)
    if asset["name"] != ASSET or asset.get("digest") != "sha256:" + digest:
        raise ValueError("GitHub's received asset does not match the hosted ZIP")
    confirmed = json.loads(gh("api", f"{route}/{release_id}"))
    if not confirmed["draft"] or confirmed["target_commitish"] != RECIPE or {
        a["name"]: a.get("digest") for a in confirmed["assets"]
    } != {ASSET: "sha256:" + digest}:
        raise ValueError("Draft identity or asset changed before publication")
    public = json.loads(gh("api", "-X", "PATCH", f"{route}/{release_id}", "-F", "draft=false"))
    ref = json.loads(gh("api", f"repos/{REPO}/git/ref/tags/{TAG}"))["object"]
    if ref["type"] == "tag":
        ref = json.loads(gh("api", f"repos/{REPO}/git/tags/{ref['sha']}"))["object"]
    if public["draft"] or public["target_commitish"] != RECIPE or (ref["type"], ref["sha"]) != ("commit", RECIPE):
        raise ValueError("Public Android verifier release/tag did not match the pinned build")
    print(f"Published {TAG} with verified Android Cast package sha256:{digest}")


if __name__ == "__main__":
    main()

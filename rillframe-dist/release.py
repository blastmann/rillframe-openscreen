import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import zipfile

from package import LICENSES, PINS

REPO = "blastmann/rillframe-openscreen"
TAG = "cast-auth-v1-r1"
BUILD = "49434607860"
RECIPE = "fc1dc5c9b7ffceb3b83d23100466f18b9d6116eb"
DRAFT = "482526601"


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect(path, platform):
    commit, tree, library = PINS[platform]
    bin_name = f"bin/{library}"
    names = {bin_name, *(f"licenses/{name}" for name in LICENSES)}
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        require(len(entries) == len(names) + 1 and set(archive.namelist()) == names | {"manifest.json"}, "Unexpected ZIP entries")
        require(all(not i.is_dir() and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG)
                    and 0 < i.file_size <= 64 * 1024**2 for i in entries), "Invalid ZIP entries")
        proof = json.loads(archive.read("manifest.json"))
        require((proof["format"], proof["platform"], proof["abi"], proof["openScreenRevision"], proof["openScreenTree"])
                == (1, platform, 1, commit, tree), "Wrong package identity")
        expected = {"repository": REPO, "runId": BUILD,
                    "runAttempt": "1", "recipeRevision": RECIPE,
                    "hosted": True}
        require(proof["githubActions"] == expected, "Wrong package provenance")
        require(set(proof["files"]) == names, "Wrong manifest paths")
        for name in names:
            data = archive.read(name)
            require(proof["files"][name] == {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                    f"Payload checksum mismatch: {name}")
            if name == bin_name:
                if platform == "windows-x64":
                    require(data[:2] == b"MZ" and len(data) > 0x40, "Not a PE file")
                    start = struct.unpack_from("<I", data, 0x3C)[0]
                    require(data[start:start+6] == b"PE\x00\x00\x64\x86", "Not an x64 PE")
                else:
                    require(data[:6] == b"\x7fELF\x02\x01" and data[16:20] == b"\x03\x00\x3e\x00", "Not an x64 ELF shared library")
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def publish(root):
    recipe = RECIPE
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REF") == "refs/heads/rillframe-verifier-release", "Unexpected release environment")
    paths = {p: root / f"rillframe-cast-auth-{p}.zip" for p in PINS}
    hashes = {path.name: inspect(path, p) for p, path in paths.items()}
    build = json.loads(gh("api", f"repos/{REPO}/actions/runs/{BUILD}"))
    require((build["head_sha"], build["run_attempt"], build["workflow_id"], build["head_branch"])
            == (RECIPE, 1, 454433018, "rillframe-verifier-package"), "Unexpected hosted build run")
    jobs = json.loads(gh("api", f"repos/{REPO}/actions/runs/{BUILD}/attempts/1/jobs"))
    require({row["name"]: row["conclusion"] for row in jobs["jobs"]}.items()
            >= {"linux": "success", "windows": "success"}.items(), "Hosted build jobs must succeed")
    route = f"repos/{REPO}/releases/{DRAFT}"
    release = json.loads(gh("api", route))
    require(release["tag_name"] == TAG and release["target_commitish"] == recipe, "Unexpected draft release")
    existing = {asset["name"]: asset["digest"] for asset in release["assets"]}
    require(all(hashes.get(name) == digest for name, digest in existing.items()), "Existing release asset differs")
    if release["draft"]:
        for path in paths.values():
            if path.name not in existing:
                gh("release", "upload", TAG, str(path), "--repo", REPO)
    route = f"repos/{REPO}/releases/{release['id']}"
    release = json.loads(gh("api", route))
    require({a["name"]: a["digest"] for a in release["assets"]} == hashes, "GitHub release digests differ")
    if release["draft"]:
        gh("api", "-X", "PATCH", route, "-F", "draft=false")
    public = json.loads(gh("api", route))
    ref = json.loads(gh("api", f"repos/{REPO}/git/ref/tags/{TAG}"))
    obj = ref["object"]
    if obj["type"] == "tag":
        obj = json.loads(gh("api", f"repos/{REPO}/git/tags/{obj['sha']}"))["object"]
    require(not public["draft"] and obj["type"] == "commit" and obj["sha"] == recipe, "Public tag not verified")
    print(public["html_url"])


if __name__ == "__main__":
    publish(Path(sys.argv[1]))

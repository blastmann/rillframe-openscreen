"""Promotion helpers: only original hosted bytes, never execute/extract untrusted code."""
import hashlib
import json
import os
import re
import stat
import subprocess

SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
RUN = re.compile(r"[1-9][0-9]{0,17}\Z")
BUDGET = 1024 ** 3


def need(condition, message):
    if not condition:
        raise ValueError(message)


def gh(*args):
    return subprocess.check_output(["gh", *args], timeout=60)


def api(endpoint):
    return json.loads(gh("api", "--hostname", "github.com", endpoint))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def zipfiles(archive):
    seen = set()
    files = {}
    total = 0
    for item in archive.infolist():
        name = item.filename.removesuffix("/")
        pieces = name.split("/")
        need(not name.startswith("/") and not any(p in ("", ".", "..") for p in pieces)
             and not any(c in name for c in ("\\", ":", "\n", "\r", "\0"))
             and not stat.S_ISLNK(item.external_attr >> 16) and name.casefold() not in seen,
             f"Unsafe, linked or duplicate ZIP member: {item.filename!r}")
        seen.add(name.casefold())
        if not item.is_dir():
            total += item.file_size
            need(item.file_size > 0 and total <= BUDGET, f"Empty or excessive ZIP contents: {name}")
            files[name] = item
    need(bool(files), "Empty ZIP")
    return files


def entry_digest(archive, name):
    with archive.open(name) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def small(archive, name):
    need(archive.getinfo(name).file_size <= 256 * 1024, f"Oversized metadata: {name}")
    return archive.read(name)


def run_metadata(repository, run_id, workflow, branch, event, workflow_id):
    need(RUN.fullmatch(run_id), "Invalid Actions run ID")
    run = api(f"repos/{repository}/actions/runs/{run_id}")
    for key, expected in (
            ("id", int(run_id)), ("path", workflow), ("head_branch", branch),
            ("event", event), ("status", "completed"), ("conclusion", "success"),
            ("workflow_id", workflow_id)):
        need(run[key] == expected, f"Wrong build run {key}: {run[key]!r}")
    need(run["head_repository"]["full_name"] == repository and
         run["repository"]["full_name"] == repository and SHA.fullmatch(run["head_sha"])
         and type(run["run_attempt"]) is int and run["run_attempt"] > 0, "Wrong build run identity")
    return run


def original_artifact(repository, run, name, target):
    run_id = run["id"]
    result = api(f"repos/{repository}/actions/runs/{run_id}/artifacts?per_page=100")
    need(result["total_count"] == len(result["artifacts"]), "Refusing partially listed artifacts")
    matches = [a for a in result["artifacts"] if a["name"] == name]
    need(len(matches) == 1, f"Expected exactly one artifact {name}")
    artifact = matches[0]
    need(artifact["expired"] is False and DIGEST.fullmatch(artifact.get("digest") or "")
         and type(artifact["id"]) is int and artifact["id"] > 0
         and 0 < artifact["size_in_bytes"] <= BUDGET, f"Invalid artifact identity: {name}")
    identity = api(f"repos/{repository}/actions/artifacts/{artifact['id']}")
    need(all(identity[key] == artifact[key] for key in ("id", "name", "expired", "digest", "size_in_bytes"))
         and identity["workflow_run"]["id"] == run_id
         and identity["workflow_run"]["head_sha"] == run["head_sha"], f"Wrong source for artifact {name}")
    with target.open("xb") as output:
        subprocess.run(["gh", "api", "--hostname", "github.com",
                        f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
                       stdout=output, check=True, timeout=300)
    need(target.stat().st_size == artifact["size_in_bytes"]
         and "sha256:" + digest(target) == artifact["digest"], f"Hosted artifact digest mismatch for {name}")
    return artifact


def release(repository, tag, title, run, asset_paths, out, publish):
    paths = list(asset_paths)
    names = {path.name for path in paths}
    need(len(names) == len(paths) and "SHA256SUMS" not in names, "Conflicting release asset names")
    sums = out / "SHA256SUMS"
    sums.write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(paths)), encoding="ascii", newline="\n")
    paths.append(sums)
    notes = (f"Unchanged binaries from https://github.com/{repository}/actions/runs/{run['id']} "
             f"(attempt {run['run_attempt']}, source {run['head_sha']}). No rebuild.\n\n"
             "See SHA256SUMS and included notices. This is a dependency release, not the Rillframe app.\n")
    print(f"Verified {tag}:\n{sums.read_text()}", flush=True)
    if not publish:
        print("Validation only: no release, tag or asset was changed.")
        return
    need(os.getenv("GITHUB_ACTIONS") == "true" and os.getenv("GITHUB_REPOSITORY") == repository
         and os.getenv("GITHUB_REF") == "refs/heads/main", "Publication is only allowed in this repository's main workflow")
    remote = subprocess.run(["git", "ls-remote", "--exit-code", "--tags",
                             f"https://github.com/{repository}.git", f"refs/tags/{tag}"],
                            capture_output=True, timeout=30)
    need(remote.returncode == 2, "Release tag already exists or could not be checked; will not overwrite")
    existing = gh("api", "--hostname", "github.com", "--paginate",
                  f"repos/{repository}/releases?per_page=100", "--jq", ".[].tag_name").decode().splitlines()
    need(tag not in existing, "Release or draft already exists; will not modify it")
    refname = f"refs/tags/{tag}"
    ref_endpoint = f"repos/{repository}/git/ref/tags/{tag}"

    def check_ref(ref):
        need(ref["ref"] == refname and ref["object"]["type"] == "commit"
             and ref["object"]["sha"] == run["head_sha"], "Release tag does not point to the verified build commit")

    # Ref creation is atomic and fails if the name exists. No Release API writes
    # before the exact lightweight tag has been checked by a separate GET.
    new_ref = json.loads(gh("api", "--hostname", "github.com", "--method", "POST",
                            f"repos/{repository}/git/refs", "-f", f"ref={refname}",
                            "-f", f"sha={run['head_sha']}"))
    check_ref(new_ref)
    check_ref(api(ref_endpoint))
    gh("release", "create", tag, *(str(p) for p in paths), "--repo", repository,
       "--verify-tag", "--title", title, "--notes", notes, "--draft", "--latest=false")
    draft = json.loads(gh("release", "view", tag, "--repo", repository,
                          "--json", "isDraft,tagName,assets"))
    expected = {p.name: (p.stat().st_size, "sha256:" + digest(p)) for p in paths}
    actual = {a["name"]: (a["size"], a["digest"]) for a in draft["assets"] if a["state"] == "uploaded"}
    need(draft["isDraft"] and draft["tagName"] == tag and
         len(draft["assets"]) == len(expected) and actual == expected,
         "New draft assets do not match verified bytes; leaving the draft unpublished")
    check_ref(api(ref_endpoint))
    print(gh("release", "edit", tag, "--repo", repository, "--draft=false", "--latest=false").decode().strip())

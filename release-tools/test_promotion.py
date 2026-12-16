"""Offline tests for the common promotion trust and no-mutation gates."""
from io import BytesIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import promotion as p

REPO = "owner/dependency"
RUN = {"id": 42, "path": ".github/workflows/build.yml", "head_branch": "main",
       "event": "workflow_dispatch", "status": "completed", "conclusion": "success",
       "workflow_id": 7, "head_sha": "a" * 40, "run_attempt": 1,
       "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}}
ARGS = (REPO, "42", RUN["path"], "main", "workflow_dispatch", 7)


class PromotionTests(unittest.TestCase):
    def test_right_hosted_recipe_and_branch(self):
        with patch.object(p, "api", return_value=RUN):
            self.assertEqual(p.run_metadata(*ARGS), RUN)

    def test_failed_or_other_branch_run_rejected(self):
        for wrong in ({"conclusion": "failure"}, {"head_branch": "not-main"}, {"workflow_id": 5},
                      {"head_repository": {"full_name": "someone/else"}}):
            with self.subTest(wrong=wrong), patch.object(p, "api", return_value={**RUN, **wrong}):
                with self.assertRaises(ValueError):
                    p.run_metadata(*ARGS)

    def test_unsafe_or_ambiguous_archive_rejected(self):
        for names in (("safe", "../unsafe"), ("A", "a"), ("bad:windows",)):
            with self.subTest(names=names):
                stream = BytesIO()
                with ZipFile(stream, "w") as zip:
                    for n in names:
                        zip.writestr(n, b"data")
                with ZipFile(stream) as zip, self.assertRaises(ValueError):
                    p.zipfiles(zip)

    def test_dry_run_and_local_publication_never_use_release_api(self):
        with TemporaryDirectory() as tmp, patch.object(p, "gh") as gh, patch.dict(os.environ, {}, clear=True):
            out = Path(tmp)
            asset = out / "runtime.zip"
            asset.write_bytes(b"fixture")
            p.release(REPO, "v1", "Fixture", RUN, [asset], out, False)
            self.assertIn(p.digest(asset), (out / "SHA256SUMS").read_text())
            with self.assertRaisesRegex(ValueError, "only allowed"):
                p.release(REPO, "v1", "Fixture", RUN, [asset], out, True)
            gh.assert_not_called()

    def test_duplicate_artifact_is_never_downloaded(self):
        item = {"name": "runtime"}
        result = {"total_count": 2, "artifacts": [item, item]}
        with patch.object(p, "api", return_value=result), patch.object(p.subprocess, "run") as run:
            with self.assertRaisesRegex(ValueError, "exactly one"):
                p.original_artifact(REPO, RUN, "runtime", Path("forbidden.zip"))
            run.assert_not_called()

    def test_existing_release_or_draft_is_never_modified(self):
        completed = p.subprocess.CompletedProcess(args=[], returncode=2)
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main"}
        with TemporaryDirectory() as tmp, patch.object(p.subprocess, "run", return_value=completed),              patch.object(p, "gh", return_value=b"v1\n") as gh, patch.dict(os.environ, env, clear=True):
            out = Path(tmp)
            asset = out / "runtime.zip"
            asset.write_bytes(b"fixture")
            with self.assertRaisesRegex(ValueError, "already exists"):
                p.release(REPO, "v1", "Fixture", RUN, [asset], out, True)
            self.assertTrue(all(call.args[0] == "api" for call in gh.call_args_list))


    def test_wrong_tag_is_rejected_before_release_creation(self):
        completed = p.subprocess.CompletedProcess(args=[], returncode=2)
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main"}
        correct = {"ref": "refs/tags/v1", "object": {"type": "commit", "sha": RUN["head_sha"]}}
        wrong = {"ref": "refs/tags/v1", "object": {"type": "commit", "sha": "b" * 40}}
        for fault in ("response", "lookup", "permission"):
            def gh(*args):
                if "--paginate" in args:
                    return b""
                if "POST" in args:
                    if fault == "permission":
                        raise p.subprocess.CalledProcessError(1, "gh")
                    return json.dumps(wrong if fault == "response" else correct).encode()
                return json.dumps(wrong).encode()
            with self.subTest(fault=fault), TemporaryDirectory() as tmp, \
                 patch.object(p.subprocess, "run", return_value=completed), patch.object(p, "gh", side_effect=gh) as command, \
                 patch.dict(os.environ, env, clear=True):
                out = Path(tmp)
                asset = out / "runtime.zip"
                asset.write_bytes(b"fixture")
                error = p.subprocess.CalledProcessError if fault == "permission" else ValueError
                with self.assertRaises(error):
                    p.release(REPO, "v1", "Fixture", RUN, [asset], out, True)
                self.assertTrue(all(call.args[0] == "api" for call in command.call_args_list))

    def test_publish_checks_tag_before_writes_and_again_before_visibility(self):
        completed = p.subprocess.CompletedProcess(args=[], returncode=2)
        env = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main"}
        ref = {"ref": "refs/tags/v1", "object": {"type": "commit", "sha": RUN["head_sha"]}}
        for correct_upload in (True, False):
            events = []
            with self.subTest(correct_upload=correct_upload), TemporaryDirectory() as tmp:
                out = Path(tmp)
                asset = out / "runtime.zip"
                asset.write_bytes(b"fixture")
                def gh(*args):
                    if "--paginate" in args:
                        events.append("list")
                        return b""
                    if args[0] == "api":
                        events.append("tag-create" if "POST" in args else "tag-check")
                        return json.dumps(ref).encode()
                    events.append(args[1])
                    if args[1] == "create":
                        self.assertIn("--verify-tag", args)
                        self.assertIn("--draft", args)
                    if args[1] == "view":
                        assets = [{"name": f.name, "size": f.stat().st_size,
                                   "digest": ("sha256:" + p.digest(f)) if correct_upload else "mismatch",
                                   "state": "uploaded"} for f in (asset, out / "SHA256SUMS")]
                        return json.dumps({"isDraft": True, "tagName": "v1", "assets": assets}).encode()
                    return b""
                with patch.object(p.subprocess, "run", return_value=completed), patch.object(p, "gh", side_effect=gh), \
                     patch.dict(os.environ, env, clear=True):
                    if correct_upload:
                        p.release(REPO, "v1", "Fixture", RUN, [asset], out, True)
                    else:
                        with self.assertRaisesRegex(ValueError, "assets do not match"):
                            p.release(REPO, "v1", "Fixture", RUN, [asset], out, True)
                self.assertEqual(events, ["list", "tag-create", "tag-check", "create", "view"] +
                                 (["tag-check", "edit"] if correct_upload else []))


if __name__ == "__main__":
    unittest.main(verbosity=2)

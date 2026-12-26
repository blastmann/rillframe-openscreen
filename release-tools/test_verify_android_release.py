import copy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory

spec = importlib.util.spec_from_file_location("verifier", Path(__file__).with_name("verify-android-release.py"))
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def metadata():
    asset = dict(id=v.ASSET_ID, name=v.ASSET, state="uploaded", size=v.SIZE, digest="sha256:"+v.ZIP_SHA)
    return (dict(id=v.RELEASE_ID, tag_name=v.TAG, draft=False, prerelease=False, assets=[asset.copy()]),
            asset, dict(ref="refs/tags/"+v.TAG, object=dict(type="commit", sha=v.RECIPE)),
            dict(id=int(v.RUN_ID), head_sha=v.RECIPE, run_attempt=1))


def report(abi):
    klass, machine, _ = v.ABIS[abi]
    rows = [
        f"Class: {klass}",
        "Data: 2's complement, little endian",
        "Type: DYN (Shared object file)",
        f"Machine: {machine}",
        "(NEEDED) Shared library: [libc.so]",
        f"(SONAME) Library soname: [{v.SONAME}]",
        "LOAD 0x000000 0x000000 0x000000 0x001000 0x001000 R E 0x4000",
        "LOAD 0x004000 0x004000 0x004000 0x004000 0x004000 RW 0x4000",
        "GNU_RELRO 0x004000 0x004000 0x004000 0x004000 0x004000 R 0x1",
        "Symbol table '.dynsym' contains 5 entries:",
        "Num: Value Size Type Bind Vis Ndx Name",
        "0: 000000 0 NOTYPE LOCAL DEFAULT UND",
    ]
    rows += [f" {index}: 0000000000030000 32 FUNC GLOBAL DEFAULT 12 {name}"
             for index, name in enumerate(sorted(v.EXPORTS), 1)]
    return "\n".join(rows) + "\n"


class ExistingReleaseTests(unittest.TestCase):
    def test_fixed_metadata(self):
        v.exact_metadata(*metadata())
        for index, key, value in [(0, "id", 0), (0, "draft", True), (0, "assets", []),
                                  (1, "id", 1), (1, "digest", "sha256:"+"a"*64),
                                  (2, "object", {"type":"tag", "sha":v.RECIPE}),
                                  (3, "run_attempt", 2), (3, "head_sha", "a"*40)]:
            bad = copy.deepcopy(metadata())
            bad[index][key] = value
            with self.assertRaises(ValueError):
                v.exact_metadata(*bad)

    def test_download_wrong_bytes_never_staged(self):
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size):
                self.requested = size
                return b"wrong"
        with TemporaryDirectory() as path, patch.object(v.urllib.request, "urlopen", return_value=Response()) as fetch:
            output = Path(path)/"fixed.zip"
            with self.assertRaises(ValueError):
                v.original_zip(output)
            self.assertFalse(output.exists())
            self.assertEqual(fetch.call_count, 1)
            self.assertTrue(fetch.call_args.args[0].endswith(f"/{v.TAG}/{v.ASSET}"))

    def test_wrong_package_never_opens(self):
        with TemporaryDirectory() as path:
            archive = Path(path)/"wrong.zip"
            archive.write_bytes(b"wrong")
            with self.assertRaises(ValueError):
                v.original_package(archive, metadata()[3])

    def test_inventory_identity_order_and_bytes(self):
        entries = {"x":{"size":1,"sha256":"a"*64}, "y":{"size":2,"sha256":"b"*64}}
        self.assertEqual(v.inventory_sha(entries), v.inventory_sha(dict(reversed(list(entries.items())))))
        other = copy.deepcopy(entries)
        other["y"]["size"] = 3
        self.assertNotEqual(v.inventory_sha(entries), v.inventory_sha(other))

    def test_all_three_abis(self):
        for abi in v.ABIS:
            proof = v.parse_report(report(abi), abi)
            self.assertEqual(set(proof["exports"]), v.EXPORTS)
            self.assertEqual(proof["minimumLoadAlignment"], 16384)
            self.assertEqual(len(proof["programHeaders"]), 3)

    def test_strict_abi_failures(self):
        raw = report("arm64-v8a")
        relro = next(x for x in raw.splitlines() if x.startswith("GNU_RELRO"))
        node = "5: 000000 0 OBJECT GLOBAL DEFAULT ABS RILLFRAME_CAST_AUTH_1"
        v.parse_report(raw.replace("contains 5 entries","contains 6 entries")+node+"\n", "arm64-v8a")
        for bad in (
            raw.replace("AArch64","ARM"), raw.replace(v.SONAME, "unexpected.so"),
            raw.replace("libc.so", "libuntrusted.so"), raw+"(RUNPATH) [/tmp]\n",
            raw.replace(relro+"\n", ""), raw+relro+"\n",
            raw.replace(relro, "GNU_RELRO 0x004000 0x004000 0x004000 0x003000 0x003000 R 0x1"),
            raw.replace("R E 0x4000", "R E 0x1000"),
            raw.replace(" RW 0x4000"," R 0x4000"),
            raw.replace("contains 5 entries","contains ٥ entries"),
            raw+node+" extra\n", raw+node+"\n"+node+"\n",
            raw+"99: 000000 0 OBJECT GLOBAL DEFAULT ABS accidental export\n",
            raw.replace("FUNC GLOBAL DEFAULT", "FUNC WEAK DEFAULT",1),
            *(raw.replace("contains 5 entries","contains 6 entries")+x+"\n" for x in (
                "5: 000000 0 OBJECT GLOBAL DEFAULT ABS accidental export",
                "5: 000000 OBJECT GLOBAL DEFAULT ABS accidental",
                "5: 000000 0 OBJECT GLOBAL DEFAULT accidental",
                "5: 000000 0 OBJECT GLOBAL DEFAULT ABS",
                "5: 0 OBJECT GLOBAL DEFAULT ABS accidental",
                "5: 000000 0 GLOBAL DEFAULT ABS accidental",
                "5: 000000 0 WRONG GLOBAL DEFAULT UND undefined_symbol",
                "5: 000000 0 WRONG LOCAL DEFAULT 12 local_symbol",
                "5: 000000 0 WRONG GLOBAL HIDDEN 12 hidden_symbol",
                "5: 000000 0 FUNC GLOBAL DEFAULT ١٢ hidden_index",
                "٥: 000000 0 FUNC GLOBAL DEFAULT UND hidden_ordinal")) ,
        ):
            with self.assertRaises(ValueError):
                v.parse_report(bad, "arm64-v8a")


if __name__ == "__main__":
    unittest.main()

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

spec = spec_from_file_location("verify", Path(__file__).with_name("package-android-cast-verifier.py"))
verify = module_from_spec(spec)
spec.loader.exec_module(verify)


def headers(abi="x86_64"):
    cls, machine = verify.ABIS[abi]
    return "\n".join([
        f"  Class: {cls}",
        f"  Machine: {machine}",
        "  Type: DYN (Shared object file)",
        "  (SONAME) Library soname: [librillframe_cast_auth.so]",
        "  (NEEDED) Shared library: [libc.so]",
        "  LOAD 0x000000 0x000000 0x000000 0x0100 0x0100 R E 0x4000",
        *[f"  {idx}: 0000 10 FUNC GLOBAL DEFAULT 8 {name}" for idx, name in enumerate(sorted(verify.FUNCTIONS), 1)],
        "  9: 0000 0 FUNC GLOBAL DEFAULT UND memset",
    ])


class CastElfPolicyTest(unittest.TestCase):
    def test_each_supported_abi(self):
        for abi in verify.ABIS:
            with self.subTest(abi=abi):
                self.assertEqual(verify.verify_elf(headers(abi), abi), {"needed": ["libc.so"], "minimumLoadAlignment": 16384})

    def test_wrong_architecture(self):
        with self.assertRaisesRegex(ValueError, "ELF identity"):
            verify.verify_elf(headers(), "arm64-v8a")

    def test_unexpected_export(self):
        for text in (
            headers().replace("@@RILLFRAME_CAST_AUTH_1", "", 1),
            headers() + "\n  10: 0000 10 FUNC GLOBAL DEFAULT 8 unapproved",
        ):
            with self.assertRaisesRegex(ValueError, "exports"):
                verify.verify_elf(text, "x86_64")

    def test_system_dependencies_only(self):
        for text in (
            headers().replace("[libc.so]", "[libc++_shared.so]"),
            headers() + "\n  (RUNPATH) RUNPATH [$ORIGIN]",
        ):
            with self.assertRaisesRegex(ValueError, "native dependencies"):
                verify.verify_elf(text, "x86_64")

    def test_reject_4k_segment_for_every_abi(self):
        for abi in verify.ABIS:
            with self.subTest(abi=abi), self.assertRaisesRegex(ValueError, "16 KiB"):
                verify.verify_elf(headers(abi).replace("0x4000", "0x1000"), abi)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for the privacy scanner, using synthetic identifiers."""
import contextlib
import importlib.util
import io
import os
import random
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch
import zipfile


SCANNER = Path(__file__).resolve().parents[1] / "check-private-identifiers.py"
SPEC = importlib.util.spec_from_file_location("privacy_scanner", SCANNER)
scanner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(scanner)
ENCODINGS = ("utf-8", "utf-16le", "utf-16be")


class SmallReads(io.BytesIO):
    def __init__(self, value, width):
        super().__init__(value)
        self.width = width

    def read(self, size=-1):
        return super().read(self.width if size < 0 else min(size, self.width))


class PrivacyScannerTests(unittest.TestCase):
    def scan(self, names, value, width=17):
        audit = scanner.Audit(names)
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            audit.stream(SmallReads(value, width), "fixture")
        return audit.hits, log.getvalue()

    def assert_detected(self, names, value, encodings=ENCODINGS):
        for enc in encodings:
            for prefix in (b"", b"\xff", b"\xff\x00"):
                for width in (1, 2, 3, 5, 17, 256):
                    with self.subTest(enc=enc, prefix=prefix, width=width):
                        data = prefix + (".." + value + "..").encode(enc)
                        hits, log = self.scan(names, data, width)
                        self.assertEqual(hits, 1)
                        self.assertIn("fixture", log)
                        self.assertNotIn(value, log)

    def test_ascii_case_and_alignment(self):
        self.assert_detected(["fictionaloperator"], "FiCtIoNaLoPeRaToR")

    def test_utf16_bytes_must_not_be_lowercased(self):
        # The second ideograph contains byte 0x57 in UTF-16.
        sample = "\u6f22\u5b57"
        self.assertIn(0x57, sample.encode("utf-16le"))
        self.assert_detected([sample], sample)

    def test_unicode_casefold_expansion(self):
        self.assert_detected(["Stra\u00dfeProbe"], "STRASSEPROBE")
        self.assert_detected(["STRASSEPROBE"], "Stra\u00dfeProbe")

    def test_unicode_nonlatin_case(self):
        self.assert_detected(["\u043f\u0440\u043e\u0431\u0430"], "\u041f\u0420\u041e\u0411\u0410")

    def test_canonical_equivalence_both_directions(self):
        self.assert_detected(["Caf\u00e9Probe"], "CAFE\u0301PROBE")
        self.assert_detected(["Cafe\u0301Probe"], "CAF\u00c9PROBE")

    def test_canonical_combining_mark_order(self):
        self.assert_detected(["x\u0323\u0307probe"], "X\u0307\u0323PROBE")

    def test_compatibility_equivalence(self):
        self.assert_detected(["testprobe"], "\uff34\uff25\uff33\uff34\uff30\uff32\uff2f\uff22\uff25")
        self.assert_detected(["officeprobe"], "o\ufb03ceProbe")

    def test_invalid_input_not_joined(self):
        self.assertEqual(self.scan(["syntheticprobe"], b"synthetic\xffprobe")[0], 0)
        data = "synthetic".encode("utf-16le") + b"\x00\xd8" + "probe".encode("utf-16le")
        self.assertEqual(self.scan(["syntheticprobe"], data)[0], 0)

    def test_unrelated_data(self):
        self.assertEqual(self.scan(["fictionaloperator", "\u6f22\u5b57"],
                                   b"ordinary binary\x00\xff\x00\xd8")[0], 0)

    def test_filename_redacted(self):
        audit = scanner.Audit(["Caf\u00e9Probe"])
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            name = audit.name("root/CAFE\u0301PROBE.txt")
        self.assertEqual(name, "[redacted file name]")
        self.assertEqual(audit.hits, 1)
        self.assertNotIn("PROBE", log.getvalue())

    def test_android_bundle_contents(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "fixture.aab"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
                bundle.writestr("base/entry", "FictionalOperator")
            audit = scanner.Audit(["fictionaloperator"])
            with contextlib.redirect_stderr(io.StringIO()):
                audit.file(path, path.name, packages=True)
            self.assertGreater(audit.hits, 0)

    def test_gitlink_and_file_scan(self):
        with tempfile.TemporaryDirectory() as root:
            def git(*args):
                return subprocess.check_output(["git", "-C", root, *args])
            git("init", "--quiet", "--object-format=sha1")
            path = Path(root) / "neutral.txt"
            path.write_text("ordinary source", encoding="utf-8")
            git("add", "neutral.txt")
            git("update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",external-engine")
            env = dict(os.environ, GITHUB_REPOSITORY_OWNER="fictionaloperator",
                       SWARM_FORBIDDEN_IDENTIFIERS="secondsyntheticprobe")
            result = subprocess.run([sys.executable, "-B", str(SCANNER), "--source", root],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("1 external submodule", result.stdout)

    def test_single_artifact_requires_existing_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "fixture.bin"
            path.write_bytes(b"FictionalOperator")
            env = dict(os.environ, GITHUB_REPOSITORY_OWNER="fictionaloperator",
                       SWARM_FORBIDDEN_IDENTIFIERS="secondsyntheticprobe")
            cmd = [sys.executable, "-B", str(SCANNER), "--artifact", str(path)]
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            path.unlink()
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)

    def test_archive_content(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "fixture.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("payload.bin", b"\xff" + "\u6f22\u5b57".encode("utf-16be"))
            audit = scanner.Audit(["\u6f22\u5b57"])
            with contextlib.redirect_stderr(io.StringIO()):
                audit.file(path, path.name)
            self.assertGreater(audit.hits, 0)

    def test_secrets_from_environment(self):
        with patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "SyntheticOwner",
                                     "SWARM_FORBIDDEN_IDENTIFIERS": " aProbe;BProbe,\n\u6f22\u5b57 "},
                        clear=True):
            self.assertEqual(set(scanner.identifiers()),
                             {"SyntheticOwner", "aProbe", "BProbe", "\u6f22\u5b57"})

    def test_combining_sequence_limit_fails_closed(self):
        with patch.object(scanner, "MAX_COMBINING_SEQUENCE", 8):
            with self.assertRaisesRegex(ValueError, "combining sequence"):
                self.scan(["syntheticprobe"], ("a" + "\u0301" * 20).encode(), 1)

    def test_streaming_matches_whole_unicode_normalization(self):
        rng = random.Random(7)
        alphabet = "ABCabc\u0130\u00df\u0345\u03a3\u0301\u0323\u0307\ufb03\uff21\uac00\u11a8\u6f22\u5b57"
        for _ in range(1000):
            value = "".join(rng.choices(alphabet, k=rng.randint(0, 80)))
            first = scanner.DecompositionStream()
            second = scanner.DecompositionStream()
            result = []
            offset = 0
            while offset < len(value):
                width = rng.randint(1, 9)
                result.append(second.feed(first.feed(value[offset:offset+width]).casefold()))
                offset += width
            result.append(second.feed(first.feed("", final=True).casefold(), final=True))
            self.assertEqual("".join(result), scanner.fold_identifier(value))

    def test_unicode_tail_flushed_at_eof(self):
        # A match with no trailing separator must not be lost at EOF.
        for enc in ENCODINGS:
            self.assertEqual(self.scan(["Caf\u00e9Probe"], "CAFE\u0301PROBE".encode(enc), 1)[0], 1)


    def test_explicit_word_mode_and_strict_default(self):
        for enc in ENCODINGS:
            for width in (1, 2, 3, 5, 17, 256):
                for value in ("prefixprobe", "probesuffix", "prefixprobesuffix", "probe7", "probe\u0301"):
                    with self.subTest(enc=enc, width=width, value=value):
                        self.assertEqual(self.scan(["word:probe"], value.encode(enc), width)[0], 0)
                for value in ("probe", "(PROBE)", "folder/probe/file", "probe_file", "prefix probe"):
                    with self.subTest(enc=enc, width=width, value=value):
                        self.assertEqual(self.scan(["word:probe"], value.encode(enc), width)[0], 1)
                self.assertEqual(self.scan(["probe"], "prefixprobesuffix".encode(enc), width)[0], 1)

    def test_word_unicode_and_filename(self):
        self.assert_detected(["word:Caf\u00e9Probe"], "CAFE\u0301PROBE")
        audit = scanner.Audit(["word:probe"])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(audit.name("probesuffix.txt"), "probesuffix.txt")
            self.assertEqual(audit.name("folder/probe.txt"), "[redacted file name]")

    def test_malformed_word_entry_fails_closed(self):
        for value in ("word:", "word: ", "word:."):
            with self.assertRaises(ValueError):
                scanner.Audit([value])

    def test_exact_root_license_only(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "LICENSE"
            approved = b"MIT License\r\nCopyright (c) 2026 FictionalOperator\r\nPermission granted.\r\n"
            with patch.dict(os.environ, {"GITHUB_REPOSITORY_OWNER": "fictionaloperator"}):
                for data, root_license, expected in (
                    (approved, True, 0),
                    (approved, False, 1),
                    (approved + b"Private FictionalOperator path\n", True, 1),
                    (approved + b"Copyright (c) 2026 FictionalOperator\n", True, 1),
                    (approved.replace(b"FictionalOperator", b"FictionalOperator suffix"), True, 1),
                    (approved + b"OtherPrivateIdentifier\n", True, 1),
                ):
                    with self.subTest(data=data, root_license=root_license):
                        path.write_bytes(data)
                        audit = scanner.Audit(["fictionaloperator", "otherprivateidentifier"])
                        with contextlib.redirect_stderr(io.StringIO()):
                            audit.file(path, path.name, root_license=root_license)
                        self.assertEqual(audit.hits, expected)
                        self.assertEqual(path.read_bytes(), data)

    def test_root_license_symlink_not_exempt(self):
        if os.name == "nt":
            self.skipTest("symlinks require special privilege on Windows")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "LICENSE"
            path.symlink_to("fictionaloperator")
            audit = scanner.Audit(["fictionaloperator"])
            with contextlib.redirect_stderr(io.StringIO()):
                audit.file(path, path.name, root_license=True)
            self.assertEqual(audit.hits, 1)

    def test_ci_requires_nonempty_secret(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "source.bin"
            path.write_bytes(b"ordinary content")
            cmd = [sys.executable, "-B", str(SCANNER), "--artifact", str(path)]
            env = dict(os.environ, GITHUB_ACTIONS="true", GITHUB_REPOSITORY_OWNER="fictionaloperator")
            for value in ("", " ,;\n ", "word:"):
                with self.subTest(value=value):
                    result = subprocess.run(cmd, env=dict(env, SWARM_FORBIDDEN_IDENTIFIERS=value),
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("publication must stop", result.stderr)
            result = subprocess.run(cmd, env=dict(env, SWARM_FORBIDDEN_IDENTIFIERS="otherprivateidentifier"),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_bytes(b"otherprivateidentifier")
            result = subprocess.run(cmd, env=dict(env, SWARM_FORBIDDEN_IDENTIFIERS="otherprivateidentifier"),
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)


    def test_ci_accepts_owner_only_secret(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "source.bin"
            path.write_bytes(b"ordinary content")
            cmd = [sys.executable, "-B", str(SCANNER), "--artifact", str(path)]
            env = dict(os.environ, GITHUB_ACTIONS="true", GITHUB_REPOSITORY_OWNER="fictionaloperator",
                       SWARM_FORBIDDEN_IDENTIFIERS="FictionalOperator")
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            path.write_bytes(b"prefixFictionalOperatorSuffix")
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("FictionalOperator", result.stderr)


if __name__ == "__main__":
    unittest.main()

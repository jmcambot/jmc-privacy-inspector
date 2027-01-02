"""Public documentation, simulated reports and opt-in writing safeguards."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "JMC-Privacy-Inspector.command"
SAMPLE = ROOT / "examples/synthetic.json"


class Release(unittest.TestCase):
    def test_examples_are_reproducible_in_both_languages(self):
        for lang in ("fr", "en"):
            with self.subTest(lang=lang):
                result = subprocess.run(
                    ["/usr/bin/perl", "-T", "tools/example.pl", lang],
                    cwd=ROOT, timeout=5, check=True, capture_output=True,
                )
                self.assertEqual(result.stderr, b"")
                self.assertEqual(result.stdout, (ROOT / f"examples/report.{lang}.txt").read_bytes())
                with tempfile.TemporaryDirectory() as isolated:
                    other = subprocess.run(
                        ["/usr/bin/perl", "-T", str(ROOT / "tools/example.pl"), lang],
                        cwd=isolated, timeout=5, check=True, capture_output=True,
                    )
                    self.assertEqual(other.stdout, result.stdout)
                    self.assertEqual(other.stderr, b"")
                    self.assertFalse(list(Path(isolated).iterdir()))

    def test_release_version_and_executable(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        self.assertEqual(SCRIPT.read_bytes().splitlines()[0], b"#!/usr/bin/perl -T")
        version = json.loads(SAMPLE.read_text())["version"]
        self.assertIn(f"VERSION_DIAG => '{version}'", SCRIPT.read_text())
        for doc in ("README.md", "README.fr.md", "docs/technical.en.md", "docs/technical.fr.md"):
            self.assertIn(version, (ROOT / doc).read_text())

    def test_markdown_links_and_local_images(self):
        for doc in (*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")):
            links = re.findall(r"(!?)\[[^\]]*\]\(([^)]+)\)", doc.read_text())
            for image, href in links:
                with self.subTest(doc=doc.name, href=href):
                    loc = urlsplit(href)
                    if loc.scheme:
                        self.assertEqual(loc.scheme, "https")
                        self.assertFalse(image)
                        continue
                    self.assertFalse(loc.netloc)
                    if loc.path:
                        target = (doc.parent / unquote(loc.path)).resolve()
                        self.assertIn(ROOT, target.parents)
                        self.assertTrue(target.is_file())

    def test_public_identity_and_bilingual_examples(self):
        for lang, name in (("en", "README.md"), ("fr", "README.fr.md")):
            text = (ROOT / name).read_text()
            self.assertEqual(text.splitlines()[0], "# JMC Privacy Inspector")
            self.assertIn("*pour macOS*" if lang == "fr" else "*for macOS*", text)
            version = json.loads(SAMPLE.read_text())["version"]
            asset = (f"https://github.com/jmcambot/jmc-privacy-inspector/releases/download/"
                     f"v{version}/jmc-privacy-inspector-{version}.zip")
            for suffix in ("", ".sha256"):
                self.assertIn(f"({asset}{suffix})", text)
            self.assertIn("Jean-Michel Cambot", text)
            self.assertIn("Business Objects", text)
            self.assertIn(f"(examples/report.{lang}.txt)", text)
            self.assertIn(f"(docs/guide.{lang}.md)", text)
            self.assertIn(f"(docs/technical.{lang}.md)", text)
            self.assertIn(f"({SCRIPT.name})", text)
            report = (ROOT / f"examples/report.{lang}.txt").read_text()
            self.assertIn("JMC Privacy Inspector", report)
            self.assertIn("v" + json.loads(SAMPLE.read_text())["version"], report)

    def test_archive_has_one_launcher_and_no_local_reports(self):
        version = json.loads(SAMPLE.read_text())["version"]
        folder = "jmc-privacy-inspector-" + version
        with tempfile.TemporaryDirectory() as temp:
            cmd = [sys.executable, "-B", "tools/package.py", "--output", temp]
            subprocess.run(cmd, check=True, timeout=15, cwd=ROOT, capture_output=True)
            package = Path(temp) / (folder + ".zip")
            expected = hashlib.sha256(package.read_bytes()).hexdigest() + "  " + package.name
            self.assertEqual(package.with_suffix(".zip.sha256").read_text().strip(), expected)
            with zipfile.ZipFile(package) as archive:
                names = archive.namelist()
                self.assertEqual(len(names), len(set(names)))
                self.assertEqual([x for x in names if x.endswith(".command")],
                                 [folder + "/" + SCRIPT.name])
                for entry in archive.infolist():
                    name = Path(entry.filename)
                    self.assertFalse(name.is_absolute())
                    self.assertEqual(name.parts[0], folder)
                    self.assertFalse(set(name.parts) & {"..", ".git", ".env", "reports", "dist"})
                    mode = entry.external_attr >> 16
                    self.assertTrue(stat.S_ISREG(mode))
                    self.assertEqual(mode & 0o777, 0o755 if name.name == SCRIPT.name else 0o644)
                    if name.suffix == ".txt":
                        self.assertIn(str(name.relative_to(folder)),
                                      {"examples/report.en.txt", "examples/report.fr.txt"})
                    self.assertEqual(archive.read(entry), (ROOT / name.relative_to(folder)).read_bytes())

    def test_rebuild_is_repeatable_and_refuses_to_replace_a_zip(self):
        with tempfile.TemporaryDirectory() as temp:
            results = []
            for part in ("a", "b"):
                dest = Path(temp) / part
                cmd = [sys.executable, "-B", "tools/package.py", "--output", str(dest)]
                subprocess.run(cmd, check=True, timeout=15, cwd=ROOT, capture_output=True)
                package, = dest.glob("*.zip")
                before = package.read_bytes()
                results.append(before)
                again = subprocess.run(cmd, timeout=15, cwd=ROOT, capture_output=True)
                self.assertNotEqual(again.returncode, 0)
                self.assertEqual(before, package.read_bytes())
            self.assertEqual(*results)

    def test_badges_are_self_contained(self):
        for lang in ("fr", "en"):
            svg = (ROOT / f"docs/status.{lang}.svg").read_text()
            self.assertTrue(ET.fromstring(svg).tag.endswith("svg"))
            self.assertNotRegex(svg.lower(), r"<script|<image|href=|url\(|@import|<foreignobject")

    def test_no_overwrite_even_for_symlink_or_same_second(self):
        # Pin the timestamp so the report must collide with a fixture name.
        harness = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::strftime = sub { return "collision.txt"; };
exit defined save_report($ARGV[0], "should never be saved") ? 1 : 0;
'''
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "existing.txt"
            target.write_bytes(b"keep")
            collision = Path(folder) / "collision.txt"
            for link in (False, True):
                if link:
                    collision.symlink_to(target)
                else:
                    collision.write_bytes(b"keep")
                result = subprocess.run(["/usr/bin/perl", "-T", "-e", harness, folder],
                                        cwd=ROOT, timeout=5, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(target.read_bytes(), b"keep")
                self.assertEqual(collision.read_bytes(), b"keep")
                self.assertEqual(collision.is_symlink(), link)
                collision.unlink()

    def test_invalid_combinations_fail_before_scanning(self):
        harness = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit = sub { die "Unexpected scan" };
local *main::save_report = sub { die "Unexpected save" };
exit main();
'''
        for args in (("--text", "--report"), ("--json", "--texte"), ("--lang=en", "--lang=fr"),
                     ("--help", "--report"), ("--delete",), ("--lang=",), ("--report", "--report")):
            with self.subTest(args=args):
                r = subprocess.run(["/usr/bin/perl", "-T", "-e", harness, "--", *args],
                                   cwd=ROOT, capture_output=True, timeout=5,
                                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "en_US.UTF-8"})
                self.assertEqual(r.returncode, 64, r.stderr)
                self.assertFalse(r.stdout)

    def test_all_indicators_and_warnings_are_documented(self):
        code = SCRIPT.read_text()
        tables = code.split("my %labels=(", 1)[1].split("sub language", 1)[0]
        names = re.findall(r"^    (\w+) => \[", tables, re.M)
        self.assertEqual(len(names), 105)
        for lang in ("en", "fr"):
            tech = (ROOT / f"docs/technical.{lang}.md").read_text()
            for name in names:
                self.assertIn(f"{name}", tech, f"Missing {name} in {lang}")


if __name__ == "__main__":
    unittest.main()

"""Validate the app bridge with synthetic data only. No real user profile."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = json.loads((ROOT / "examples/synthetic.json").read_text())
HARNESS = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit=sub {die "Real audit forbidden"};
local *main::tool=sub {die "External tools forbidden"};
local *main::save_report=sub {die "Unexpected save"};
binmode STDOUT,":encoding(UTF-8)";
my $r=JSON::PP->new->utf8->decode(do { local $/; <STDIN> });
my $old=$main::lang;
print app_output($r);
die "language changed" unless $main::lang eq $old;
'''


def render(sample):
    with tempfile.TemporaryDirectory() as home:
        run = subprocess.run(["/usr/bin/perl", "-T", "-e", HARNESS], cwd=ROOT, timeout=5,
                             env={"HOME":home, "TMPDIR":home,"LANG":"C"},
                             input=json.dumps(sample).encode(),capture_output=True,check=True)
        assert not run.stderr and not list(Path(home).iterdir())
        return json.loads(run.stdout)


class NativeBridge(unittest.TestCase):
    def test_allowed_fields(self):
        self.assertEqual(set(render(SAMPLE)), {"en","fr","partial","version","snapshot"})

    def test_all_twelve_sections(self):
        obj=render(SAMPLE)
        for lang in ("fr","en"):
            for i in range(1,13):
                self.assertIn(f"\n{i}   ",obj[lang])

    def test_example_localization(self):
        obj=render(SAMPLE)
        for lang in ("fr","en"):
            example=(ROOT/f"examples/report.{lang}.txt").read_text()
            self.assertEqual(obj[lang],example.split("\n\n",1)[1])

    def test_no_unrecognized_data_in_bridge(self):
        s=dict(SAMPLE,other="DO_NOT_INCLUDE",identity="DO_NOT_INCLUDE")
        self.assertNotIn("DO_NOT_INCLUDE",json.dumps(render(s)))

    def test_partial_status(self):
        obj=render(dict(SAMPLE,partial=0,warnings={}))
        self.assertEqual(obj["partial"],0)
        self.assertNotIn("Contrôle partiel",obj["fr"])
        self.assertNotIn("Partial scan",obj["en"])

    def test_no_interactive_menu_in_report(self):
        obj=render(SAMPLE)
        self.assertNotIn("[Return]",obj["en"])
        self.assertNotIn("[Entrée]",obj["fr"])

    def test_version(self):
        self.assertEqual(render(SAMPLE)["version"],SAMPLE["version"])

    def test_native_source_in_distribution(self):
        import runpy
        files=runpy.run_path(str(ROOT/"tools/package.py"))["inputs"]()
        for name in ("Inspector.swift","Icon.swift","build.py","README.md"):
            self.assertEqual(files["native/"+name], (ROOT/"native"/name).read_bytes())

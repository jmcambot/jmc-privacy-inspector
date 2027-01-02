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
        for name in ("Inspector.swift","Icon.swift","build.py","README.md","About.jpg"):
            self.assertEqual(files["native/"+name], (ROOT/"native"/name).read_bytes())


class DomainGuide(unittest.TestCase):
    def setUp(self):
        src=(ROOT/"native/Inspector.swift").read_text()
        self.guide, self.report=src.split("struct DomainGuide: View {",1)[1].split("struct ReportView: View {",1)
        self.guide=self.guide.split("struct PermissionCard: View {",1)[0]
        self.report=self.report.split("struct MainButton:",1)[0]

    def test_information_only(self):
        self.assertNotRegex(self.guide, r"Process\b|URLSession|FileManager|openURL|NSWorkspace|Link\(|Engine\.|sudo|\.write\(")
        self.assertEqual(self.guide.count("Button("),1)
        self.assertIn('Button(t("Fermer","Close")) { dismiss() }',self.guide)
        self.assertIn(".onExitCommand { dismiss() }",self.guide)
        self.assertIn("Button { showGuide=true }",self.report)
        self.assertIn("DomainGuide(language:model.language)",self.report)
        self.assertIn("stamp.rule != nil && domainIndex != nil",self.report)
        self.assertIn("i==domainIndex && !diff",self.report)

    def test_bilingual_steps_match_documented_entries(self):
        entries="0.0.0.0  s-cdn.anthropic.com\n::       s-cdn.anthropic.com"
        self.assertIn(entries.replace("\n",r"\n"),self.guide)
        for lang,title in (("fr","Comment bloquer ce domaine ?"),("en","How can I block this domain?")):
            doc=(ROOT/f"docs/guide.{lang}.md").read_text()
            self.assertIn(title,self.guide)
            self.assertIn("### "+title,doc)
            self.assertIn(entries,doc)
            self.assertIn("/etc/hosts",doc)

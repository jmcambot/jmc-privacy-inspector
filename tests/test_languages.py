#!/usr/bin/env python3
"""Language selection, localized reports, CLI help and bilingual guide structure.

Only help and invalid CLI arguments are ever passed to main(). All diagnostic,
preference and report-writing functions are disabled or stubbed in this harness.
"""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PERL = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit = sub { die "Unexpected scan" };
local *main::save_report = sub { die "Unexpected save" };
local *main::tool = sub {
    die "Unexpected tool" unless $_[0] eq '/usr/bin/defaults';
    return $ENV{FAKE_PREFS} // '';
};
my $mode = shift @ARGV;
if ($mode eq 'cli') { exit main(); }
if ($mode eq 'locale') { print language($ARGV[0]); exit 0; }
if ($mode eq 'report') {
    binmode STDOUT, ':encoding(UTF-8)';
    $main::lang = $ARGV[0] if length $ARGV[0];
    my $r = JSON::PP->new->decode($ARGV[1]);
    print report($r);
    exit 0;
}
die "Unexpected invocation";
'''


class Languages(unittest.TestCase):
    def perl(self, *args, locale="en_US.UTF-8", extra=None, invalid=False):
        with tempfile.TemporaryDirectory(prefix="language-check-") as directory:
            env = {"HOME": directory, "TMPDIR": directory, "PATH": "/usr/bin:/bin",
                   "LC_ALL": locale, "LANG": "C"}
            env.update(extra or {})
            result = subprocess.run(
                ["/usr/bin/perl", "-T", "-e", PERL, "--", *args],
                cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True,
                timeout=8, env=env, encoding="utf-8",
            )
            self.assertFalse(list(Path(directory).iterdir()), "Unexpected write")
            self.assertNotIn("Unexpected", result.stderr)
            if invalid:
                self.assertNotEqual(result.returncode, 0)
                self.assertNotEqual(result.returncode, 255, "Perl error, not a handled CLI error")
            else:
                self.assertEqual(result.returncode, 0, result.stderr[:500])
            return result.stdout + result.stderr if invalid else result.stdout

    def test_explicit_language_overrides_locale(self):
        for language, locale in (("en", "fr_FR.UTF-8"), ("fr", "en_US.UTF-8")):
            with self.subTest(language=language):
                self.assertEqual(self.perl("locale", language, locale=locale), language)

    def test_locale_precedence(self):
        for first, messages, lang, expected in (
            ("fr_FR.UTF-8", "en_US.UTF-8", "en_US.UTF-8", "fr"),
            ("en_US.UTF-8", "fr_FR.UTF-8", "fr_FR.UTF-8", "en"),
            ("C", "fr_FR.UTF-8", "en_US.UTF-8", "fr"),
            ("C", "C", "fr_FR.UTF-8", "fr"),
        ):
            with self.subTest(LC_ALL=first, LC_MESSAGES=messages, LANG=lang):
                actual = self.perl("locale", "auto", locale=first,
                                   extra={"LC_MESSAGES": messages, "LANG": lang})
                self.assertEqual(actual, expected)

    def test_simulated_finder_preferences_and_fallback(self):
        for prefs, expected in (
            ('("fr-CA", "en-US")', "fr"), ('("en-GB", "fr-FR")', "en"), ("", "en")
        ):
            with self.subTest(prefs=prefs):
                self.assertEqual(self.perl("locale", "auto", locale="C",
                                           extra={"FAKE_PREFS": prefs}), expected)

    def test_help_in_both_languages(self):
        en = self.perl("cli", "--lang", "en", "--help", locale="fr_FR.UTF-8")
        fr = self.perl("cli", "--lang=fr", "--aide")
        for text in (en, fr):
            self.assertIn("--json", text)
            self.assertIn("--lang", text)
            self.assertIn("JMC-Privacy-Inspector.command", text)
        self.assertRegex(en.casefold(), r"\b(?:report|save|read.only)\b")
        self.assertRegex(fr.casefold(), r"\b(?:rapport|enregistrer|lecture seule)\b")
        for option in ("--report", "--rapport", "--text", "--texte"):
            self.assertIn(option, en + fr)

    def test_help_auto_uses_environment(self):
        en = self.perl("cli", "--lang", "auto", "--help")
        fr = self.perl("cli", "--lang=auto", "--help", locale="fr_FR.UTF-8")
        self.assertNotEqual(en, fr)
        self.assertIn("--json", en)
        self.assertIn("--json", fr)

    def test_invalid_cli_usage(self):
        for args in (("--lang",), ("--lang=xx",), ("--unknown-option",)):
            with self.subTest(options=args):
                self.assertTrue(self.perl("cli", *args, invalid=True).strip())

    def report(self, language):
        synthetic = {
            "version": "1.6.0", "date": "2026-01-02", "partial": 1,
            "findings": {
                "APP": {"Applications de la session": 1},
                "UF_3": {"Claude Desktop": 1},
                "WEB_KEY": {"Chrome": 1},
                "WEB_RESPONSE": {"Chrome": 1},
                "WEB_PIXEL": {"Chrome": 1},
            },
            "warnings": {"access": {"Safari": 1}},
            "coverage": {"hosts": 1, "cache_keys": 1},
            "cache_days": {}, "browsers": {"Chrome": 1}, "versions": ["1.2.3"],
        }
        return self.perl("report", language, json.dumps(synthetic), locale="fr_FR.UTF-8")

    def test_default_report_language_on_require_is_english(self):
        self.assertEqual(self.report(""), self.report("en"))

    def test_partial_report_keeps_evidence_and_localizes_sources(self):
        en, fr = self.report("en"), self.report("fr")
        self.assertNotEqual(en, fr)
        for text in (en, fr):
            for token in ("umber-finch-3.json", "s-cdn.anthropic.com", "Safari", "Chrome", "1.2.3"):
                self.assertIn(token, text)
            self.assertRegex(text, r"1\s*[x×]\s*1")
            self.assertNotIn("ARRAY(", text)
            self.assertNotIn("HASH(", text)
        self.assertRegex(en.casefold(), r"\b(?:partial|incomplete|limited)\b")
        self.assertRegex(fr.casefold(), r"\b(?:partiel\w*|incomplet\w*|limité\w*)\b")
        self.assertRegex(en.casefold(), r"access denied|read fail|cannot read|permission denied")
        self.assertRegex(fr.casefold(), r"accès refusé|lecture impossible|impossible de lire")
        self.assertNotIn("Applications de la session", en)
        self.assertIn("Applications de la session", fr)
        self.assertRegex(en.casefold(), r"user (?:applications|apps)|applications for (?:this )?user")


class Guides(unittest.TestCase):
    def test_both_guides_map_to_five_independent_choices(self):
        for lang, readme, other in (("fr", "README.fr.md", "en"), ("en", "README.md", "fr")):
            with self.subTest(language=lang):
                text = (ROOT / "docs" / f"guide.{lang}.md").read_text(encoding="utf-8")
                self.assertIn(f"](../{readme})", text)
                self.assertIn(f"](guide.{other}.md)", text)
                headings = list(re.finditer(r"(?m)^##\s+(\d+)[.)]\s+", text))
                self.assertEqual([m[1] for m in headings], list("12345"))
                browser = text[headings[1].start():headings[2].start()].casefold()
                self.assertIn("cookie", browser)
                self.assertRegex(browser, r"histor(?:y|ique)")
                self.assertIn("cache", browser)
                final = text[headings[4].start():]
                parts = list(re.finditer(r"(?m)^###\s+([A-Z])[.)]\s+", final))
                self.assertEqual([m[1] for m in parts], ["A", "B"])
                self.assertIn("Claude.app", final[parts[0].start():parts[1].start()])
                data = final[parts[1].start():]
                inventory = data.index("~/Library/")
                self.assertRegex(data[:inventory].casefold(), r"loss|lose|perd|perte|permanent")
                self.assertRegex(data[:inventory].casefold(), r"backup|back.up|sauvegarde")
                self.assertNotRegex(text, r"(?m)^\s*(?:sudo |rm -|killall |defaults write )")


if __name__ == "__main__":
    unittest.main(verbosity=2)

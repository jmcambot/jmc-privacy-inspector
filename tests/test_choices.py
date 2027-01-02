#!/usr/bin/env python3
"""Exercise the optional menus in both languages without scanning a real profile."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unicodedata
import unittest


ROOT = Path(__file__).resolve().parents[1]
BOUNDARY = "___END_OF_SYNTHETIC_REPORT___"
HARNESS = r'''
require "./JMC-Privacy-Inspector.command";
binmode STDOUT, ":encoding(UTF-8)";
binmode STDERR, ":encoding(UTF-8)";
$| = 1;
no warnings "redefine";
local *main::audit = sub { die "Unexpected scan" };
local *main::tool = sub { die "Unexpected external command" };
my ($dir, $data, $menu, $language) = @ARGV;
$main::lang = $language;
my $r = JSON::PP->new->decode($data);
my $text = report($r);
print STDOUT $text, "___END_OF_SYNTHETIC_REPORT___";
if ($menu) {
    local $main::interactive = 1;
    interactive_menu($dir, $text);
}
'''
CASES = (
    (), ("APP",), ("UF_BIN",), ("UF_INIT",), ("UF_2",), ("UF_3",), ("WEB_PIXEL",),
    ("APP", "UF_BIN", "UF_3", "WEB_KEY", "WEB_RESPONSE", "WEB_PIXEL"),
)
PRIVATE = "SYNTHETIC_DO_NOT_PRINT"
REMOVAL = (
    r"\b(?:desinstall\w*|retir(?:er|ez|ons|e)|retrait|uninstall\w*|removal|"
    r"(?:remove|delete|supprim\w*|effac\w*)\s+(?:the app|l.application|claude))\b"
)
# Look for concepts, not whole sentences or particular typography.
TOPICS = {
    "en": {
        1: (r"keep|retain|continu|stay|using|use ", r"updat|current version|latest version"),
        2: (r"cookie", r"history", r"cache"),
        3: (r"right|permission|access|privacy|authori", r"extension|add.on"),
        4: (r"understanding web records", r"history", r"cache"),
        5: (REMOVAL, r"already|decid|decision|chosen|choice|agreed|approved"),
    },
    "fr": {
        1: (r"conserv|gard|continu|mainten|laiss|preserv|rester|utilis",
            r"mise?s?\b.{0,30}a jour|mett\w*\b.{0,40}a jour|actualis|version (?:corrigee|recente)"),
        2: (r"cookie", r"histori", r"cache"),
        3: (r"droit|autorisation|permission|acces|confidentialite", r"extension"),
        4: (r"comprendre les traces web", r"historique", r"cache"),
        5: (REMOVAL, r"deja|decid|decision|choix|choisi|retenu|acte|valid"),
    },
}
IMPACTS = {
    1: (r"clos|restart|quit|interrupt|ferm|redemarr|relanc", r"sav|work|enregistr|travail"),
    2: (r"sign.{0,10}out|log.{0,10}out|deconn|reconnect|log in",
        r"sync|other devices|autres appareils", r"all sites|every site|tous les sites|other sites|autres sites",
        r"draft|brouillon|preferenc|setting"),
    3: (r"break|interrupt|stop|disrupt|interrom|empech|perturb|affect|prevent",
        r"restor|retabl|revers|prior|original|undo|revert|initial|previous|annul|retour"),
    4: (r"date", r"gif", r"umber finch", r"(?:do not|ne permettent|aucun|cannot|unknown)"),
    5: (r"connector|connecteur|integrat", r"backup|back.up|sauvegard|copie",
        r"separat|distinct|a part|independ", r"loss|lost|permanent|perdu|perte|definitiv|irrevers"),
}


def plain(text):
    normalized = unicodedata.normalize("NFKD", text.casefold())
    return " ".join("".join(c for c in normalized if not unicodedata.combining(c)).split())


def synthetic(codes):
    return {
        "version": "1.6.0", "date": "2026-01-02", "partial": 0,
        "findings": {code: {"Chrome" if code.startswith("WEB_") else "Claude Desktop": 1}
                     for code in codes},
        "warnings": {}, "coverage": {"hosts": 1, "cache_keys": 1},
        "cache_days": {}, "browsers": {"Chrome": 1}, "versions": [],
    }


def snapshot(base):
    seen = {}
    for path in (base, *base.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            payload = os.readlink(path)
        elif stat.S_ISREG(info.st_mode):
            payload = hashlib.sha256(path.read_bytes()).digest()
        else:
            payload = None
        seen[path] = (info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns,
                      info.st_ctime_ns, payload)
    return seen


class MenuChecks:
    """Shared contract. An empty input is EOF, None tests the report alone."""

    def simulate(self, answers=None, *, codes=CASES[-1], save=False):
        with tempfile.TemporaryDirectory(prefix="menu-check-") as directory:
            base = Path(directory).resolve()
            home = base / "Test account É & Co"
            for name in (
                "Applications/Claude.app/Contents/Resources/app.asar",
                "Library/Application Support/Claude/umber-finch-3.json",
                "Library/Application Support/Google/Chrome/Profile 2/History",
                "JMC-Privacy-Inspector-20000101-000000.txt",
            ):
                fixture = home / name
                fixture.parent.mkdir(parents=True, exist_ok=True)
                fixture.write_bytes(PRIVATE.encode())
            before = snapshot(base)
            run = subprocess.run(
                ["/usr/bin/perl", "-T", "-e", HARNESS, str(home),
                 json.dumps(synthetic(codes)), "0" if answers is None else "1", self.language],
                cwd=ROOT, timeout=8, input=answers or "", capture_output=True,
                encoding="utf-8", env={"HOME": str(home), "TMPDIR": str(base),
                                      "PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
            after = snapshot(base)
            changes = [str(p.relative_to(base)) for p in before
                       if before[p] != after.get(p) and not (save and p == home)]
            self.assertEqual(changes, [], "Existing files or directories were changed")
            self.assertEqual(run.returncode, 0, run.stderr[:500])
            report, boundary, out = run.stdout.partition(BOUNDARY)
            self.assertEqual(boundary, BOUNDARY)
            self.assertTrue(report.strip())
            self.assertNotIn(PRIVATE, run.stdout + run.stderr)
            self.assertNotIn(str(home), report)
            created = after.keys() - before.keys()
            if save:
                self.assertEqual(before[home][:2], after[home][:2])
                self.assertEqual(len(created), 1)
                target = next(iter(created))
                self.assertEqual(target.parent, home)
                self.assertRegex(target.name, r"^JMC-Privacy-Inspector-\d{8}-\d{6}\.txt$")
                self.assertTrue(stat.S_ISREG(target.lstat().st_mode))
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertEqual(target.read_bytes(), report.encode("utf-8"))
            else:
                self.assertFalse(created, "Unexpected file creation without R")
            if answers is not None:
                self.assertTrue(run.stderr.strip(), "The menu belongs on STDERR")
            return report, run.stderr, out

    def test_report_never_suggests_removal(self):
        for codes in CASES:
            with self.subTest(codes=codes):
                report, err, extra = self.simulate(codes=codes)
                self.assertFalse((err + extra).strip())
                self.assertNotRegex(plain(report), REMOVAL)
                self.assertNotRegex(plain(report), r"\bcookies?\b|\b(?:fiche|card) [1-5]\b")

    def test_findings_stay_factual_and_web_guide_is_informational(self):
        codes = ("UF_INIT", "UF_2", "UF_3", "WEB_KEY", "WEB_RESPONSE", "WEB_PIXEL")
        report, menu, out = self.simulate("G\n4\n\n\n", codes=codes)
        self.assertIn("JMC Privacy Inspector", report)
        for name in ("umber-finch.json", "umber-finch-2.json", "umber-finch-3.json"):
            self.assertIn(name, report)
        self.assertRegex(report, r"1\s*[x×]\s*1")
        self.assertIn("Umber Finch", menu + out)
        full = plain(report + " " + menu + " " + out)
        self.assertNotRegex(full, r"\b(?:filtr\w*|filter\w*|block\w*|bloqu\w*|blocage|telemetr\w*)\b")
        self.assertNotRegex(full, r"tracking pixel|pixel de suivi|initial stage|etape initiale")
        self.assertNotRegex(full, r"acceptance|rapport (?:potentiellement )?accepte|possible activation")
        self.assertNotIn("asar", full)

    def test_enter_and_eof_exit_without_saving(self):
        for answers in ("", "\n", "\nR\n"):
            with self.subTest(answers=repr(answers)):
                _, err, out = self.simulate(answers)
                menu = plain(err + out)
                end = r"\b(?:entree|quitt\w*)\b" if self.language == "fr" else r"\b(?:enter|return|quit|exit)\b"
                for token in (r"\br\b", r"\bg\b", end):
                    self.assertRegex(menu, token)
                self.assertNotRegex(menu, REMOVAL)
                self.assertNotRegex(menu, r"\bcookies?\b|\bhistor(?:ique|y)\b")

    def test_invalid_choices_and_direct_card_numbers(self):
        for answers in ("5\n\n", "Read\n\n", "RG\n\n", "G5\n\n", "?\n\n", "2\n"):
            with self.subTest(answers=repr(answers)):
                _, err, out = self.simulate(answers)
                self.assertNotRegex(plain(err + out), REMOVAL)
                self.assertNotRegex(plain(err + out), r"\bcookies?\b|\bhistor(?:ique|y)\b")

    def test_guide_without_selection(self):
        for answers in ("G\n", "G\n\n\n", "G\n0\n\n\n", "G\n6\n\n\n", "G\nR\n\n\n"):
            with self.subTest(answers=repr(answers)):
                _, err, out = self.simulate(answers)
                menu = plain(err + out)
                for number in range(1, 6):
                    self.assertRegex(menu, rf"\b{number}\b")
                self.assertNotRegex(menu, REMOVAL)
                self.assertNotRegex(menu, r"brouillon|draft|sauvegarde|backup|mot de passe|password")

    def cards(self, key="G"):
        initial, main_err, main_out = self.simulate("")
        _, guide_err, guide_out = self.simulate(key + "\n")
        for number in range(1, 6):
            report, err, out = self.simulate(f"{key}\n{number}\n\n\n")
            self.assertEqual(report, initial)
            # Strip the repeated menus before looking for actual explanations.
            for pattern in (guide_err, main_err):
                if pattern:
                    err = err.replace(pattern, "")
            for pattern in (guide_out, main_out):
                if pattern:
                    out = out.replace(pattern, "")
            yield number, plain(err + " " + out)

    def test_only_selected_topic_is_explained(self):
        for number, card in self.cards():
            with self.subTest(topic=number):
                self.assertGreater(len(card), 70)
                for pattern in TOPICS[self.language][number]:
                    self.assertRegex(card, pattern)
                if number != 5:
                    self.assertNotRegex(card, REMOVAL)

    def test_effects_before_any_action(self):
        for number, card in self.cards("g"):
            with self.subTest(topic=number):
                for pattern in IMPACTS[number]:
                    self.assertRegex(card, pattern)

    def test_no_automatic_action_after_multiple_selections(self):
        self.simulate("g\n1\n2\n3\n4\n5\n\n\n")
        self.simulate("r\ng\n2\n\nR\n\n", save=True)

    def test_save_only_after_explicit_request(self):
        self.simulate("R\n\n", save=True)

    def test_back_from_guide_then_save_just_the_report(self):
        self.simulate("G\n\nR\n\n", save=True)

    def test_read_a_card_then_save_just_the_report(self):
        self.simulate("G\n2\n\nR\n\n", save=True)


class FrenchChoices(MenuChecks, unittest.TestCase):
    language = "fr"


class EnglishChoices(MenuChecks, unittest.TestCase):
    language = "en"


if __name__ == "__main__":
    unittest.main(verbosity=2)

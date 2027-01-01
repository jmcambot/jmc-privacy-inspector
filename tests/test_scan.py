#!/usr/bin/env python3
"""Read-only macOS checks using synthetic profiles and a temporary system root.

Run python3 -B -m unittest discover -s tests -v at the repository root.
Python is only needed for development. The distributed utility runs under Perl.
"""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import stat
import struct
import subprocess
import tempfile
import unittest
import zlib


PROJECT = Path(__file__).resolve().parents[1]
PROGRAM = PROJECT / "JMC-Privacy-Inspector.command"
PERL_CHECK = (
    'require "./JMC-Privacy-Inspector.command"; '
    '$main::lang = "fr"; '
    'print JSON::PP->new->utf8->encode(audit($ARGV[0], $ARGV[1], 1));'
)
HOST = "s-cdn.anthropic.com"
ORIGIN = "https://" + HOST
PRIVATE = "SYNTHETIC_CANARY_34B1F069"
URL = ORIGIN + "/pixel.gif?test=" + PRIVATE
CHROME = Path("Google/Chrome/Profile 2")
GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==")
UF = {"UF_BIN", "UF_INIT", "UF_2", "UF_3", "UF_WORKER"}
WEB = {"WEB_KEY", "WEB_RESPONSE", "WEB_PIXEL", "WEB_STATE", "WEB_HISTORY"}
FOCUS = UF | WEB | {"HOSTS_V4", "HOSTS_V6", "HOSTS_OTHER", "LAUNCH", "RUNNING"}


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        content = content.encode()
    path.write_bytes(content)
    return path


def fingerprint(root):
    """Snapshot metadata and contents without following symlinks."""
    snapshot = {}
    for path in [root, *root.rglob("*")]:
        s = path.lstat()
        if stat.S_ISLNK(s.st_mode):
            payload = os.readlink(path)
        elif stat.S_ISREG(s.st_mode):
            payload = (hashlib.sha256(path.read_bytes()).digest() if s.st_size < 256*1024*1024
                       else (path.stat().st_size, "oversize"))
        else:
            payload = None
        snapshot[path.relative_to(root)] = (
            s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns, payload
        )
    return snapshot


def persistent_hash(key):
    """32-bit SuperFastHash for ASCII Simple Cache keys."""
    mask = 0xffffffff
    h = len(key)
    stop = len(key) & ~3
    for i in range(0, stop, 4):
        a, b = struct.unpack_from("<HH", key, i)
        h = (h + a) & mask
        h = ((h << 16) ^ (b << 11) ^ h) & mask
        h = (h + (h >> 11)) & mask
    tail = key[stop:]
    if len(tail) == 3:
        h = (h + int.from_bytes(tail[:2], "little")) & mask
        h = (h ^ (h << 16) ^ (tail[2] << 18)) & mask
        h = (h + (h >> 11)) & mask
    elif len(tail) == 2:
        h = (h + int.from_bytes(tail, "little")) & mask
        h = (h ^ (h << 11)) & mask
        h = (h + (h >> 17)) & mask
    elif tail:
        h = (h + tail[0]) & mask
        h = (h ^ (h << 10)) & mask
        h = (h + (h >> 1)) & mask
    for left, right in ((3, 5), (4, 17), (25, 6)):
        h = (h ^ (h << left)) & mask
        h = (h + (h >> right)) & mask
    return h


def simple_entry(url, body=GIF, status="200 OK", mime="image/gif", partition="https://example.org"):
    """Build a Simple Cache v5 entry with two streams and CRC32."""
    key = f"1/0/_dk_{partition} {partition} {url}".encode("ascii")
    head = struct.pack("<QIIII", 0xfcfb6d1ba7725c30, 5, len(key), persistent_hash(key), 0)
    http = (
        f"HTTP/1.1 {status}\0content-type:{mime}\0content-length:{len(body)}\0"
        f"set-cookie:test={PRIVATE}\0\0"
    ).encode("ascii")
    # Pickle-style prefix without optional HttpResponseInfo fields.
    payload = struct.pack("<IqqI", 3, 0, 0, len(http)) + http
    payload += bytes(-len(payload) % 4)
    stream0 = struct.pack("<I", len(payload)) + payload

    def eof(data, size):
        return struct.pack("<QIIII", 0xf4fa6f45970d41d8, 1, zlib.crc32(data), size, 0)

    name = hashlib.sha1(key).digest()[:8][::-1].hex() + "_0"
    return name, head + key + body + eof(body, 0) + stream0 + eof(stream0, len(stream0))


class ScanTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="scan-test-")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.root = self.base / "Simulated macOS"
        self.home = self.root / "Users" / "Test account É & $"
        self.home.mkdir(parents=True)
        self.support = self.home / "Library/Application Support"
        self.profile = self.support / CHROME
        self.cache = self.home / "Library/Caches" / CHROME / "Cache/Cache_Data"
        self.hosts = self.root / "private/etc/hosts"
        self.state = self.profile / "Network Persistent State"
        self.log = self.home / "Library/Logs/Claude/main.log"
        self.scratch = self.base / "tmp"
        self.scratch.mkdir()
        self.env = {"HOME": str(self.home), "TMPDIR": str(self.scratch),
                    "PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
        put(self.hosts, "127.0.0.1 localhost\n::1 localhost\n")

    def audit(self, harness=PERL_CHECK):
        before = fingerprint(self.base)
        result = subprocess.run(
            ["/usr/bin/perl", "-T", "-e", harness, str(self.home), str(self.root)],
            cwd=PROJECT, env=self.env,
            capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
        )
        after = fingerprint(self.base)
        changed = sorted(str(k) for k in before.keys() | after.keys() if before.get(k) != after.get(k))
        self.assertEqual(changed, [], "The scan changed a fixture")
        self.assertFalse(PRIVATE.encode() in result.stdout + result.stderr, "Synthetic private value leaked")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[:600])
        report = json.loads(result.stdout)
        self.assertNotIn(str(self.home), json.dumps(report, ensure_ascii=False))
        for field in ("findings", "warnings", "coverage"):
            self.assertIsInstance(report[field], dict)
        self.assertEqual(report["coverage"].get("hosts"), 1)
        self.assertNotIn("ps", report["coverage"])
        self.assertNotIn("RUNNING", report["findings"])
        for sources in report["findings"].values():
            self.assertIsInstance(sources, dict)
            for number in sources.values():
                self.assertIsInstance(number, int)
                self.assertGreaterEqual(number, 0)
        return report

    def expect(self, expected, scope=FOCUS):
        report = self.audit()
        found = {code for code, sources in report["findings"].items() if sum(sources.values())}
        self.assertEqual(found & scope, set(expected))
        return report

    def cache_entry(self, url=URL, **kwargs):
        name, data = simple_entry(url, **kwargs)
        return put(self.cache / name, data)

    def history(self, urls, wal=False):
        self.profile.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.profile / "History"))
        self.addCleanup(con.close)
        if wal:
            self.assertEqual(con.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            con.execute("PRAGMA wal_autocheckpoint=0")
        con.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
        con.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)")
        if wal:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        for i, url in enumerate(urls, 1):
            con.execute("INSERT INTO urls VALUES(?,?,?,1)", (i, url, PRIVATE))
            con.execute("INSERT INTO visits VALUES(?,?,?)", (i, i, 13300000000000000 + i))
        con.commit()
        return con

    def test_sift_endpoints_are_separate(self):
        for url in (ORIGIN + "/s.js?ver=1", ORIGIN + "/images/99.gif?test=true",
                    ORIGIN + "/s.js.txt", ORIGIN + "/sub/images/99.gif?t=x"):
            self.cache_entry(url)
        res = self.audit()["findings"]
        for code in ("SIFT_SCRIPT", "SIFT_IMAGE"):
            self.assertEqual(res[code], {"Chrome":1})
        self.assertNotIn("TITLE_FIELD", res)

    def test_resources_cli_is_explicit(self):
        harness = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit=sub {die "Unexpected scan"};
@ARGV=("--lang","en","--resources","--ressources","--text");
exit main();
'''
        r = subprocess.run(["/usr/bin/perl","-T","-e",harness], cwd=PROJECT, env=self.env,
                           capture_output=True, timeout=5)
        self.assertEqual(r.returncode,64)
        self.assertIn(b"--resources",r.stderr)

    def test_multiline_array_under_unrelated_table(self):
        put(self.home / ".codex/config.toml",
            '[[skills.config]]\npath="example"\n[analytics]\nenabled=false\n')
        self.assertEqual(self.audit()["preferences"]["enabled"],"off")

    def test_title_field_counts_no_text(self):
        self.cache_entry(ORIGIN + "/images/497750.gif?a=1&t=" + PRIVATE + "%20-%20Claude")
        r = self.audit()["findings"]
        for code in ("TITLE_FIELD", "TITLE_2XX"):
            self.assertEqual(r[code], {"Chrome": 1})
        self.assertNotIn("TITLE_GENERIC", r)

    def test_title_requires_exact_origin_path_and_parameter(self):
        for url in (ORIGIN + ".example.org/images/1.gif?t=x", ORIGIN + "/images/1.gif?xt=y",
                    ORIGIN + "/images/1.gif?x=t=y", ORIGIN + "/images/1.gif?x=1#y&t=z",
                    ORIGIN + "/other/1.gif?t=x", ORIGIN + "/images/1.gif?t=%20+",
                    ORIGIN + "/images/1.gif?t=", ORIGIN + "/images/1.gif?url=x%26t%3Dy"):
            self.cache_entry(url)
        self.assertFalse(any(k.startswith("TITLE_") for k in self.audit()["findings"]))

    def test_title_generic_is_separate(self):
        self.cache_entry(ORIGIN + "/images/497750.gif?t=Claude")
        result = self.audit()["findings"]
        self.assertIn("TITLE_GENERIC", result)
        self.assertNotIn("TITLE_FIELD", result)
        self.assertNotIn("TITLE_2XX", result)

    def test_title_without_response(self):
        self.cache_entry(ORIGIN + "/images/1.gif?%74=" + PRIVATE, status="403 Forbidden")
        result = self.audit()["findings"]
        self.assertIn("TITLE_FIELD", result)
        self.assertNotIn("TITLE_2XX", result)

    def test_title_firefox(self):
        put(self.home / "Library/Caches/Firefox/Profiles/xxx/cache2/entries" / ("a"*40),
            b"body\0\0\0xxxx,:" + (ORIGIN + "/images/12.gif?t=" + PRIVATE).encode() + b"\0response-head\0" + struct.pack(">I",4))
        result = self.audit()["findings"]
        self.assertEqual(result["TITLE_FIELD"], {"Firefox": 1})
        self.assertNotIn("TITLE_2XX", result)

    def test_summit_log_split_and_repeated(self):
        put(self.log, "x" * (256*1024-5) + "cai_glistening_summit " * 3 + PRIVATE)
        self.assertEqual(self.audit()["findings"]["GS_LOG"], {"Claude Desktop": 1})

    def test_codex_local_separate_from_event(self):
        p = self.home / "Library/Logs/com.openai.codex/2026/12/31"
        put(p / "app.log", "turn_diff_analytics " * 2 + PRIVATE)
        r = self.audit()
        self.assertEqual(r["findings"]["CX_LOCAL"], {"ChatGPT / Codex": 1})
        self.assertNotIn("CX_EVENT", r["findings"])
        put(self.home / ".codex/log/codex-tui.log", "codex_turn_diff_event " + PRIVATE)
        r = self.audit()
        self.assertIn("CX_EVENT", r["findings"])
        self.assertEqual(r["coverage"]["codex_logs"], 2)

    def test_checkpoints_are_never_opened(self):
        put(self.home / ".codex/turn-diff-snapshots/checkpoints" / PRIVATE / "objects/blob", PRIVATE)
        put(self.home / ".codex/sessions/x.log", "codex_turn_diff_event")
        put(self.home / ".codex/auth.json", PRIVATE)
        harness = r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
my $rd=\&main::reader;
local *main::reader = sub { die "Unexpected read" if $_[0] =~ /checkpoints|sessions|auth\.json/; return $rd->(@_); };
print JSON::PP->new->utf8->encode(audit($ARGV[0],$ARGV[1],1));
'''
        self.assertEqual(self.audit(harness)["findings"], {"CX_SNAPSHOT":{"ChatGPT / Codex": 1}})

    def test_config_aggregates_only(self):
        put(self.home / ".codex/config.toml",
            f'# {PRIVATE}\n[analytics]\nenabled = false # comment\n'
            '[otel]\nexporter="none"\ntrace_exporter = \'none\'\nmetrics_exporter="statsig"\n'
            f'[projects."/tmp/{PRIVATE}"]\nenabled = true\n')
        self.assertEqual(self.audit()["preferences"],
                         dict(status="read", enabled="off", exporter="none",
                              trace_exporter="none", metrics_exporter="statsig"))

    def test_config_dotted_and_custom(self):
        put(self.home / ".codex/config.toml", f'analytics.enabled=true\notel.exporter={{otlp-http={{endpoint="{PRIVATE}"}}}}\n')
        p = self.audit()["preferences"]
        self.assertEqual((p["enabled"],p["exporter"],p["metrics_exporter"]), ("on","custom","unset"))

    def test_config_ambiguous_never_off(self):
        for config in ('[analytics]\nenabled=false\nenabled=true', 'x="""\n[analytics]\nenabled=false\n"""',
                       'analytics.enabled="false"', '[analytics]\nenabled=false extra'):
            put(self.home / ".codex/config.toml", config)
            r = self.audit()
            self.assertIn("config",r["warnings"])
            self.assertEqual(r["preferences"], {"status":"unknown"})

    def test_config_nested_section_is_not_global(self):
        put(self.home / ".codex/config.toml", "[profiles.test.analytics]\nenabled=false")
        self.assertEqual(self.audit()["preferences"]["enabled"], "unset")

    def test_codex_symlink_skipped(self):
        folder = self.home / ".codex"
        folder.mkdir()
        (folder / "config.toml").symlink_to(put(self.root / "outside", "[analytics]\nenabled=false"))
        r = self.audit()
        self.assertIn("symlink", r["warnings"])
        self.assertNotIn("preferences", r)

    def resource_case(self, identifier="com.anthropic.claudefordesktop"):
        app = self.root / "Applications/Claude.app/Contents"
        put(app / "Info.plist", plistlib.dumps({"CFBundleIdentifier": identifier,
                                                "CFBundleShortVersionString": "1.2.3"}))
        put(app / "Resources/ion-dist.asar", "cai_glistening_summit " + PRIVATE)
        put(app / "Frameworks/libScripText.dylib",
            "Anti-fraud " + PRIVATE + " fraud evasion guide bot detection")
        return app

    def resource_scan(self):
        return self.audit(PERL_CHECK.replace("print JSON", "local $main::resources=1; print JSON"))

    def test_resource_opt_in(self):
        self.resource_case()
        default = self.audit()
        self.assertNotIn("NOTICE_TEXT", default["findings"])
        self.assertNotIn("GS_RESOURCE", default["findings"])
        r = self.resource_scan()
        self.assertEqual(r["coverage"]["resources"], 2)
        for k in ("NOTICE_TEXT","GS_RESOURCE"):
            self.assertEqual(r["findings"][k], {"Applications": 1})

    def test_wrong_bundle_resource_ignored(self):
        self.resource_case("com.example.test")
        self.assertFalse(self.resource_scan()["findings"])

    def test_notice_requires_multiple_fragments_same_resource(self):
        app = self.resource_case()
        put(app / "Resources/ion-dist.asar", "Anti-fraud bot detection")
        put(app / "Frameworks/libScripText.dylib", "fraud evasion guide")
        self.assertNotIn("NOTICE_TEXT", self.resource_scan()["findings"])

    def test_resources_skip_symlinks_and_large_files(self):
        app = self.resource_case()
        res = app / "Resources/ion-dist.asar"
        res.unlink()
        res.symlink_to(put(self.root / "external", "cai_glistening_summit"))
        with (app / "Frameworks/libScripText.dylib").open("wb") as stream:
            stream.truncate(256*1024*1024+1)
        result = self.resource_scan()
        self.assertTrue({"size","symlink"} <= result["warnings"].keys())
        self.assertNotIn("GS_RESOURCE",result["findings"])

    def test_empty_profile(self):
        report = self.expect(set())
        self.assertFalse(report["findings"])
        self.assertFalse(report["warnings"])

    def test_application_resources_in_both_locations(self):
        for parent in (self.home, self.root):
            with self.subTest(location=parent.name):
                app = parent / "Applications/Claude.app/Contents/Resources/umber-finch.bin"
                put(app, PRIVATE)
                self.expect({"UF_BIN"})
                app.unlink()

    def test_application_code_and_marker_files_are_never_opened(self):
        # Each copy has a decoy string inside the archive and executable, and
        # a separately named binary. The scanner can inspect filenames only.
        for folder in (self.root / "Applications", self.home / "Applications",
                       self.home / "Library/Caches/com.anthropic.claudefordesktop.ShipIt/update.test"):
            app = folder / "Claude.app/Contents"
            put(app / "Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.anthropic.claudefordesktop",
                "CFBundleShortVersionString": "1.0.2345",
            }))
            for name in ("Resources/app.asar", "MacOS/Claude", "Resources/umber-finch.bin"):
                put(app / name, "umber-finch.bin " + PRIVATE)
        for suffix in ("", "-2", "-3"):
            put(self.support / f"Claude/umber-finch{suffix}.json", PRIVATE)
        harness = r'''
            require "./JMC-Privacy-Inspector.command";
            no warnings "redefine";
            my $read = \&main::reader;
            my $tool = \&main::tool;
            local *main::reader = sub {
                die "Opened code or marker contents" if $_[0] =~ m{Claude\.app/|/umber-finch};
                return $read->(@_);
            };
            local *main::tool = sub {
                die "Unexpected helper" unless $_[0] eq '/usr/bin/plutil'
                    && $_[-1] =~ m{/Claude\.app/Contents/Info\.plist\z};
                return $tool->(@_);
            };
            print JSON::PP->new->utf8->encode(audit($ARGV[0], $ARGV[1], 1));
        '''
        result = self.audit(harness)
        self.assertEqual(set(result["findings"]) & UF, {"UF_BIN", "UF_INIT", "UF_2", "UF_3"})
        self.assertEqual(sum(result["findings"]["UF_BIN"].values()), 3)
        self.assertNotIn("UF_ASAR", result["findings"])
        self.assertNotIn("asar", result["coverage"])
        self.assertEqual(result["versions"], ["1.0.2345"] * 3)

    def test_unpacked_module_without_activation(self):
        app = self.root / "Applications/Claude.app/Contents"
        put(app / "Resources/app.asar.unpacked/umber-finch.bin", b"fixture")
        put(app / "Info.plist", plistlib.dumps({
            "CFBundleIdentifier": "com.anthropic.claudefordesktop",
            "CFBundleShortVersionString": "1.0.2345",
        }, fmt=plistlib.FMT_BINARY))
        report = self.expect({"UF_BIN"})
        self.assertIn("1.0.2345", report["versions"])

    def test_neutral_launch_agent_name(self):
        put(self.home / "Library/LaunchAgents/example.plist", plistlib.dumps({
            "Label": "example", "ProgramArguments": ["/Applications/Claude.app/Contents/MacOS/Claude", PRIVATE],
        }, fmt=plistlib.FMT_BINARY))
        self.expect({"LAUNCH"})

    def test_compressed_log(self):
        put(self.log.with_name("main.log.1.gz"),
            gzip.compress(b"x" * (256 * 1024 - 9) + f"[umber-finch] worker forked {PRIVATE}\n".encode()))
        self.expect({"UF_WORKER"})

    def test_markers_and_log(self):
        for suffix in ("", "-2", "-3"):
            put(self.support / f"Claude/umber-finch{suffix}.json", json.dumps({"test": PRIVATE}))
        put(self.log, f"2026-01-01 [info] [umber-finch] worker forked pid=123 test={PRIVATE}\n")
        self.expect({"UF_INIT", "UF_2", "UF_3", "UF_WORKER"})

    def test_near_misses_and_blocklist(self):
        put(self.support / "Claude/umber-finch-22.json", "{}")
        put(self.log, "[umber-finch] worker unavailable\n")
        put(self.root / "Applications/Claude.app/Contents/Resources/app.asar", b"umber-finchXbin")
        put(self.root / "Applications/Dia.app/Contents/Resources/EasyPrivacy.txt", f"||{HOST}/pixel.gif\n")
        put(self.cache / "1234567890abcdef_0", f"||{HOST}/pixel.gif\nHTTP/1.1 200 OK")
        report = self.expect(set())
        self.assertNotIn("WEB_LOG", report["findings"])

    def test_symlinks_are_excluded(self):
        elsewhere = self.base / "Outside scan scope"
        put(elsewhere / "Claude/umber-finch-2.json", "{}")
        self.support.mkdir(parents=True)
        (self.support / "Claude").symlink_to(elsewhere / "Claude", target_is_directory=True)
        self.log.parent.mkdir(parents=True)
        self.log.symlink_to(put(elsewhere / "log", "[umber-finch] worker forked\n"))
        name, data = simple_entry(URL)
        self.cache.mkdir(parents=True)
        (self.cache / name).symlink_to(put(elsewhere / "entry", data))
        report = self.expect(set())
        self.assertIn("symlink", report["warnings"])

    def test_hosts_ipv4_and_ipv6(self):
        put(self.hosts, f"0.0.0.0\t{HOST} # sample\n::1 {HOST}\n")
        self.expect({"HOSTS_V4", "HOSTS_V6"})

    def test_hosts_comments_and_similar_names(self):
        put(self.hosts, f"# 0.0.0.0 {HOST}\n127.0.0.1 localhost # {HOST}\n::1 {HOST}.example.org\n")
        self.expect(set())

    def test_hosts_nonlocal_address(self):
        put(self.hosts, f"192.0.2.1 {HOST}\n")
        self.expect({"HOSTS_OTHER"})

    def test_cache_response_and_pixel(self):
        self.cache_entry()
        self.expect({"WEB_KEY", "WEB_RESPONSE", "WEB_PIXEL"})

    def test_cache_larger_gif(self):
        self.cache_entry(body=GIF[:6] + b"\x02\x00" + GIF[8:])
        self.expect({"WEB_KEY", "WEB_RESPONSE"})

    def test_cache_http_error(self):
        self.cache_entry(status="404 Not Found")
        self.expect({"WEB_KEY"})

    def test_cache_body_is_not_a_response_header(self):
        self.cache_entry(body=b"HTTP/1.1 200 OK\0content-type:image/gif\0" + GIF, status="403 Forbidden")
        self.expect({"WEB_KEY"})

    def test_cache_lookalikes_and_indirect_urls(self):
        self.cache_entry(ORIGIN + ".example.org/image.gif")
        self.cache_entry("https://example.org/?next=" + URL)
        self.cache_entry("https://example.org/image.gif", partition=ORIGIN)
        self.cache_entry("https://example.net/image.gif", body=URL.encode())
        self.expect(set())

    def test_server_state(self):
        props = {"servers": [{"server": ORIGIN, "supports_spdy": True}]}
        for data in ({"http_server_properties": props}, {"net": {"http_server_properties": props}}):
            with self.subTest(format=next(iter(data))):
                put(self.state, json.dumps(data))
                self.expect({"WEB_STATE"})

    def test_unrelated_history_and_server_state(self):
        other = [ORIGIN + ".example.org", "https://example.net/?url=" + URL,
                 "https://platform.claude.com/", "https://api.anthropic.com/"]
        put(self.state, json.dumps({"http_server_properties": {"servers": [{"server": other[0]}]},
                                    "other": ORIGIN}))
        self.history(other).close()
        self.expect(set())

    def test_history(self):
        self.history([URL]).close()
        self.expect({"WEB_HISTORY"})

    def test_history_with_wal(self):
        self.history([URL], wal=True)
        self.assertGreater((self.profile / "History-wal").stat().st_size, 0)
        report = self.audit()
        self.assertTrue(report["findings"].get("WEB_HISTORY") or report["warnings"].get("wal"),
                        "WAL skipped without a warning")

    def test_locked_history(self):
        lock = self.history([URL])
        lock.execute("BEGIN EXCLUSIVE")
        report = self.audit()
        self.assertTrue(report["findings"].get("WEB_HISTORY") or report["warnings"].get("sqlite"),
                        "Lock skipped without a warning")

    def test_invalid_history(self):
        put(self.profile / "History", b"not a SQLite database " + URL.encode())
        report = self.expect(set())
        self.assertIn("sqlite", report["warnings"], "Invalid database must be reported")


    def test_unrelated_app_with_same_name(self):
        app = self.root / "Applications/Claude.app/Contents"
        put(app / "Resources/app.asar", b"umber-finch.bin")
        put(app / "Info.plist", plistlib.dumps({
            'CFBundleIdentifier': 'org.example.foreign', 'CFBundleShortVersionString': '3.2',
        }))
        self.expect(set(), FOCUS | {'APP','APP_NAME'})

    def test_updater_only(self):
        root = self.home/'Library/Caches/com.anthropic.claudefordesktop.ShipIt/update.b23'
        put(root/'Claude.app/Contents/Resources/app.asar', b'umber-finch.bin')
        report = self.expect({'UPDATE'}, FOCUS | {'UPDATE', 'APP'})
        self.assertEqual(set(report["findings"]), {"UPDATE", "DATA"})

    def test_misleading_http_header(self):
        self.cache_entry(status="404 Not Found\0X-Debug: HTTP/1.1 200 OK")
        self.expect({'WEB_KEY'})

    def test_key_digest_and_claude_partition(self):
        name, raw = simple_entry(URL, partition='https://claude.ai')
        key = raw[24:24+struct.unpack_from('<I', raw, 12)[0]]
        tail = bytearray(raw[-24:])
        struct.pack_into('<I', tail, 8, 3)
        put(self.cache/name, raw[:-24]+hashlib.sha256(key).digest()+tail)
        self.expect({'WEB_KEY','WEB_RESPONSE','WEB_PIXEL','WEB_PARTITION'},FOCUS|{'WEB_PARTITION'})

    def test_escaped_server_name(self):
        put(self.state, json.dumps({'net':{'http_server_properties':{'servers':[{'server':ORIGIN}]}}}).replace('s-cdn',r's\u002dcdn'))
        self.expect({'WEB_STATE'})

    def test_unreadable_state(self):
        put(self.state, b'broken{')
        self.assertIn('format', self.expect(set())['warnings'])

    def test_firefox_metadata(self):
        folder = self.home/'Library/Caches/Firefox/Profiles/secret.default/cache2/entries'
        for i,url in enumerate([URL, 'https://example.org/?link=:'+URL]):
            put(folder/f'{i:040x}', b'body' + b'\0\0\0xxxx,:' + url.encode()+b'\0response-head\0HTTP/1.1 200\0'+struct.pack('>I',4))
        r = self.expect({'WEB_FIREFOX'},FOCUS|{'WEB_FIREFOX'})
        self.assertEqual(r['findings']['WEB_FIREFOX'],{'Firefox':1})

    def test_safari_and_firefox_history(self):
        for f,table,col in [(self.home/'Library/Safari/History.db','history_items','url'),
                            (self.home/'Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari/Cache.db','cfurl_cache_response','request_key'),
                            (self.support/'Firefox/Profiles/Profil.secret/places.sqlite','moz_places','url')]:
            f.parent.mkdir(exist_ok=True,parents=True)
            con=sqlite3.connect(f)
            con.execute(f'CREATE TABLE {table} ({col} TEXT)')
            con.executemany(f'INSERT INTO {table} VALUES (?)',[(URL,),('https://google.example/?q='+URL,), (ORIGIN+'.other/',)])
            con.commit()
            con.close()
        r=self.expect({'WEB_HISTORY','WEB_APPLE'}, FOCUS|{'WEB_APPLE'})
        self.assertEqual(r['findings']['WEB_HISTORY'],{'Firefox':1,'Safari':1})
        self.assertEqual(r['findings']['WEB_APPLE'],{'Safari':1})

    def test_developer_tools_are_not_desktop(self):
        put(self.home/'.claude.json', URL)
        put(self.support/'Code/agent-host/sdk-cache/claude/umber-finch.json','{}')
        put(self.support/'Google/Chrome/NativeMessagingHosts/com.anthropic.claude_code_browser_extension.json',
            json.dumps({'path':'/Users/synthetic/.local/bin/claude'}))
        put(self.home/'Library/LaunchAgents/claude-code.plist','com.anthropic.claude-code')
        self.history(['https://api.anthropic.com','https://platform.claude.com/']).close()
        self.assertFalse(self.audit()['findings'])

    def test_desktop_bridge(self):
        put(self.support/'Google/Chrome/NativeMessagingHosts/bridge.json',
            json.dumps({'path':'/Applications/Claude.app/Contents/Resources/browser-helper'}))
        self.expect({'BRIDGE'}, FOCUS|{'BRIDGE'})

    def test_redacted_output(self):
        self.cache_entry(partition='https://claude.ai')
        self.history([URL]).close()
        put(self.log, '[umber-finch] worker forked '+PRIVATE)
        put(self.support/'Claude/umber-finch-3.json', PRIVATE)
        textcheck = '''
            require "./JMC-Privacy-Inspector.command";
            $main::lang = "fr";
            my $r=audit($ARGV[0],$ARGV[1],1);
            my $text=report($r);
            my $name=save_report($ARGV[2],$text);
            die "Report write failed" unless $name;
            binmode STDOUT,":encoding(UTF-8)";
            print $text;
        '''
        x = subprocess.run(['/usr/bin/perl','-T','-e',textcheck,str(self.home),str(self.root),str(self.scratch)],
                           cwd=PROJECT, env=self.env, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=20)
        self.assertEqual(x.returncode,0,x.stderr[:200])
        outputs=list(self.scratch.glob('JMC-Privacy-Inspector-*.txt'))
        self.assertEqual(len(outputs),1)
        self.assertEqual(outputs[0].read_bytes(), x.stdout)
        self.assertEqual(outputs[0].stat().st_mode & 0o777, 0o600)
        text = x.stdout.decode().casefold()
        self.assertIn("jmc privacy inspector", text)
        self.assertIn("umber-finch-3.json", text)
        self.assertRegex(text, r"1\s*[x×]\s*1")
        self.assertIn("gif", text)
        for s in [PRIVATE, str(self.home), 'https://', 'set-cookie', 'Profile 2']:
            self.assertNotIn(s.encode(),x.stdout + x.stderr)

    def test_oversized_file(self):
        put(self.state, '').write_bytes(b'')
        with self.state.open('r+b') as f:
            f.truncate(16*1024*1024+1)
        result = self.audit()
        self.assertTrue(result['partial'])
        self.assertIn('size',result['warnings'])

if __name__ == "__main__":
    if not PROGRAM.is_file():
        raise SystemExit("JMC-Privacy-Inspector.command not found. Tests did not run.")
    unittest.main(verbosity=2)

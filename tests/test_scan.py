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

    def config15(self, text):
        put(self.home / ".codex/config.toml", text)
        return self.audit()

    def test_inventory_anonymous(self):
        r = self.config15(f'[mcp_servers."{PRIVATE}.demo"]\ncommand="{PRIVATE}"\n'
                          f'args=["https://{PRIVATE}"]\n[mcp_servers.b]\nurl="https://example.org/{PRIVATE}"\n'
                          f'[mcp_servers.b.env]\ncommand="{PRIVATE}"\n[plugins."{PRIVATE}@market"]\nenabled=true\n')
        self.assertEqual(r["coverage"]["mcp_entries"], 2)
        self.assertEqual(set(r["findings"]), {"MCP_PROCESS","MCP_HTTPS","PLUGIN_ON"})

    def test_mcp_off_separate(self):
        r = self.config15('[mcp_servers.example]\nurl="https://example.org"\nenabled=false # comment')
        self.assertEqual(set(r["findings"]), {"MCP_OFF"})

    def test_mcp_loopback_literals(self):
        r = self.config15(''.join(f'[mcp_servers.s{i}]\nurl="http://{h}:8888/mcp"\n'
                          for i,h in enumerate(["localhost","127.0.0.9","[::1]","[::ffff:127.0.0.1]"])))
        self.assertEqual(r["findings"]["MCP_LOOP"], {"ChatGPT / Codex":4})

    def test_mcp_similar_domain_not_loopback(self):
        r = self.config15('mcp_servers.a.url="http://localhost.example.org"\n'
                          'mcp_servers.b.url="https://127.0.0.1.example.org"')
        self.assertEqual(set(r["findings"]), {"MCP_HTTP","MCP_HTTPS"})

    def test_mcp_ambiguous_endpoint(self):
        for addr in ('https://localhost@example.org', 'https://$HOST/path', 'http://example.org:70000', 'file:///path'):
            r=self.config15(f'[mcp_servers.a]\nurl="{addr}"')
            self.assertEqual(set(r["findings"]), {"MCP_UNKNOWN"})
            self.assertEqual(r["partial"], 1)

    def test_mcp_duplicate_entries(self):
        r=self.config15('[mcp_servers.a]\ncommand="x"\n[mcp_servers."a"]\nenabled=false')
        self.assertNotIn("inventory", r["coverage"])
        self.assertIn("inventory", r["warnings"])

    def test_mcp_root_table_and_profile(self):
        r=self.config15("[mcp_servers]\na.command='a'\na.enabled=false\n[profiles.x.mcp_servers.b]\nurl='http://elsewhere'")
        self.assertEqual(set(r["findings"]), {"MCP_OFF"})

    def test_mcp_missing_vs_empty(self):
        self.assertNotIn("inventory",self.audit()["coverage"])
        self.assertEqual(self.config15("# no servers")["coverage"]["inventory"],1)

    def test_mcp_multiline_text_excluded(self):
        r=self.config15('text="""\n[mcp_servers.a]\nurl="http://example.org"\n"""')
        self.assertNotIn("inventory",r["coverage"])
        self.assertFalse(r["findings"])

    def test_mcp_conflicting_transport(self):
        r=self.config15('[mcp_servers.a]\ncommand="x"\nurl="https://localhost"')
        self.assertIn("MCP_UNKNOWN",r["findings"])

    def log15(self, text):
        put(self.home / "Library/Logs/com.openai.codex/2027/01/01/example.log",text)
        return self.audit()

    def test_external_import_groups(self):
        r=self.log15('[external-agent-import] detect finished status=success claudeSessionCount=0 cursorCount=0\n'
                     'external_agent_import_detect status=success claudeCount=0 cursorCount=2\n'
                     '[external-agent-import] finished count=0 '+PRIVATE)
        self.assertEqual({k:sum(v.values()) for k,v in r["findings"].items()},
                         dict(IMP_LINE=3,IMP_OK=2,IMP_ZERO=1,IMP_POS=1))

    def test_import_marker_only(self):
        r=self.log15('external-agent-import error '+PRIVATE)
        self.assertEqual(set(r["findings"]),{"IMP_LINE"})

    def test_mcp_and_git_distinct_lines(self):
        r=self.log15('tools/call x-codex-turn-metadata\nassociated_remote_urls='+PRIVATE+'\ninstallation_id='+PRIVATE)
        self.assertEqual(set(r["findings"]),{"LOG_META","LOG_GIT","LOG_ID"})

    def test_mcp_and_git_same_line_cross_chunk(self):
        r=self.log15('tools/call '+'x'*(256*1024-15)+' latest_git_commit_hash='+PRIVATE)
        self.assertEqual(r["findings"]["LOG_PAIR"], {"ChatGPT / Codex":1})

    def test_log_hardware_names_only(self):
        r=self.log15("IOPlatformSerialNumber="+PRIVATE+" IOPlatformUUID\nDeviceCheck-attestation\nGet-UserAssistEntries")
        self.assertEqual(set(r["findings"]),{"LOG_HW","LOG_WIN","LOG_ATTEST"})

    def test_line_length_limit(self):
        r=self.log15("mcp "+("x"*1048577)+" associated_remote_urls\ninstallation_id")
        self.assertIn("size",r["warnings"])
        self.assertEqual(set(r["findings"]),{"LOG_ID"})

    def test_failure_flag_and_file_unit(self):
        r=self.log15("turn_diff_analytics success=false\nturn_diff_analytics success=true\n")
        self.assertEqual({k:sum(v.values()) for k,v in r["findings"].items()},dict(LOG_DIFF_FAIL=1,CX_LOCAL=1))

    def test_windows_filename_never_opened(self):
        put(self.support/"Codex/user-assist.json", PRIVATE)
        self.assertIn("WIN_FILE", self.audit(PERL_CHECK.replace("print JSON",r'''
no warnings "redefine";
my $rd=\&main::reader;
local *main::reader=sub {die if $_[0]=~/user-assist/;return $rd->(@_);};
print JSON'''))["findings"])

    def make15app(self, app="ChatGPT",bid="com.openai.codex"):
        base=self.root/"Applications"/(app+".app")/"Contents"
        put(base/"Info.plist",plistlib.dumps(dict(CFBundleIdentifier=bid)))
        put(base/"Resources/app.asar","external-agent-import Get-UserAssistEntries --analytics-default-enabled "+PRIVATE)
        put(base/"Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
            "x-codex-turn-metadata tools/call latest_git_commit_hash associated_remote_urls installation_id turn_diff_analytics")
        put(base/"Frameworks/Codex Framework.framework/Versions/1.2.3/Codex Framework",
            "IOPlatformUUID attestation IOPlatformSerialNumber "+PRIVATE)
        return base

    def test_openai_bundle_optional(self):
        self.make15app()
        self.assertNotIn("codex_resources",self.audit()["coverage"])
        r=self.resource_scan()
        self.assertEqual(r["coverage"]["codex_resources"],3)
        self.assertEqual(set(r["findings"]),{"RES_HW","RES_IMPORT","RES_ATTEST","RES_DEFAULT","RES_WIN","RES_MCP",
                                             "RES_GIT","RES_ID","RES_DIFF","RES_META"})
        self.assertEqual(r["findings"]["RES_GIT"],{"ChatGPT / Codex":1})

    def test_openai_unrecognized_identity(self):
        self.make15app(bid="com.openai.codex.invalid")
        r=self.resource_scan()
        self.assertIn("identity",r["warnings"])
        self.assertFalse(r["findings"])

    def test_openai_resource_symlink(self):
        base=self.make15app("Codex")
        (base/"Resources/codex").symlink_to(put(self.root/"unrelated",PRIVATE))
        r=self.resource_scan()
        self.assertIn("symlink",r["warnings"])
        self.assertEqual(r["coverage"]["codex_resources"],3)

    def db15(self):
        return self.audit(PERL_CHECK.replace("print JSON", "local $main::logdb=1; print JSON"))

    def dbfixture(self):
        f=self.home/".codex/logs_2.sqlite"
        f.parent.mkdir(exist_ok=True)
        conn=sqlite3.connect(f)
        conn.execute("CREATE TABLE logs (target TEXT,feedback_log_body TEXT)")
        conn.executemany("INSERT INTO logs VALUES (?,?)",[
            ("mcp","associated_remote_urls x-codex-turn-metadata "+PRIVATE),
            ("telemetry","IOPlatformUUID external_agent_import turn_diff_analytics "+PRIVATE),
            ("unrelated","installation_id "+PRIVATE)])
        conn.commit()
        conn.close()
        return f

    def test_log_db_only_opt_in(self):
        self.dbfixture()
        self.assertFalse(self.audit()["findings"])
        r=self.db15()
        self.assertEqual(r["coverage"]["log_rows"],2)
        self.assertEqual(set(r["findings"]),{"DB_META","DB_PAIR","DB_IMPORT","DB_HW","DB_DIFF"})
        self.assertEqual(sum(r["findings"]["DB_META"].values()),1)

    def test_log_db_absent(self):
        r=self.db15()
        self.assertIn("log_db_requested",r["coverage"])
        self.assertNotIn("log_db",r["coverage"])

    def test_log_db_wal_warning(self):
        put(Path(str(self.dbfixture())+"-wal"),PRIVATE)
        self.assertIn("wal", self.db15()["warnings"])

    def test_log_db_unsupported_schema(self):
        put(self.home/".codex/logs_2.sqlite",PRIVATE)
        self.assertIn("sqlite",self.db15()["warnings"])

    def test_log_db_symlink(self):
        put(self.home/".codex/normal",PRIVATE)
        (self.home/".codex/logs_2.sqlite").symlink_to(self.home/".codex/normal")
        self.assertIn("symlink", self.db15()["warnings"])

    def test_incomplete_log_database_without_altering_config(self):
        put(self.home/".codex/logs_2.sqlite",PRIVATE)
        put(self.home/".codex/config.toml",'[analytics]\nenabled=false')
        r=self.db15()
        self.assertIn("sqlite",r["warnings"])
        self.assertEqual(r["preferences"]["enabled"],"off")

    def test_scopes_and_plugin_defaults(self):
        r=self.config15('[plugins.example]\nenabled=false\n[plugins.other]\nname="sample"\n'
                        '[mcp_servers."example.org"]\ncommand="test"\n[mcp_servers."example.org".env]\nenabled="false"')
        self.assertEqual(set(r["findings"]),{"MCP_PROCESS"})

    def test_both_modes_mask_values_in_text_and_json(self):
        self.make15app()
        self.dbfixture()
        put(self.home/".codex/config.toml",f'[mcp_servers."{PRIVATE}"]\nurl="https://example.org/{PRIVATE}"')
        put(self.home/".codex/log/test.log",f'IOPlatformUUID={PRIVATE}\nMCP associated_remote_urls={PRIVATE}')
        runner=r'''
require "./JMC-Privacy-Inspector.command";
local $main::logdb=1;
local $main::resources=1;
my $r=audit($ARGV[0],$ARGV[1],1);
for my $lang ("fr","en") {
    local $main::lang=$lang;
    my $text=report($r);
    die "Unsafe or incomplete report" if $text =~ /SYNTHETIC_CANARY|example\.org|HASH\(|ARRAY\(/ || $text !~ /MCP/;
}
print JSON::PP->new->utf8->encode($r);
'''
        r=self.audit(runner)
        self.assertIn("LOG_PAIR",r["findings"])
        self.assertIn("DB_PAIR",r["findings"])
        self.assertIn("RES_GIT",r["findings"])

    def test_no_inspection_of_mcp_software(self):
        put(self.home/".codex/config.toml",'[mcp_servers.local]\ncommand="run-secret"\nargs=["-x"]')
        put(self.home/".codex/plugins/example/config.toml",PRIVATE)
        harness=r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
my $rd=\&main::reader;
local *main::reader=sub {die if $_[0]=~/plugins|run-secret/;return $rd->(@_);};
local *main::tool=sub {die "Unexpected invocation"};
print JSON::PP->new->utf8->encode(audit($ARGV[0],$ARGV[1],1));
'''
        self.assertIn("MCP_PROCESS",self.audit(harness)["findings"])

    def test_duplicated_log_flag_is_invalid(self):
        harness=r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit=sub {die "Real scan"};
@ARGV=("--lang","fr","--log-db","--base-journaux","--json");
exit main();
'''
        r=subprocess.run(["/usr/bin/perl","-T","-e",harness],cwd=PROJECT,capture_output=True)
        self.assertEqual(r.returncode,64)
        self.assertIn(b"--base-journaux",r.stderr)

    def test_two_independent_flags(self):
        harness=r'''
require "./JMC-Privacy-Inspector.command";
no warnings "redefine";
local *main::audit=sub {die "Real scan"};
@ARGV=("--lang","en","--ressources","--log-db","--help");
exit main();
'''
        r=subprocess.run(["/usr/bin/perl","-T","-e",harness],cwd=PROJECT,capture_output=True,check=True)
        self.assertIn(b"--log-db",r.stdout)
        self.assertIn(b"--resources",r.stdout)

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

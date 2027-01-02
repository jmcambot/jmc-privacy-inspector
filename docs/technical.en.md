# JMC Privacy Inspector · Technical reference

**Version 1.7.1** *for macOS* · [Overview](../README.md) · [User guide](guide.en.md) · [Fiche technique en français](technical.fr.md) · [Accueil en français](../README.fr.md) · [Guide en français](guide.fr.md)

JMC Privacy Inspector examines local records associated with Claude Desktop, including names related to Umber Finch. It reports web records for `s-cdn.anthropic.com` separately. It also notes explicit entries for that host in the local hosts file. It checks selected Codex records separately, including desktop app logs.

**A web record cannot establish that Claude Desktop ran or that Umber Finch was active.** The findings do not establish data collection or transmission. You can keep the app and leave settings unchanged. For updates, use the [official Claude Desktop download page](https://claude.ai/download) or your IT team’s distribution channel. If you need to preserve the current state for review, leave the original files in place before making any changes.

## Check status

The `--json` result adds `verdict` with the value `green`, `orange`, `red` or `unknown`. The engine produces the same status in both text reports. Comparison snapshots retain the `jmc-1.7` schema. A comparison is not a new check and has no status stamp.

A loopback or unspecified address alongside another valid address in the same family sets `hosts_conflict_v4` or `hosts_conflict_v6` in `coverage`. This conflict is the only red condition and takes precedence even with partial coverage. A single address family redirected or another address warrants review. Dual local redirection and absence of entries are neutral in themselves.

Findings and coverage are independent. If nothing requires review, a partial scan shows “No issues detected” for the items it could check. If the counters show no readable app, browser, startup, settings or skill source, a partial scan without findings is “Inconclusive”. The hosts file and process list alone are insufficient in that case. Single SKILL.md checks apply only to that file. No stamp certifies the absence of malware.

## Skills, permissions and comparison

`--skills` and `--agents` are independent. Neither starts agents, calls their tools, contacts MCP servers or walks project folders. Project rules, managed policy and launch flags can change effective access.

### Instructions

`--skills` reads files named `SKILL.md` under the `skills` folders of `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini` and `~/.agents`. External plugin caches, symlinks, `.git` and `node_modules` are excluded. Limits are four levels below each root, 12,000 entries, 512 files and 16 MiB overall. Each UTF-8 file may be up to 512 KiB. `--skill-file PATH` reads only the selected SKILL.md. Linked documents and scripts stay unopened.

| Code | Counted once per pattern per file |
|---|---|
| `SK_BIDI` | Unicode controls that can affect reading order. |
| `SK_INVISIBLE` | Selected invisible characters, zero-width spaces and Unicode tags. A leading UTF-8 byte order mark is ignored. U+200D joiners are exempt only in complete sequences listed by Unicode (RGI Emoji ZWJ, version 18.0). An offline copy of the sequence data is included in the script under Unicode License V3. Other targeted characters and instructions are still checked, even next to an emoji. [Unicode](https://www.unicode.org/Public/emoji/latest/emoji-zwj-sequences.txt) |
| `SK_OVERRIDE` | Selected English or French phrases about ignoring previous instructions. |
| `SK_SECRET` | Transfer wording near a reference to credentials or secrets. |
| `SK_PIPE` | A download command piped to a shell in the text. |

Simple patterns can miss instructions or flag quotations. Text, skill names, paths and rule values stay out of the report. Results are grouped by family. `skills_read` and `skill_roots` indicate coverage.

### User settings

`--agents` reads up to 1 MiB per file. It checks simple top-level entries in `~/.codex/config.toml` and the workspace network setting, permissions in `~/.claude/settings.json` and `~/.cursor/cli-config.json`, and general and tools fields in `~/.gemini/settings.json`. JSON must be readable without comments. Named profiles are not expanded. Conflicting rules are not resolved. Unsupported keys or formats may be missed.

| Code | Declared setting |
|---|---|
| `AG_BYPASS`, `AG_FULL`, `AG_WIDE` | Permission bypass, full access or broad shell or write rule. |
| `AG_APPROVAL`, `AG_EDIT`, `AG_NETWORK` | Approval prompts disabled, automatic edits or workspace writes, network allowed in workspace-write mode. |
| `AG_ALLOW`, `AG_DENY`, `AG_HOOK` | Counts of allow rules, deny or exclusion rules and hook event groups. |
| `AG_RESTRICT`, `AG_CUSTOM` | Standard or restrictive setting, other mode or named profile. |

The summary puts broad permissions, unusual instructions and unexpected hosts entries first. The next group needs context. The last explains limitations. No priority level establishes compromise.

### Comparison snapshot

`--snapshot` or `--releve` prints a `jmc-1.7` object containing a date, partial flag, four option flags and fixed counters. `--compare A.json B.json` or `--comparer A.json B.json` reads two local snapshots of at most 64 KiB each in selection order without running a check. Options must match. Coverage changes and partial checks are flagged. Agent rules are counted per agent. Other findings are aggregated. Snapshots cannot verify the device, establish authenticity or detect substitutions at constant counts. Keep them private.

Internal modes `--app-skill` and `--app-compare` return both languages. The latter can take the current snapshot on standard input. Selected paths briefly appear in the local process arguments and are excluded from reports.

[Claude Code](https://code.claude.com/docs/en/permissions) · [Codex](https://developers.openai.com/codex/config-reference/) · [Gemini CLI](https://geminicli.com/docs/reference/configuration/)

## Native application

The [SwiftUI application](../native/README.md) runs on macOS 13 or later on Intel and Apple silicon. The 1.7.1 distribution app is signed by TellMePlus SA and notarized by Apple. The app checks the SHA-256 digest of its bundled copy of the script, then runs it through `/usr/bin/perl -T` without a shell. The same system utilities are required for both editions.

The internal `--app-output` mode sends `version`, `partial`, `snapshot`, `fr` and `en` over a local pipe as JSON. Both texts describe the same check. Viewing a sample uses bundled fictional data. Saving creates a new text file with permissions of 0600 or stricter. The app never overwrites an existing report.

The internal bridge may also provide `permissions` with a SHA-256 fingerprint computed by `Digest::SHA`, the affected permissions and both translations of the acknowledged report. The choice is available after reading agent settings without errors. It covers only the displayed categories `AG_EDIT`, `AG_NETWORK`, `AG_APPROVAL`, `AG_FULL`, `AG_BYPASS` and `AG_WIDE`. Custom modes and hooks still need review.

Optional confirmation saves one fingerprint in macOS preferences for the current user on this Mac. Inputs include recognized Codex permission values, JSON permission or tool objects, modes and hooks read. Different settings no longer match. This preference stores no paths, reports or raw settings. The text report reflects confirmation and observed rights. JSON snapshots and the standalone script are independent of this preference. Fewer warnings do not indicate changed access.

## Running the check

Review the plain-text script and verify its source before running it. The standalone script is unsigned and has not been notarized. When distributing an archive, compare its checksum with a value obtained through a trusted, independent channel. Test on a representative Mac under your usual security policies. Do not bypass macOS protections.

Run from the project root in the affected user's session, without `sudo`. The first command checks Perl syntax. The remaining lines show alternative invocations.

```sh
/usr/bin/perl -T -c JMC-Privacy-Inspector.command
./JMC-Privacy-Inspector.command --help
./JMC-Privacy-Inspector.command --lang en
./JMC-Privacy-Inspector.command --text --lang auto
./JMC-Privacy-Inspector.command --report --lang=en
./JMC-Privacy-Inspector.command --json
```

| Mode | Result |
|---|---|
| `--help` or `--aide` | Prints help without running the check. |
| No output option | Prints the text report. The menu appears only when standard input and output are terminals. |
| `--text` or `--texte` | Prints the text report without a pause or menu. |
| `--report` or `--rapport` | Prints the report and creates a new UTF-8 text file in the user's home directory. |
| `--json` | Writes aggregate JSON to standard output. The script saves no report file. |

Use one mode at a time. Select the language with `--lang en`, `--lang fr` or `--lang auto`. The form `--lang=fr` also works. In either language, press **Enter** at the main menu to quit, **G** then **1–5** to read a topic, or **R** to save the report. Press **Enter** in the guide to return. Reading a topic runs no cleanup procedure. The saved report omits the guide and menu choices.

Automatic language selection checks usable language settings in `LC_ALL`, `LC_MESSAGES`, then `LANG`. If these do not indicate a language, including the `C` and `POSIX` locales, the tool checks the macOS `AppleLanguages` preference using `/usr/bin/defaults`. English is the fallback.

The file name follows `~/JMC-Privacy-Inspector-YYYYMMDD-HHMMSS.txt` in local time. File creation is exclusive, with permissions no broader than `0600`. Saving fails if the name already exists. The script does not overwrite that file.

### Runtime and fleet deployment

The script uses system Perl in taint mode, Perl modules including `JSON::PP` and `Socket`, and the macOS utilities `plutil`, `ps` and `sqlite3`. Reading gzip logs also requires `IO::Uncompress::Gunzip`. Check availability on each macOS release you manage. There is no installer, download, background agent or automatic permission change.

The check refuses root and mismatched real and effective user IDs. It obtains the home directory from the account record and checks ownership and the presence of `Library`. A management tool should run it as the affected user. Check the warnings before considering extra permissions. On managed systems, review how your management tool retains standard output.

## Reading the results

### Exit status and JSON

| Exit status | Meaning |
|---|---|
| `0` | Help or a report was produced. Findings and partial coverage can both occur. |
| `1` | Execution or requested file creation failed. A text report may already have appeared on screen. |
| `64` | Invalid command-line arguments. |

For automation, use `--json` and check the exit status first. Version 1.7.1 adds the `verdict` field and keeps the original French source labels in both languages. It reports 90 possible finding codes and 15 possible warning codes. Read `partial`, `warnings` and `coverage` before interpreting `findings`. Treat a missing counter as zero observations only within the sources checked.

| Field | Interpretation |
|---|---|
| `version`, `date` | Tool version and local date of the check. |
| `verdict` | `green` for the items checked, `orange` for a finding to review, `red` for a local conflict, `unknown` for insufficient evidence. |
| `partial` | Integer `1` for a warning, an unavailable hosts file or process list, or an enabled optional check with no usable data. Otherwise `0`. Read this field even when the verdict is green. |
| `warnings` | Counts by reason and source. A source may generate several warnings. |
| `coverage` | Work counters, including `cache_keys`, `cache_dirs`, `databases`, `states`, `firefox`, `log`, `launch`, `bridges`, `ps` and `hosts`. |
| `findings` | Positive counts by indicator code and source. Use codes for automation. |
| `cache_days` | First and last local modification dates of matching Chromium cache files with a 2xx response, grouped by source. |
| `browsers`, `versions` | Map of recognized data locations and list of readable app versions. Neither establishes current installation or use. |

### Claude Desktop and Umber Finch

The script looks for `Claude.app` and selected name variants directly under `/Applications` and `~/Applications`, plus selected update caches. It checks the bundle identifier against `com.anthropic.claudefordesktop` and accepted suffixes when readable. It does not authenticate code signatures. Disk images, compressed installers, the Trash and arbitrary install paths fall outside the check.

| Code | Local observation |
|---|---|
| `APP`, `APP_NAME`, `UPDATE` | Matching bundle identifier, candidate with unreadable identity, or candidate in an update cache. Check for an `identity` warning on cached copies. |
| `RUNNING` | An executable path reported by `ps` contains `/Claude.app/Contents/` or `/Claude-3p.app/Contents/` at check time. Multiple helpers may be counted. |
| `DATA`, `LAUNCH` | Selected data or preference paths exist, or a startup plist name or its bytes reference Desktop. This does not confirm automatic startup. |
| `BRIDGE`, `EXT` | A Native Messaging manifest points inside a recognized Desktop bundle, or the Claude browser extension directory exists. The check does not verify whether either integration is enabled. |
| `UF_BIN` | A file named `umber-finch.bin` exists in a selected data or resources directory. |
| `UF_INIT` | A file named `umber-finch.json` exists. |
| `UF_2`, `UF_3` | A file named `umber-finch-2.json` or `umber-finch-3.json` exists, respectively. |
| `UF_WORKER` | A selected Claude log contains the text `[umber-finch] worker forked`. |
| `UF_OTHER` | Another file name matches the pattern for Umber Finch. |

The inspector checks file names in selected locations for Claude, Claude-3p and Claude Nest, including some migrated data. It does not read the contents of the Umber Finch files and skips text searches in application resources by default. It reads selected logs for specific text. A log contributes at most one count per indicator, regardless of repeated lines. File names and log text do not establish that the component ran, that it collected data or that a server received a report.

### Web records

The check covers standard locations for Chrome, Chrome Beta and Canary, Chromium, Edge and Edge Dev, Brave, Arc, Dia, Atlas, Opera and Opera GX, Vivaldi and Claude Desktop's Electron caches. It also examines supported Firefox and Safari histories, Firefox `cache2` metadata and selected Apple `Cache.db` tables. Safari cache coverage is limited. Custom, moved, private or cleared profiles can leave no readable record.

| Code | What the check found |
|---|---|
| `WEB_KEY` | The resource URL at the end of a Chromium Simple Cache v5 key targets the exact host `s-cdn.anthropic.com`. |
| `WEB_PARTITION` | A matching key also includes `claude.ai` as a site context. |
| `WEB_RESPONSE` | A matching key also has HTTP 2xx status metadata in the expected cache structure. |
| `WEB_PIXEL` | A matching 2xx entry also has MIME type `image/gif` and a GIF header declaring 1 × 1 pixel. The dimensions alone do not identify the purpose of the resource. |
| `WEB_FIREFOX`, `WEB_APPLE` | A matching Firefox cache metadata URL or Apple cache request key. These checks do not verify response status. |
| `WEB_STATE` | A matching server entry in stored Chromium network properties. It cannot reconstruct an individual request. |
| `WEB_TEXT`, `WEB_LOG` | A text mention in network state without a matching server entry, or a mention in a selected Claude log. |
| `WEB_HISTORY`, `SITE` | History URL rows for the exact target host or for `claude.ai`, respectively. A row is not a visit count. |

**Do not add these counters.** One cache entry can increment `WEB_KEY`, `WEB_PARTITION`, `WEB_RESPONSE` and `WEB_PIXEL`. Several copies can represent one exchange. A file's modification date may differ from the request date. SQL matching covers HTTP and HTTPS with an implicit or explicit default port.

### Sift paths and possible titles

This check looks only at the exact host `s-cdn.anthropic.com` in Chromium v5 cache keys and Firefox cache2 metadata. The script processes addresses locally and omits parameter values from all output. It does not check for titles in Safari.

| Code | Observation |
|---|---|
| `SIFT_SCRIPT`, `SIFT_IMAGE` | The path matches `/s.js` or `/images/` followed by digits and `.gif`. |
| `TITLE_GENERIC` | The image URL has a `t` or `%74` field containing the simple label “Claude”, ignoring case and surrounding spaces encoded as `+` or `%20`. |
| `TITLE_FIELD` | Another nonblank value appears in the field. Other generic labels can match too. The script does not decode titles. |
| `TITLE_2XX` | Subset of `TITLE_FIELD` with an HTTP 2xx response in the same Chromium entry. |

Counters overlap. They cannot measure the number of conversations or what a recipient retained.

### Glistening Summit and optional resources

`GS_LOG` counts Claude logs containing `cai_glistening_summit`. Add `--resources` or `--ressources` to an output mode to check two additional files in installed copies of Claude Desktop with a recognized bundle identifier. This excludes copies in update caches.

```sh
./JMC-Privacy-Inspector.command --lang en --text --resources
```

The script reads up to 256 MiB each from `Contents/Resources/ion-dist.asar` and `Contents/Frameworks/libScripText.dylib` without extracting or running them. `GS_RESOURCE` counts files containing the same marker. `NOTICE_TEXT` counts files containing all three fragments “Anti-fraud”, “fraud evasion guide” and “bot detection”, even far apart. These checks are independent. A match cannot establish intent, execution or an effect on an assistant. Compressed or reworded text can go undetected.

### ChatGPT and Codex

The check covers selected Codex locations. Coverage does not extend to every version of ChatGPT. It skips checkpoint contents, Git projects and conversation archives.

- `CX_LOCAL` and `CX_EVENT` count logs mentioning `turn_diff_analytics` and `codex_turn_diff_event` respectively. Each file counts at most once per indicator, even if the text comes from a command quoted in the log.
- The script checks `.log` and `.log.N` files in `~/Library/Logs/com.openai.codex` and `~/.codex/log`, descending up to three numeric directory levels. Limits are 512 subdirectories, 1,500 files, 64 MiB per file and 512 MiB overall.
- `CX_SNAPSHOT` counts only visible directories immediately under `~/.codex/turn-diff-snapshots/checkpoints`. A directory indicates neither its contents nor a transfer.

**Declared settings.** The script recognizes simple lines in `~/.codex/config.toml` (up to 1 MiB) in the `[analytics]` and `[otel]` sections or as dotted keys at the root. It does not validate all TOML syntax. The JSON omits `preferences` if the file is absent or unreadable. When `status` is `read`, `enabled` summarizes `analytics.enabled` as `on`, `off` or `unset`. The `exporter`, `trace_exporter` and `metrics_exporter` fields summarize OpenTelemetry declarations as `none`, `custom`, `unset` or, for metrics, `statsig`. Addresses and credentials are omitted. An `unset` value means no recognized declaration was found. Detected ambiguity produces `status` of `unknown` and a `config` warning.

Additional `coverage` counters include `resources_requested`, `resources`, `codex_logs`, `checkpoint_root` and `config`. They indicate whether the resource check was requested and which sources were examined. The script cannot verify network traffic, account preferences, managed policies or server-side fixes.

### MCP and plugin inventory

Only simple declarations in `~/.codex/config.toml` are considered. The check never launches configured commands, resolves hosts, examines plugin code or contacts MCP servers. Names, addresses, arguments and environment values stay out of reports. Project settings, profiles, services supplied by plugins and managed policies are outside this inventory.

| Codes | Unit and scope |
|---|---|
| `MCP_OFF` | Entry explicitly marked `enabled=false`, counted separately. Other entries may still be inactive. |
| `MCP_PROCESS` | A local command. The corresponding program might itself use the network. |
| `MCP_LOOP` | Recognized HTTP or HTTPS loopback address, including localhost, 127.0.0.1 and [::1]. |
| `MCP_HTTP`, `MCP_HTTPS` | Other literal address, possibly an internal service. Availability and ownership are not tested. |
| `MCP_UNKNOWN` | Ambiguous address, simultaneous command and URL, or undetermined transport. |
| `PLUGIN_ON` | Explicitly enabled plugin. This count is independent of the number of servers. |

The reader recognizes simple `[mcp_servers.name]` and `[plugins.name]` tables and dotted keys. Multiline strings, duplicates and unsupported forms may trigger an `inventory` warning or escape detection. Check `coverage.inventory` before interpreting `coverage.mcp_entries`. Unavailable data does not mean zero servers.

### Log lines and file names

Each indicator below counts once per matching physical line in Codex text logs. Lines over 1 MiB are skipped for these counts and flagged. The file counts in the previous section remain independent. Quoted commands can match.

| Codes | Interpretation |
|---|---|
| `IMP_LINE`, `IMP_OK` | Mention of `external-agent-import` or an underscore variant. The second count also requires a detection term and a success status. |
| `IMP_ZERO`, `IMP_POS` | On a module line, recognized `claude…Count` or `cursor…Count` fields are all zero, or at least one is positive. Missing fields do not count as zero. Discovery cannot establish that data was copied. |
| `LOG_META`, `LOG_ID` | Mention of `x-codex-turn-metadata` or an installation identifier field. |
| `LOG_GIT`, `LOG_PAIR` | An `associated_remote_urls` or `latest_git_commit_hash` field. The second count also requires an MCP term or `tools/call` on the same line. Content and destination remain unverified. |
| `LOG_HW`, `LOG_ATTEST`, `LOG_WIN` | Terms related to a serial number or UUID, attestation or Windows mechanisms. |
| `LOG_DIFF_FAIL` | Line with `turn_diff_analytics` and a false success flag. The outcome of a transfer cannot be inferred. |

Separately, `WIN_FILE` counts files named `user-assist.json` directly inside the Codex and ChatGPT folders in `~/Library/Application Support` and in `~/.codex`. The script leaves their contents unopened.

### Resources and log database

```sh
./JMC-Privacy-Inspector.command --lang en --text --resources --log-db
```

**Application files.** Alongside the two Claude resources, `--resources` or `--ressources` checks selected files in ChatGPT.app and Codex.app in `/Applications` and `~/Applications`. A declared identifier of `com.openai.codex` or `com.openai.chat` is required. The script looks for literal text in app.asar, known Codex executables and up to four versions of Codex Framework without unpacking or executing them. Limits are 384 MiB per file and 1,536 MiB across ChatGPT and Codex. Check `codex_bundles` and `codex_resources` for coverage.

Each file counts at most once per term or group. `RES_META`, `RES_GIT`, `RES_MCP` and `RES_ID` refer to turn metadata, Git, tool calls and installation fields. `RES_IMPORT` indicates an import module term. `RES_HW`, `RES_ATTEST` and `RES_WIN` group names such as `IOPlatformSerialNumber`, `IOPlatformUUID`, `devicecheck` and `Get-UserAssistEntries` by category. `RES_DEFAULT` indicates the presence of `--analytics-default-enabled` and `RES_DIFF` a Git diff analytics term. Text can come from shared or unused code. The script does not query the system for hardware identifiers.

**Log database.** `--log-db` or `--base-journaux` checks only `~/.codex/logs_2.sqlite` (up to 256 MiB) in immutable mode. It counts rows in the `logs` table whose targets match selected categories (MCP, analytics, telemetry, Git, metadata, import or attestation). SQLite returns counts only. `DB_META`, `DB_PAIR`, `DB_IMPORT`, `DB_HW` and `DB_DIFF` refer to metadata or installation fields, Git fields in an MCP target row, the import module, hardware terms and Git diff terms. Check `log_db_requested`, `log_db` and `log_rows` in `coverage`. Recent WAL changes are excluded. A missing or unreadable database is inconclusive.

### Hosts file

The script reads `/private/etc/hosts` and counts explicit entries for the exact hostname, ignoring comments. `HOSTS_V4` covers `0.0.0.0` and IPv4 loopback addresses. `HOSTS_V6` covers `::` and `::1`. `HOSTS_OTHER` covers another value, including a malformed address. These counts describe the file only. The script does not edit it or send DNS or HTTP requests.

## Privacy, blind spots and limits

The script reads selected cache keys, history records, network state and application logs locally. Reports omit raw URLs, query parameters, account identifiers, personal paths, cookie values, page titles and log text. Treat dates, counts, versions and browser names as sensitive. Share only the report with authorized recipients. Avoid forwarding source databases.

The check skips symbolic links. It does not inspect the Keychain, macOS privacy grants, unified logs, the full background task registry, mailboxes, project files, standalone Claude Code settings or VS Code extensions. It launches none of the inspected apps. The standalone script writes to disk only on a report request.

SQLite queries return aggregates in read-only, `immutable` mode. Recent changes in a write-ahead log (WAL) can be missing. The file set can change during the check. A successful run cannot rule out past activity.

| Warning codes | How to interpret them |
|---|---|
| `access`, `changing`, `symlink` | Inaccessible, changing or excluded paths. |
| `format`, `gzip`, `sqlite`, `wal` | Unrecognized data, compressed log errors, database or schema errors, or outstanding database journal changes. |
| `identity`, `version`, `process`, `hosts` | App metadata, the process list or the hosts file was unavailable. |
| `size`, `limit` | A read or traversal limit was reached. Some unsupported formats may yield no indicator. |

Read limits per item are 128 MiB per Claude log after decompression, 16 MiB for network state, 2 MiB for a startup plist or a single cache key or metadata read, and 1 MiB for a Native Messaging manifest or the hosts file. The script processes up to 400,000 matching entries per cache directory.

## References

- [Anthropic's description of the fraud-prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) and [Desktop network requirements](https://code.claude.com/docs/en/desktop)
- [Objective-See's independent analysis](https://objective-see.org/blog/blog_0x8B.html) and [independent marker documentation](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for)
- [Chromium Simple Cache entry format](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/simple/simple_entry_format.h) and [SQLite URI options](https://www.sqlite.org/uri.html)
- [Anthropic’s explanation of Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider)
- [Cache examples published by David Bellamy](https://github.com/DavidBellamy/claude-sift-beacon-evidence)
- [Background reporting by Axios](https://www.axios.com/2027/01/01/anthropics-data-tracking-scandal-claude)
- [Public report in the Codex repository](https://github.com/openai/codex/issues/71902)
- [Response from Thibault Sottiaux on 𝕏](https://x.com/thsottiaux/status/2138705110570336332)
- [Codex configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)
- [MCP metadata report and independent tests](https://github.com/openai/codex/issues/64587)
- [Public Codex metadata implementation](https://github.com/openai/codex/blob/main/codex-rs/core/src/turn_metadata.rs)

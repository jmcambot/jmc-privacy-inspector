# JMC Privacy Inspector · Technical reference

**Version 1.3.0** *for macOS* · [Overview](../README.md) · [User guide](guide.en.md) · [Fiche technique en français](technical.fr.md) · [Accueil en français](../README.fr.md) · [Guide en français](guide.fr.md)

JMC Privacy Inspector examines local records associated with Claude Desktop, including names related to Umber Finch. It reports web records for `s-cdn.anthropic.com` separately. It also notes explicit entries for that host in the local hosts file.

**A web record cannot establish that Claude Desktop ran or that Umber Finch was active.** The findings do not establish data collection or transmission. You can keep the app and leave settings unchanged. For updates, use the [official Claude Desktop download page](https://claude.ai/download) or your IT team’s distribution channel. If you need to preserve the current state for review, leave the original files in place before making any changes.

## Running the check

Review the plain-text script and verify its source before running it. The script is unsigned and has not been notarized. When distributing an archive, compare its checksum with a value obtained through a trusted, independent channel. Test on a representative Mac under your usual security policies. Do not bypass macOS protections.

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

For automation, use `--json` and check the exit status first. Version 1.3 uses the same top-level JSON fields and original French source labels in both languages. It reports 28 possible finding codes and 13 possible warning codes. Read `partial`, `warnings` and `coverage` before interpreting `findings`. Treat a missing counter as zero observations only within the sources checked.

| Field | Interpretation |
|---|---|
| `version`, `date` | Tool version and local date of the check. |
| `partial` | Integer `1` if any warning was recorded, otherwise `0`. Unsupported sources can escape detection even with `0`. |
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

The inspector checks file names in selected locations for Claude, Claude-3p and Claude Nest, including some migrated data. It does not read the contents of the Umber Finch files or inspect application code. It reads selected logs for specific text. A log contributes at most one count per indicator, regardless of repeated lines. File names and log text do not establish that the component ran, that it collected data or that a server received a report.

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

### Hosts file

The script reads `/private/etc/hosts` and counts explicit entries for the exact hostname, ignoring comments. `HOSTS_V4` covers `0.0.0.0` and IPv4 loopback addresses. `HOSTS_V6` covers `::` and `::1`. `HOSTS_OTHER` covers another value, including a malformed address. These counts describe the file only. The script does not edit it or send DNS or HTTP requests.

## Privacy, blind spots and limits

The script reads selected cache keys, history records, network state and application logs locally. Reports omit raw URLs, query parameters, account identifiers, personal paths, cookie values, page titles and log text. Treat dates, counts, versions and browser names as sensitive. Share only the report with authorized recipients. Avoid forwarding source databases.

The check skips symbolic links. It does not inspect the Keychain, macOS privacy grants, unified logs, the full background task registry, mailboxes, project files, standalone Claude Code settings or VS Code extensions. It launches none of the inspected apps. The optional report is the only file the tool creates.

SQLite queries return aggregates in read-only, `immutable` mode. Recent changes in a write-ahead log (WAL) can be missing. The file set can change during the check. A successful run cannot rule out past activity.

| Warning codes | How to interpret them |
|---|---|
| `access`, `changing`, `symlink` | Inaccessible, changing or excluded paths. |
| `format`, `gzip`, `sqlite`, `wal` | Unrecognized data, compressed log errors, database or schema errors, or outstanding database journal changes. |
| `identity`, `version`, `process`, `hosts` | App metadata, the process list or the hosts file was unavailable. |
| `size`, `limit` | A read or traversal limit was reached. Some unsupported formats may yield no indicator. |

Read limits per item are 128 MiB of log data after decompression, 16 MiB for network state, 2 MiB for a startup plist or a single cache key or metadata read, and 1 MiB for a Native Messaging manifest or the hosts file. The script processes up to 400,000 matching entries per cache directory.

## References

- [Anthropic's description of the fraud-prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) and [Desktop network requirements](https://code.claude.com/docs/en/desktop)
- [Objective-See's independent analysis](https://objective-see.org/blog/blog_0x8B.html) and [independent marker documentation](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for)
- [Chromium Simple Cache entry format](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/simple/simple_entry_format.h) and [SQLite URI options](https://www.sqlite.org/uri.html)

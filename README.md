# JMC Privacy Inspector

*for macOS*　 ·　 **English** · [Français](README.fr.md)　 |　 [Sample report](examples/report.en.txt) · [Source code](JMC-Privacy-Inspector.command) · [Technical reference](docs/technical.en.md)

![macOS · Perl 5 · English and French · 187 tests with synthetic data · No uploads · MIT](docs/status.en.svg)

**What traces of Claude and Codex remain on my Mac?** I wrote this tool to see what my Mac keeps after I update or remove an app.

**The check runs in read-only mode.** It contacts no servers, changes no settings and deletes nothing. You can read the results and quit without saving a report.

## New in 1.7.1

The stamp summarizes the findings. A separate amber **Partial scan** label indicates that some items could not be checked. Click it to see the limitations in section 12.

- 🟢 **All clear** · The scan covered the selected scope and found no warning signs.
- 🟢 **No issues detected** · The scan was partial. No warning signs were found in the items the inspector could check.
- 🟠 **Review needed** · An observation needs context or a permission warrants confirmation. A record alone does not establish a transfer.
- 🔴 **Problem** · Two entries in hosts conflict for the same domain and address family.
- ⚪ **Inconclusive** · Too little data was available to draw a conclusion.

Disabled checks are outside the selected scope.

The **s-cdn.anthropic.com** row jumps to section 4. It describes IPv4 and IPv6 redirections found in hosts. Absence of a rule is neutral. The inspector does not change networking, count connection attempts or infer data transfers from these entries.

The **I chose these permissions** checkbox is at the top of **Review permissions**, above the list of permissions. They remain visible in section 10. When they are the only reason for a warning, the stamp turns green. The Partial scan label remains visible when applicable. A change to recognized permissions requires a new confirmation.

The app remembers only a fingerprint of permission settings for your account on this Mac. Uncheck the box or choose **Forget permission confirmation** on the home screen. Agent permissions stay unchanged.

Click the logo to open **About** and see the version, build number, date and author.

**Enable all checks** selects all four optional checks and expands the advanced options. Adjust individual switches or choose **Deselect all**. Only **Run check** starts a scan of your Mac.

Joiners in recognized emoji such as 🏃‍♂️ no longer trigger a warning on their own in SKILL.md files. Other targeted invisible characters are still flagged.

Choose **How can I block this domain?** below the stamp or in section 4 to open an offline guide. It explains possible effects, manual steps, verification and how to undo the change. The guide never asks for administrator privileges or changes settings.

## Other available checks

- **Agent permissions** · Review selected user rules for Claude Code, Codex, Cursor CLI and Gemini CLI. Project folders stay closed.
- **SKILL.md files** · Check for invisible characters and instructions worth reviewing. You can also inspect one file before installation without executing it.
- **Comparison** · Save a JSON snapshot before an update. Select **Compare…** after your next check, or compare two saved snapshots from the home screen without a new scan.
- **Priorities** · The summary separates findings to review first from those needing context and explains how to interpret them. Local observations alone cannot establish a transfer.

## Mac app

**[Download the Mac app (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.1/jmc-privacy-inspector-1.7.1-macOS.zip)** · [SHA-256 checksum](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.1/jmc-privacy-inspector-1.7.1-macOS.zip.sha256)

For Intel and Apple silicon Macs running macOS 13 or later with system Perl. The 1.7.1 distribution app is signed by TellMePlus SA and notarized by Apple.

1. Unzip the file and open **JMC Privacy Inspector.app**. macOS may ask you to confirm the first launch. Leave security protections enabled.
2. Select **View sample** to explore a fictional report. Choose **Run check** when you want to examine your Mac. All four optional checks are off by default.
3. Read **Scope and limitations**. You can decline macOS access requests. Switch between English and French without scanning again. **Save…** offers a readable text report and a separate JSON snapshot for comparison. Keep both private. Nothing is saved automatically.

## What the inspector checks

- **MCP connections** · Which commands and addresses does Codex list for access to external tools? The report counts them by type, omitting names and addresses.
- **Claude and Cursor** · Selected Codex logs may record a search for settings to import. The report distinguishes zero counts from positive ones.
- **Git metadata and hardware identifiers** · The script looks for field names. It leaves your Git repositories unopened and never asks your Mac for its serial number.

The checks for Claude Desktop, Umber Finch, Glistening Summit, Sift web cache entries and Codex telemetry settings remain available.

## Reading the results

The [fictional report](examples/report.en.txt) shows all four optional checks. Counts may overlap.

| Observation | What it tells you |
| --- | --- |
| A local MCP command | The command itself may contact a remote service. |
| Successful discovery step | The log records a search. Whether an import took place remains unknown. |
| Git and MCP fields on one line | Logs can quote commands. The line alone cannot confirm a transfer. |
| A serial number term in an application | It may come from a component shared across operating systems. |
| Possible title field in a Sift URL | This could be a generic label. The value stays hidden. |

## Source code and Terminal

**[Download the 1.7.1 source code (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.1/jmc-privacy-inspector-1.7.1.zip)** · [SHA-256 checksum](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.1/jmc-privacy-inspector-1.7.1.zip.sha256)

The source archive includes the [native app and build instructions](native/README.md). To use the standalone script in Terminal, follow these steps.

1. Unzip the download and open **jmc-privacy-inspector-1.7.1**. The [plain-text script](JMC-Privacy-Inspector.command) is unsigned and has not been notarized. On a work Mac, follow your IT team’s guidance.
2. Double-click **JMC-Privacy-Inspector.command**. If macOS prevents it from opening, keep the protections enabled and have the file checked. You can decline requests for access to protected data.
3. Read the results in Terminal, especially **Scope and limitations**. You can leave browsers open. Reading large caches may take a few minutes.

| In the Terminal menu | What happens |
| --- | --- |
| **Return** | Quit without saving. This is the default. |
| **R** then **Return** | Save a text report in your home folder. In Finder, press **⇧⌘H** to find it. |
| **G** then **Return** | Read one of five short guides. No menu choice performs a cleanup. |

The [optional guide](docs/guide.en.md) explains what manual changes would involve. You can leave everything as it is.

### Terminal options

The script uses the Perl interpreter included with macOS (`/usr/bin/perl`) and [system utilities](docs/technical.en.md). No administrator privileges are required. From the extracted folder, choose one command.

```sh
./JMC-Privacy-Inspector.command --help
./JMC-Privacy-Inspector.command --lang en --text
./JMC-Privacy-Inspector.command --lang fr --texte
./JMC-Privacy-Inspector.command --json
```

Language selection is automatic unless you specify `--lang`. JSON keys are the same in both languages. Use **R**, `--report` or `--rapport` to save a text report. The `--snapshot` mode prints comparison data to standard output.

### Four optional checks

Double-clicking leaves all four off. They can add time to the check.

- `--agents` checks selected user-level permission declarations.
- `--skills` reads SKILL.md files in supported user skill folders.
- `--resources` looks for terms in selected Claude Desktop, ChatGPT and Codex files without running them.
- `--log-db` adds counts from the local Codex log database. Conversation archives remain excluded.

To include all four without saving, use the first command. The other commands check a single file or compare two existing JMC 1.7 snapshots.

```sh
./JMC-Privacy-Inspector.command --lang en --text --resources --log-db --agents --skills
./JMC-Privacy-Inspector.command --lang en --skill-file ./SKILL.md
./JMC-Privacy-Inspector.command --lang en --compare before.json after.json
```

## Your data

Counts, dates, browsers and software versions can reveal usage patterns. **Keep real reports private.** The report excludes full URLs, personal paths, cookie values, page titles and log excerpts. Please use the [synthetic data](examples/synthetic.json) for public discussions. [Privacy and security](SECURITY.md)

## Background and sources

Anthropic described [its fraud prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) and, separately, [data shared with Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider). [OpenAI’s documentation](https://learn.chatgpt.com/docs/config-file/config-reference) explains Codex settings. The [technical reference](docs/technical.en.md) lists indicators, limitations and sources for each check.

[Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md) · [MIT license](LICENSE)

---

**Jean-Michel Cambot** · Inventor of the original Business Objects software

An independent personal project, unaffiliated with and not endorsed by Apple, Anthropic or OpenAI.

Mac and macOS are trademarks of Apple Inc., registered in the U.S. and other countries and regions.

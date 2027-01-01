# JMC Privacy Inspector

*for macOS*　 ·　 **English** · [Français](README.fr.md)　 |　 [Sample report](examples/report.en.txt) · [Source code](JMC-Privacy-Inspector.command) · [Technical reference](docs/technical.en.md)

![macOS · Perl 5 · English and French · 96 tests with synthetic data · No uploads · MIT](docs/status.en.svg)

**What traces of Claude and Codex remain on my Mac?** I wrote this tool to see what my Mac keeps after I update or remove an app.

**The check runs in read-only mode.** It contacts no servers, changes no settings and deletes nothing. You can read the results in Terminal and quit without saving them.

## What version 1.4.0 checks

- **Claude Desktop** · App versions, file names associated with Umber Finch and mentions of Glistening Summit in selected logs.
- **Sift and web records** · References to `s-cdn.anthropic.com` and, in supported caches, a field that may contain a title. The report omits its value.
- **ChatGPT and Codex** · Two Git diff markers in Codex logs, checkpoint folders and local telemetry settings. The check leaves your projects and conversations unopened.

A local record cannot tell you what a server received or retained.

## Reading the results

The [fictional report](examples/report.en.txt) illustrates the extended check. Each observation answers a different question.

| Observation | What it tells you |
| --- | --- |
| A file named `umber-finch.json` | The name alone cannot show whether a program ran. |
| A `t` field in a cached image URL | This field can hold a title or a generic label. |
| A mention of `turn_diff_analytics` | A log contains this text. It cannot confirm a transfer. |
| `analytics.enabled` set to off | This is a local declaration. The active setting remains unknown. |

## Run the check

**[Download version 1.4.0 (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.4.0/jmc-privacy-inspector-1.4.0.zip)** · [SHA-256 checksum](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.4.0/jmc-privacy-inspector-1.4.0.zip.sha256)

1. Unzip the download and open **jmc-privacy-inspector-1.4.0**. The [plain-text script](JMC-Privacy-Inspector.command) is unsigned and has not been notarized. On a work Mac, follow your IT team’s guidance.
2. Double-click **JMC-Privacy-Inspector.command**. If macOS prevents it from opening, keep the protections enabled and have the file checked. You can decline requests for access to protected data.
3. Read the results in Terminal, especially **Scope and limitations**. You can leave browsers open. Reading large caches may take a few minutes.

| At the menu | What happens |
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

Language selection is automatic unless you specify `--lang`. JSON keys are the same in both languages. Only **R**, `--report` or `--rapport` creates a report.

**Optional check** · In Terminal, add `--resources` to look for notice wording and a Glistening Summit marker in two Claude Desktop resources. The script never runs them. A match cannot establish the author’s intent or any effect on an assistant.

## Your data

Counts, dates, browsers and software versions can reveal usage patterns. **Keep real reports private.** The report excludes full URLs, personal paths, cookie values, page titles and log excerpts. Please use the [synthetic data](examples/synthetic.json) for public discussions. [Privacy and security](SECURITY.md)

## Background and sources

Anthropic described [its fraud prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) and, separately, [data shared with Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider). [OpenAI’s documentation](https://learn.chatgpt.com/docs/config-file/config-reference) explains Codex settings. The [technical reference](docs/technical.en.md) lists indicators, limitations and sources for each check.

[Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md) · [MIT license](LICENSE)

---

**Jean-Michel Cambot** · Inventor of the original Business Objects software

An independent personal project, unaffiliated with and not endorsed by Apple, Anthropic or OpenAI.

Mac and macOS are trademarks of Apple Inc., registered in the U.S. and other countries and regions.

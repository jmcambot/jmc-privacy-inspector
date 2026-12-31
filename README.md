# JMC Privacy Inspector

*for macOS*　 ·　 **English** · [Français](README.fr.md)　 |　 [Sample report](examples/report.en.txt) · [Source code](JMC-Privacy-Inspector.command) · [Technical reference](docs/technical.en.md)

![macOS · Perl 5 · English and French · 76 tests with synthetic data · No uploads · MIT](docs/status.en.svg)

**What stays on my Mac after I update or remove an app?** I wanted to find out after reading [Anthropic’s announcement about removing a fraud prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude). I wrote this small tool so anyone could check their own Mac in private.

**The check runs locally in read-only mode.** It contacts no servers, changes no settings and deletes nothing. You can read the results in Terminal and quit without saving them.

## What version 1.3.0 checks

- **Application records.** The script reports the version of Claude Desktop when available and looks for file names and log entries associated with Umber Finch. It does not read the app’s code.
- **Browser records.** Separately, it looks for references to `s-cdn.anthropic.com` in selected browser histories and caches. It also checks the local `hosts` file for an entry matching that name.

These checks have a specific scope. A browser record alone cannot tell you whether Umber Finch ran on this Mac.

## Reading the results

Here are three observations from a [fictional report](examples/report.en.txt). You can read it before running the script.

| Observation | What it tells you |
| --- | --- |
| A file named `umber-finch.json` | The name alone cannot show that the test ran or collected data. The script does not read this file. |
| A cached 1 × 1 pixel GIF | A browser stored a response from this host. The image dimensions do not reveal its purpose. |
| Safari data unavailable | The check is incomplete. The report cannot tell you what those records contain. |

The report cannot establish whether any documents were sent. An empty result cannot rule out past activity. [Indicator definitions and limitations](docs/technical.en.md)

## Run the check

**[Download version 1.3.0 (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.3.0/jmc-privacy-inspector-1.3.0.zip)** · [SHA-256 checksum](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.3.0/jmc-privacy-inspector-1.3.0.zip.sha256)

1. Unzip the download and open **jmc-privacy-inspector-1.3.0**. The [plain-text script](JMC-Privacy-Inspector.command) is unsigned and has not been notarized. On a work Mac, follow your IT team’s guidance.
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

## Your data

Counts, dates, browsers and software versions can reveal usage patterns. **Keep real reports private.** The report excludes full URLs, personal paths, cookie values, page titles and log excerpts. Please use the [synthetic data](examples/synthetic.json) for public discussions. [Privacy and security](SECURITY.md)

## Background and sources

[Anthropic says](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) the test ran for a subset of Claude Desktop users from December 15 to 27, 2026, and was then disabled for everyone. The company says it collected some device information without reading conversations, documents or what people typed. Its announcement explains how to update the app to remove the inactive code.

The file names come from independent research by [Patrick Wardle](https://objective-see.org/blog/blog_0x8B.html) and [LayoutXML](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for). The [Desktop network documentation](https://code.claude.com/docs/en/desktop) lists the web host. The tool makes no assumption that the two sets of observations are related.

[Contributing](CONTRIBUTING.md) · [Release notes](CHANGELOG.md) · [MIT license](LICENSE)

---

**Jean-Michel Cambot** · Inventor of the original Business Objects software

An independent personal project, unaffiliated with and not endorsed by Apple or Anthropic.

Mac and macOS are trademarks of Apple Inc., registered in the U.S. and other countries and regions.

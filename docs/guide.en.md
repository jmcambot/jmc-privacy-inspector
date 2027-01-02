# JMC Privacy Inspector · Optional guide

**Version 1.7.1** *for macOS* · [Overview](../README.md) · [Technical reference](technical.en.md) · [Guide en français](guide.fr.md)

## Reading the stamp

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

## Before and after an update

1. Pick your checks on the home screen. All four switches start off. The two older options are under **Resources and advanced logs**.
2. Run the check and review **Scope and limitations**. Under **Save…**, choose **JSON snapshot for comparison…**. Pick a new name in a private, unsynced folder. The text report is for reading.
3. After the update, run the same checks under the same account. Select **Compare…** and choose your earlier snapshot. If both files are already saved, choose **Compare two JSON snapshots…** from the home screen, selecting the earlier file first.
4. Review the sources read before interpreting higher or lower counts. Access restrictions or cleared caches can change results. Equal counts can describe different items. If the options differ, the tool skips the comparison.

Only JMC 1.7 snapshots are supported. Earlier text reports and the detailed `--json` output cannot be compared. There is no automatic history. Saving a comparison creates a text report and leaves both snapshots intact.

## Reviewing instructions and access

Use **Check one SKILL.md…** to select a local file without scanning the Mac. The optional scan covers the folders listed in the technical reference. It never follows instructions. Findings are grouped by family without filenames or excerpts. To narrow down a concern, inspect one file at a time.

Review the original text in an editor that reveals invisible characters. Emoji, quotes and security examples can match. For agents, check whether you intended to grant the reported access. A declared permission does not establish use. No control changes agent permissions.

## Terminal menu guide

In the Mac app, **View sample** displays fictional data. After a check, review **Scope and limitations** to see which sources could be read. Declining access can leave you with a partial result. Menu **G** belongs to the Terminal edition.

**You can keep Claude Desktop and leave your settings unchanged.** This guide explains the five topics in menu **G**. Each topic is optional. Reading it makes no changes. The inspector does not install updates, clear data or remove applications.

If you need to preserve the current state of the Mac for review, leave the app, logs, caches and files in place. Keep your report private. Consult your IT team before changing a managed Mac.

## 1. Keep Claude Desktop and check its version

**Glistening Summit.** A log entry can remain after an update. To look for a marker and notice wording in two Claude Desktop resources as well, add `--resources` in Terminal. The option also checks selected ChatGPT and Codex files and can take longer. It cannot establish whether the text influenced an assistant.

**For updates, use the [official Claude Desktop download page](https://claude.ai/download)** or the version provided by your IT team. If the app is already open, you can check **Claude → About Claude**. The report may also list versions from cached updates or copies whose identity could not be verified.

Before an update, save your work and back up your projects and local connector settings (MCP). An update may close the app or change how features work. Returning to an earlier version may be difficult. Afterward, check the features and connectors you use.

In December 2026, [Anthropic announced the end of a fraud-prevention test](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude) and identified the following releases for removal of the test code.

| Channel | Release listed in the announcement |
| --- | --- |
| stable | 20.3155.2 |
| latest | 20.9373.0 |
| staggered | 19.39161.8 |

These are historical reference points. Compare versions within the same channel. A version number or a local file name does not establish that the test ran on this Mac.

## 2. Browser data

You can retain the history, site data and cache. If you are considering clearing any of them, weigh each choice separately. Some changes may be irreversible.

| Data | What clearing it could affect |
| --- | --- |
| Cookies and site data | You could be signed out or lose preferences and local drafts. Signing back in may not restore them. Safari changes can also affect other apps. |
| History | Selected visits may disappear from your account and other synced devices, including those using iCloud. |
| Cache | Clearing the cache can affect every site in the profile and trigger new downloads. Some browsers group cached files with site data. |

Check the active profile and sync settings. Save drafts. The browser may list site data separately from its history and cache. A record for `claude.ai` and one for `s-cdn.anthropic.com` have different meanings. [Section 4](#4-understanding-web-records) explains how to read them.

**Cancel** if the browser groups entries under `anthropic.com` or includes other sites, passwords or form data you want to keep. Avoid “Remove All” and time-based clearing if you only want to affect a single host.

If you choose to remove specific entries, review the selection before confirming. Menu names vary by version.

- **[Chrome and Chromium browsers](https://support.google.com/chrome/answer/95647?hl=en)** — Under **Settings → Privacy and security → Third-party cookies**, open **See all site data and permissions**. Remove only the intended entry. For visits, search **History** and verify the host in each selected address.
- **[Safari](https://support.apple.com/guide/safari/manage-cookies-sfri11471/mac)** — Open **Safari → Settings → Privacy → Manage Website Data**. Check the selected site before clicking **Remove**. For visits, search **History → Show All History** and limit removal to the selected rows. [Check how iCloud syncs history](https://support.apple.com/guide/safari/sfri47acf5d6/mac).
- **[Firefox](https://support.mozilla.org/en-US/kb/clear-cookies-and-site-data-firefox)** — Under **Settings → Privacy & Security**, find the controls for managing data by site. Check your selection before saving changes. For visits, select individual entries under **History → Show All History**.

If you accept that clearing the cache in Chrome or Firefox may affect multiple sites, open the dialog for deleting browsing data and select only cached files. Cancel if you are unsure what else will be affected.

## 3. Permissions, login items and extensions

**MCP and extensions.** MCP lets an assistant use tools. The check reads declarations in the main Codex file. A command may start a local program that uses the network. A loopback address refers to this Mac. Other addresses may point to internal services. No server is queried. An enabled plugin may provide its own tools. The script leaves plugin code unopened.

**Interpreting records.** A search for settings available to import from Claude or Cursor can finish without copying data. A positive counter may merit a private review. Keep logs out of public discussions. Git, MCP and hardware field names may appear in quoted text or a component shared across platforms.

**Two optional reads.** In Terminal, add `--resources` for selected application files or `--log-db` for counts from the Codex log database. The two options work together. You can also omit both and leave your applications open.

**ChatGPT and Codex.** An unspecified setting means the script found no recognized declaration in the local file. The check cannot verify effective settings. It counts checkpoint folders without opening their contents. No restart or settings change is required. Keep your configuration and logs private.

**Before making changes**, consider which features depend on each setting. Revoking a permission can interrupt screen sharing, microphone use or file access. Turning off automatic startup may mean you need to open Claude manually. Disabling an extension interrupts its integration. Removing it can also erase its settings.

You can review these settings manually without changing anything. The inspector does not read macOS privacy permissions or determine whether a browser extension is enabled.

- [System Settings → Privacy & Security](https://support.apple.com/guide/mac-help/mchl211c911f/mac) — Check Accessibility, Input Monitoring, Screen Recording, Microphone, Files & Folders, Automation and Full Disk Access.
- [System Settings → General → Login Items & Extensions](https://support.apple.com/guide/mac-help/mtusr003/mac) — Review items that open at login and apps allowed to run in the background.
- **Browser extensions** — Check whether the extension is enabled. A browser connection file (`NativeMessagingHosts`) can remain after an app is gone.

If you decide to change a setting, record its original value. Change one item you recognize, check the feature and restore the previous setting if needed. Leave managed settings and VS Code extensions intact. Ask for help identifying unfamiliar agents or browser connection files.

## 4. Understanding web records

**Titles and Sift.** The report distinguishes the label “Claude” from other possible values in some cached image URLs. Values are omitted. Avoid sharing the original addresses, even in screenshots.

[Anthropic’s network documentation](https://code.claude.com/docs/en/desktop) lists `s-cdn.anthropic.com` among the hosts used by Claude Desktop. Its name alone does not identify which app loaded a resource or why. A browser can store records while displaying a web page.

| Report item | What it tells you |
| --- | --- |
| History entry for `claude.ai` | A page address was stored. This alone does not establish a request to `s-cdn.anthropic.com`. |
| Mention or network property for `s-cdn.anthropic.com` | A local file refers to the host. The record may contain no individual request. |
| Cache key for that host | A stored resource address names the host. Only some cache formats also provide readable response metadata. |
| Cached HTTP 2xx response | The inspector recognized a successful status in a Chromium cache entry. For a GIF it can also recognize dimensions of 1 × 1 pixel. The dimensions do not reveal the purpose of the resource. |

These observations can overlap. A single cache entry may appear in several counts. The displayed dates describe changes to cache files and may differ from the date of the original request. A hosts file entry describes local configuration only. The inspector leaves it unchanged and performs no network test.

**Web records and Umber Finch markers are separate.** For Umber Finch, the inspector checks selected file names and a phrase in local app logs. These observations cannot establish activation, collection or transmission. An empty result cannot rule out past activity.

### How can I block this domain?

Blocking is optional. The button below the stamp or in section 4 opens an information sheet only. The app runs no blocking commands. A redirection in `/etc/hosts` affects everyone on this Mac. Some Claude resources may stop loading. Only the exact name shown is targeted.

1. Check section 4 of an actual scan. If a rule already exists, the check was incomplete or your Mac is managed, consult your IT team. If you are unsure how to edit and restore this system file, leave it unchanged.
2. If you administer this Mac and choose to proceed, back up `/etc/hosts` to a private location first. In Finder, press **⇧⌘G** and enter `/etc`. Open `hosts` with a plain text editor authorized to edit the file. If the editor offers to create a copy, stop.
3. Append only the following two lines. Keep all other entries intact and save under the original name without an extension. These are file entries. Do not run them as commands.

```text
0.0.0.0  s-cdn.anthropic.com
::       s-cdn.anthropic.com
```

**Check and undo** — Run the check again and confirm that section 4 shows both IPv4 and IPv6 redirections. To undo, remove only the two lines you added, save and repeat the check to confirm they are gone. Caches, existing connections and apps that handle DNS themselves can limit the effect of this rule. The inspector does not track connection attempts. See the macOS manual page `man 5 hosts` for the file format.

## 5. If you have already decided to stop using Claude Desktop

**No diagnostic result alone calls for uninstalling the app.** If you are unsure, leave the app and its data in place. Section 1 explains how to check the installed version.

### A. Application

**Possible consequences.** Everyone using this copy will lose access to it. Connectors may stop working. Quitting may discard unsaved work. Your online account, subscription and remote data are separate. Local data may remain. Restoring access may require reinstalling the app and restoring settings.

If you have already decided to remove the app, check who uses it, identify any connectors and verify your backups of projects and settings. Ask IT to handle managed installations. If the app is already absent, there is no need to reinstall it.

For a personal installation, quit Claude with **⌘Q** after backing up. Confirm that you have the right `Claude.app` in `/Applications` or `~/Applications`. If an uninstaller is provided, review its options. Cancel if it would also delete data you have not chosen to remove. If there is no uninstaller, move only the app to the Trash without emptying it. [Apple’s instructions](https://support.apple.com/en-us/102610)

**You can stop here.** Removing an app and deleting its local data are separate decisions.

### B. Local data, a separate decision

**You could permanently lose projects, sessions, settings and connector access.** Keep configuration files such as `claude_desktop_config.json` private. Preserve logs and `umber-finch*.json` files for possible review. Local changes cannot erase information already received by a remote service.

If you have separately decided to review local data and verified your backup, use these locations for reference only. In Finder, **⇧⌘G** opens Go to Folder. The `~` symbol stands for your home folder.

```text
~/Library/Application Support/Claude
~/Library/Preferences/com.anthropic.claudefordesktop.plist
~/Library/Caches/com.anthropic.claudefordesktop
~/Library/Caches/com.anthropic.claudefordesktop.ShipIt
~/Library/Caches/Claude
~/Library/HTTPStorages/com.anthropic.claudefordesktop
~/Library/HTTPStorages/com.anthropic.claudefordesktop.binarycookies
~/Library/WebKit/com.anthropic.claudefordesktop
~/Library/Saved Application State/com.anthropic.claudefordesktop.savedState
```

Confirm the origin and contents of each item. Preserve shared projects, MCP settings, API access, Claude Code (`~/.claude`), VS Code and its extensions. Never move the entire `Application Support/Claude` folder or any parent folder.

For individually selected items, prefer a reversible move to approved encrypted storage. Record each original path so you can restore the item with the app closed. You can then compare reports from before and after the change. A preserved log may still produce a finding.

## Further reading

Independent analyses by [Objective-See](https://objective-see.org/blog/blog_0x8B.html) and [LayoutXML](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for) describe observations from specific versions. The [technical reference](technical.en.md) lists the checks and their limits.

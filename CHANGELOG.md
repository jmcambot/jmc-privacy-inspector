# JMC Privacy Inspector

[English overview](README.md) · [Présentation en français](README.fr.md)

## 1.7.1

### Français

Le tampon résume les résultats du diagnostic. La mention orange **Contrôle partiel** indique séparément que certains éléments n’ont pas pu être vérifiés. Cliquez dessus pour consulter les limites en rubrique 12.

- 🟢 **Tout va bien** · Le diagnostic a couvert le périmètre choisi et aucun signal ne demande vérification.
- 🟢 **Aucun problème détecté** · Le contrôle est partiel. Aucun signal ne demande vérification dans les éléments accessibles.
- 🟠 **À vérifier** · Une observation demande du contexte ou une autorisation mérite confirmation. Une trace ne prouve aucun envoi.
- 🔴 **Problème** · Deux règles du fichier hosts se contredisent pour le même domaine et la même famille d’adresses.
- ⚪ **Non concluant** · Trop peu de données ont pu être lues pour tirer une conclusion.

Les contrôles désactivés restent hors du périmètre choisi.

La ligne **s-cdn.anthropic.com** mène à la rubrique 4. Elle indique les redirections IPv4 et IPv6 trouvées dans hosts. L’absence de règle reste neutre. L’outil ne modifie pas le réseau, ne compte pas les tentatives de connexion et ne déduit aucun transfert de données de ces règles.

La case **Je confirme avoir choisi ces droits** se trouve en haut du cadre **Droits à confirmer**, au-dessus de la liste des autorisations. Les droits restent visibles en rubrique 10. Quand ils sont le seul motif d’alerte, le tampon passe au vert. La mention « Contrôle partiel » reste visible si nécessaire. Une modification des droits reconnus demande une nouvelle confirmation.

L’application mémorise uniquement une empreinte de la configuration des droits pour votre compte sur ce Mac. Décochez la case ou choisissez **Oublier la confirmation des droits** à l’accueil. Les autorisations des agents restent inchangées.

Cliquez sur le logo pour ouvrir **À propos** et consulter la version, le numéro de compilation, la date et l’auteur.

**Activer tous les tests** coche les quatre contrôles facultatifs et affiche les options avancées. Vous pouvez ajuster votre sélection ou choisir **Tout décocher**. Seul **Lancer le diagnostic** démarre l’analyse du Mac.

Les jointures des emojis reconnus, comme 🏃‍♂️, ne déclenchent plus à elles seules une alerte dans les fichiers SKILL.md. Les autres caractères invisibles ciblés restent signalés.

Le bouton **Comment bloquer ce domaine ?** est accessible sous le tampon et dans la rubrique 4. Il ouvre une fiche hors ligne. Elle explique les effets possibles, les étapes manuelles, la vérification et le retour en arrière. Cette fiche ne demande aucun droit administrateur et ne modifie aucun réglage.

Pour installer l’application universelle, choisissez **jmc-privacy-inspector-1.7.1-macOS.zip**. Elle est signée par TellMePlus SA et notarisée par Apple. Elle nécessite macOS 13 ou ultérieur avec le Perl du système.

**jmc-privacy-inspector-1.7.1.zip** contient le script autonome non signé, les sources Swift, les 187 tests et la documentation sous licence MIT. Chaque ZIP dispose de sa propre empreinte SHA-256.

### English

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

Choose **jmc-privacy-inspector-1.7.1-macOS.zip** to install the universal app signed by TellMePlus SA and notarized by Apple. It requires macOS 13 or later with system Perl.

**jmc-privacy-inspector-1.7.1.zip** includes the unsigned standalone script, Swift sources, 187 tests and documentation under the MIT license. Each ZIP has its own SHA-256 checksum.

## 1.7.0

### Français

La version 1.7.0 aide à relire les autorisations et les instructions locales des assistants IA. Elle fonctionne en français et en anglais, sans nettoyage automatique ni envoi de résultats.

- **Autorisations des agents** · Vérifiez certaines règles déclarées pour Claude Code, Codex, Cursor CLI et Gemini CLI. Les droits effectifs peuvent varier selon le projet et les politiques appliquées.
- **SKILL.md** · Examinez un fichier avant installation ou activez le contrôle des dossiers de compétences de la session. Le diagnostic repère certains caractères invisibles et formulations à vérifier sans suivre les instructions.
- **Comparaison** · Enregistrez volontairement un relevé JSON 1.7 et comparez-le au diagnostic suivant. Vous pouvez aussi comparer deux relevés sans lancer de diagnostic. Les options doivent correspondre.
- **Priorités** · La synthèse classe les observations et explique les limites de lecture. Un indicateur seul ne démontre ni exécution ni transfert.

Choisissez **jmc-privacy-inspector-1.7.0-macOS.zip** pour l’application universelle, signée par TellMePlus SA et notarisée par Apple. Elle nécessite macOS 13 ou ultérieur avec le Perl du système. Les quatre options sont désactivées au départ. Le rapport texte et le relevé de comparaison sont distincts et doivent rester privés.

**jmc-privacy-inspector-1.7.0.zip** contient le script autonome en texte clair, les sources Swift, les 160 tests et la documentation sous licence MIT. Seule l’application de distribution bénéficie de la signature et de la notarisation. Chaque archive possède sa propre empreinte SHA-256.

### English

Version 1.7.0 helps you review local AI agent permissions and instructions in English or French. It never cleans up files or sends your results.

- **Agent permissions** · Check selected user declarations for Claude Code, Codex, Cursor CLI and Gemini CLI. Effective permissions may vary with project rules and managed policies.
- **SKILL.md** · Review one file before installation or opt into the check of supported user skill folders. It flags selected invisible characters and wording worth reviewing without following any instructions.
- **Comparison** · Explicitly save a 1.7 JSON snapshot for the next check, or compare two saved snapshots without scanning. The options must match.
- **Priorities** · The summary groups observations and explains coverage limits. A signal alone does not establish execution or transmission.

Choose **jmc-privacy-inspector-1.7.0-macOS.zip** for the universal Mac application signed by TellMePlus SA and notarized by Apple. It requires macOS 13 or later with system Perl. All four optional checks start off. Text reports and comparison snapshots are separate and should stay private.

**jmc-privacy-inspector-1.7.0.zip** includes the standalone plain-text script, Swift sources, 160 tests and documentation under the MIT license. Signing and notarization cover only the distributed app. Both ZIPs have individual SHA-256 checksums.

## 1.6.0

### Français

La version 1.6.0 permet de lancer le diagnostic sans ouvrir Terminal. Téléchargez **jmc-privacy-inspector-1.6.0-macOS.zip**, décompressez-le et ouvrez **JMC Privacy Inspector.app**. L’application universelle, signée par TellMePlus SA et notarisée par Apple, nécessite macOS 13 ou ultérieur avec le Perl du système.

- Explorez un exemple fictif avant de lancer le diagnostic. Les deux contrôles facultatifs sont désactivés au départ.
- Passez du français à l’anglais sans relancer le diagnostic. Consultez les limites du contrôle avant de tirer des conclusions.
- Le diagnostic fonctionne en lecture seule et ne transmet aucune donnée. Vous choisissez si vous souhaitez enregistrer un rapport privé.

Le ZIP **jmc-privacy-inspector-1.6.0.zip** contient le script autonome en texte clair, les sources Swift, les tests et la documentation sous licence MIT. Seule l’application de distribution bénéficie de la signature et de la notarisation. Chaque archive possède sa propre empreinte SHA-256.

### English

Version 1.6.0 lets you run the check without opening Terminal. Download **jmc-privacy-inspector-1.6.0-macOS.zip**, unzip it and open **JMC Privacy Inspector.app**. The universal app is signed by TellMePlus SA and notarized by Apple. It requires macOS 13 or later with system Perl.

- Explore a fictional report before running a check. Both optional checks start off.
- Switch between English and French without running a second check. Review the scope and limitations before drawing conclusions.
- The check is read-only and sends no data. You choose whether to save a private report.

**jmc-privacy-inspector-1.6.0.zip** contains the standalone plain-text script, Swift sources, tests and documentation under the MIT license. The signature and notarization cover only the distributed app. Each archive has its own SHA-256 checksum.

## 1.5.0

### Français

*Pour macOS · Jean-Michel Cambot*

Quelles intégrations sont déclarées sur mon Mac ? Que peut-on déduire d’une ligne de journal ? La version 1.5.0 aide à répondre à ces questions sans contacter les services concernés.

- **MCP** · Le rapport distingue les commandes locales, les adresses de bouclage, les autres adresses HTTP ou HTTPS et les entrées désactivées. Les noms et les adresses restent privés.
- **Journaux Codex** · Le diagnostic repère des mentions de détection liées à Claude et Cursor, des champs de métadonnées Git et certains termes relatifs aux appareils. Une détection ne prouve pas une importation.
- **Contrôles facultatifs** · `--ressources` étend la recherche de texte aux fichiers de ChatGPT et de Codex en plus de Claude Desktop. `--base-journaux` ajoute des comptages ciblés dans la base de journaux de Codex. Ces deux options sont indépendantes.

Les contrôles de la version 1.4 restent disponibles. Le diagnostic s’effectue localement, en lecture seule et sans envoi de données. Le script ne demande aucun identifiant matériel au Mac. L’enregistrement du rapport est facultatif. Aucune option ne déclenche de nettoyage.

Le JSON gagne 35 codes de constat, de nouveaux compteurs de couverture et un avertissement pour les configurations difficiles à interpréter. Le script en texte clair est distribué sans signature ni notarisation.

### English

*For macOS · Jean-Michel Cambot*

Which integrations are configured on my Mac? What can a log entry tell me? Version 1.5.0 helps answer these questions without contacting the services involved.

- **MCP** · The report distinguishes local commands, loopback addresses, other HTTP or HTTPS addresses and disabled entries. Names and addresses stay private.
- **Codex logs** · The check identifies references to discovery steps involving Claude and Cursor, Git metadata fields and selected device terms. A discovery step alone cannot establish that an import took place.
- **Optional checks** · `--resources` extends the text search to selected ChatGPT and Codex files alongside Claude Desktop. `--log-db` adds targeted counts from the Codex log database. Choose either, both or neither.

The 1.4 checks remain available. The read-only check runs locally and sends no data. The script never asks your Mac for hardware identifiers. Saving a report is optional. No option runs a cleanup.

JSON adds 35 finding codes, coverage counters and a warning for hard-to-interpret configurations. The plain-text script is unsigned and has not been notarized.

## 1.4.0

### Français

*Pour macOS · Jean-Michel Cambot*

Cette version aide à lire quelques traces locales de Claude Desktop et de Codex sur son Mac. Le diagnostic reste en lecture seule, sans envoi de données. Le double-clic ne lance aucun nettoyage. Seul un choix explicite crée un rapport.

- **Claude Desktop** · Le contrôle des noms liés à Umber Finch est conservé. Le rapport distingue les mentions de Glistening Summit dans les journaux de celles relevées dans les ressources de l’application.
- **Caches web** · Le rapport distingue certaines adresses compatibles avec Sift, un libellé générique et un champ pouvant contenir un titre. Il masque les valeurs.
- **ChatGPT et Codex** · Le rapport compte certains journaux et dossiers de points de contrôle de Codex. Il résume quatre réglages déclarés dans le fichier local sans consulter vos projets ni vos archives de conversations.

L’option `--ressources` ajoute une recherche de texte dans deux ressources de Claude Desktop, sans les exécuter. Une correspondance ne permet de déduire ni une intention ni un effet sur un assistant. Le diagnostic ne confirme aucun transfert ni correctif côté serveur.

Le JSON gagne 11 indicateurs, des compteurs de couverture, un avertissement `config` et le champ facultatif `preferences`. Le script en texte clair est distribué sans signature ni notarisation.

### English

*For macOS · Jean-Michel Cambot*

This version helps you interpret selected local records from Claude Desktop and Codex on your Mac. The check remains read-only and sends no data. Double-clicking runs no cleanup. Saving a report requires an explicit choice.

- **Claude Desktop** · The check retains Umber Finch file names and distinguishes mentions of Glistening Summit in logs from matches in app resources.
- **Web caches** · The report distinguishes selected URLs matching Sift paths, a generic label and a field that may contain a title. Values are omitted.
- **ChatGPT and Codex** · The report counts selected Codex logs and checkpoint folders. It summarizes four locally declared settings without inspecting your projects or conversation archives.

The optional `--resources` flag adds a text search in two Claude Desktop resources without executing them. A match cannot establish intent or an effect on an assistant. The check cannot confirm a transfer or a server-side fix.

JSON adds 11 indicators, coverage counters, a `config` warning and the optional `preferences` field. The plain-text script is unsigned and has not been notarized.

## 1.3.0

### English

*For macOS*

This release focuses on what you can observe directly on your own Mac.

- Inspect selected application records and browser data separately. The report describes each finding and explains where the check was incomplete.
- Identify installed versions and known file names without opening application archives or examining program code. An item stored only inside an archive will not be detected.
- Read a short guide to browser records from the optional menu. It explains what a cache entry can tell you. The tool leaves network settings alone.
- View a fictional example in English or French before running the script. Saving a real report is optional.

For anyone who tested an earlier build, the launcher is now `JMC-Privacy-Inspector.command`. Saved reports use the same name followed by the date and time. The JSON output no longer includes an application archive check.

### Français

*Pour macOS*

Cette version s’intéresse à ce que chacun peut observer directement sur son Mac.

- Les données de l’application et celles des navigateurs sont examinées séparément. Le rapport décrit les observations et précise les limites de lecture.
- Le diagnostic relève des versions et des noms de fichiers connus sans ouvrir les archives de l’application ni examiner son code. Un élément présent uniquement dans une archive ne sera donc pas détecté.
- Dans le guide facultatif, une fiche explique comment interpréter une entrée de cache. Le script laisse les réglages réseau intacts.
- Un exemple fictif en français et en anglais permet de découvrir le rapport avant de lancer le script. Son enregistrement reste facultatif.

Pour les personnes qui ont essayé une version antérieure, le script s’appelle désormais `JMC-Privacy-Inspector.command`. Les rapports enregistrés reprennent ce nom suivi de la date et de l’heure. Le résultat JSON ne contient plus de contrôle des archives de l’application.

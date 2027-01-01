# JMC Privacy Inspector

[English overview](README.md) · [Présentation en français](README.fr.md)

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

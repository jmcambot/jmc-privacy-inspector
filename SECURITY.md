# Privacy and security · Confidentialité et sécurité

[English overview](README.md) · [Présentation en français](README.fr.md)

## English

**Keep your diagnostic results on your Mac.** Even an aggregate report can reveal browser usage, dates and software versions. Keep real reports, screenshots, full URLs, log excerpts, titles, configuration files, Git diffs and client information out of public issues and pull requests. Use [the fictional example](examples/report.en.txt) to illustrate a question.

The app remembers only a fingerprint of permission settings for your account on this Mac. Uncheck the box or choose **Forget permission confirmation** on the home screen. Agent permissions stay unchanged.

Only open local snapshots you trust. JSON snapshots include the date and counts, including selected permission categories per agent. Keep them private. A skill check never executes its instructions. A match can be an example and a missing match cannot guarantee safety.

MCP counts can reveal how you work. Keep server names, addresses, device identifiers and configuration private. The check never contacts a server or queries your Mac for hardware identifiers.

The script reads local data under your account. It does not make any network requests. Saving a report is optional. Your own backup, sync or management tools may copy files or Terminal output. The script does not control those systems.

The 1.7.1 distribution app is signed by TellMePlus SA and notarized by Apple. The standalone `.command` file is unsigned. The app checks its embedded script before running it. Choose a private, unsynced folder for any report you save. Check the source before use. If macOS raises an alert, leave protections enabled and follow [Apple’s guidance](https://support.apple.com/en-us/102445). A matching SHA-256 checksum confirms file integrity only relative to the reference you trust.

### Reporting a security problem in this tool

If available, use GitHub’s [private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately). If unavailable, open an issue asking only for a private contact channel. Keep the details private. Describe the affected version, potential impact and a minimal example using invented data.

If the problem concerns your Mac or an organization’s data, contact a trusted specialist or the organization’s security team. Keep files in place pending their advice.

## Français

**Conservez vos résultats sur votre Mac.** Même un rapport agrégé peut révéler des usages, des dates et des versions logicielles. Évitez de publier vos rapports réels, captures d’écran, URL complètes, extraits de journaux, titres, fichiers de configuration, différences Git et informations sur des clients. Pour illustrer une question, utilisez [l’exemple fictif](examples/report.fr.txt).

N’ouvrez que des relevés locaux de confiance. Ils indiquent la date et des compteurs, notamment par catégorie de droits et par agent. Conservez-les dans un dossier privé. Le contrôle des compétences n’exécute aucune instruction. Un exemple peut être signalé et l’absence de signal ne garantit pas la sécurité.

Les compteurs MCP peuvent révéler vos habitudes. Gardez privés les noms de serveurs, adresses, identifiants matériels et réglages. Le diagnostic ne contacte aucun serveur et ne demande aucun identifiant matériel au Mac.

L’application mémorise uniquement une empreinte de la configuration des droits pour votre compte sur ce Mac. Décochez la case ou choisissez **Oublier la confirmation des droits** à l’accueil. Les autorisations des agents restent inchangées.

Le script lit des données locales dans votre session. Il ne fait aucune requête réseau. L’enregistrement du rapport est facultatif. Vos propres outils de sauvegarde, de synchronisation ou d’administration peuvent copier des fichiers ou la sortie du Terminal. Le script ne contrôle pas ces systèmes.

L’application de distribution 1.7.1 est signée par TellMePlus SA et notarisée par Apple. Le fichier `.command` autonome est sans signature. L’application vérifie le script intégré avant de le lancer. Si vous enregistrez un rapport, choisissez un dossier privé non synchronisé. Vérifiez le code avant utilisation. En cas d’alerte, conservez les protections de macOS et suivez [les recommandations d’Apple](https://support.apple.com/fr-fr/102445). Une empreinte SHA-256 identique confirme l’intégrité du fichier par rapport à la référence choisie. Vérifiez aussi l’origine de cette référence.

### Signaler un problème de sécurité de l’outil

Si le dépôt le permet, utilisez le [signalement privé de GitHub](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately). Sinon, ouvrez une discussion publique pour demander uniquement un moyen de contact privé. Réservez les détails à l’échange confidentiel. Précisez la version, les conséquences possibles et un exemple minimal sur des données inventées.

Si le problème concerne votre Mac ou les données d’une organisation, adressez-vous à un spécialiste de confiance ou au service de sécurité de l’organisation. Préservez les fichiers en attendant son avis.

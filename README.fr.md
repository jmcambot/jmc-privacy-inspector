# JMC Privacy Inspector

*pour macOS*　 ·　 [English](README.md) · **Français**　 |　 [Exemple de rapport](examples/report.fr.txt) · [Code source](JMC-Privacy-Inspector.command) · [Fiche technique](docs/technical.fr.md)

![macOS · Perl 5 · Français et anglais · 160 tests sur données fictives · Sans envoi · MIT](docs/status.fr.svg)

**Quelles traces de Claude et de Codex restent sur mon Mac ?** J’ai créé cet outil pour voir ce que mon Mac conserve après une mise à jour ou une désinstallation.

**Le diagnostic s’exécute en lecture seule.** Il ne contacte aucun serveur, ne modifie aucun réglage et ne supprime rien. Vous pouvez consulter le résultat et quitter sans l’enregistrer.

## Nouveautés de la version 1.7.0

- **Autorisations des agents** · Consultez les règles déclarées de Claude Code, Codex, Cursor CLI et Gemini CLI. Le diagnostic reste dans les réglages de la session.
- **Fichiers SKILL.md** · Repérez certains caractères invisibles et des consignes à vérifier. Vous pouvez aussi examiner un seul fichier avant son installation, sans l’exécuter.
- **Comparaison** · Enregistrez un relevé JSON avant une mise à jour. Choisissez **Comparer…** après le diagnostic suivant. Vous pouvez aussi comparer deux relevés depuis l’accueil, sans nouvelle analyse.
- **Priorités** · La synthèse indique les points à examiner en premier, ceux qui demandent du contexte et les informations utiles pour les interpréter. Une observation locale ne prouve aucun envoi.

## Application Mac

**[Télécharger l’application Mac (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.0/jmc-privacy-inspector-1.7.0-macOS.zip)** · [Empreinte SHA-256](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.0/jmc-privacy-inspector-1.7.0-macOS.zip.sha256)

Pour Mac Intel et Apple Silicon sous macOS 13 ou ultérieur avec le Perl du système. L’application est signée avec le certificat Developer ID de TellMePlus SA et notarisée par Apple.

1. Décompressez le ZIP et ouvrez **JMC Privacy Inspector.app**. macOS peut demander une confirmation à la première ouverture. Gardez ses protections actives.
2. Cliquez sur **Voir un exemple** pour découvrir un rapport fictif. Choisissez **Lancer le diagnostic** pour examiner votre Mac. Les quatre contrôles facultatifs sont désactivés par défaut.
3. Consultez **Portée et limites**. Vous pouvez refuser les demandes d’accès de macOS et changer la langue du rapport sans relancer le diagnostic. **Enregistrer…** propose un rapport texte et un relevé JSON distinct pour les comparaisons. Conservez-les dans un dossier privé. Aucun enregistrement automatique.

## Ce que vérifie le diagnostic

- **Connexions MCP** · Quelles commandes et adresses sont déclarées dans Codex pour accéder à des outils externes ? Le rapport les compte par type, sans afficher les noms ni les adresses.
- **Claude et Cursor** · Certains journaux de Codex indiquent si une recherche de réglages à importer a eu lieu. Le rapport distingue les compteurs nuls des compteurs positifs.
- **Métadonnées Git et identifiants matériels** · Le script recherche des noms de champs. Il ne consulte pas vos dépôts Git et ne demande jamais son numéro de série au Mac.

Les contrôles de Claude Desktop, d’Umber Finch, de Glistening Summit, des caches web associés à Sift et des réglages de télémétrie de Codex restent disponibles.

## Lire un résultat

Le [rapport fictif](examples/report.fr.txt) montre les quatre contrôles facultatifs. Les compteurs peuvent se recouper.

| Observation | Comment l’interpréter |
| --- | --- |
| Une commande MCP locale | Elle peut elle-même joindre un service distant. |
| Détection terminée avec succès | Le journal décrit une étape de recherche. Une importation reste à établir. |
| Champs Git et MCP sur une même ligne | Un journal peut aussi citer une commande. La ligne ne prouve aucun envoi. |
| Terme lié au numéro de série dans une application | Il peut provenir d’un composant partagé entre plusieurs systèmes. |
| Champ de titre possible dans une adresse Sift | Un libellé générique est possible. Le rapport masque sa valeur. |

## Code source et Terminal

**[Télécharger les sources 1.7.0 (ZIP)](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.0/jmc-privacy-inspector-1.7.0.zip)** · [Empreinte SHA-256](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.7.0/jmc-privacy-inspector-1.7.0.zip.sha256)

L’archive contient [les sources de l’application et les instructions de compilation](native/README.md). Pour utiliser le script autonome dans Terminal, suivez ces étapes.

1. Décompressez le ZIP et ouvrez le dossier **jmc-privacy-inspector-1.7.0**. Le [script en texte clair](JMC-Privacy-Inspector.command) est sans signature ni notarisation. Sur un Mac professionnel, suivez les consignes du service informatique.
2. Double-cliquez sur **JMC-Privacy-Inspector.command**. Si macOS empêche l’ouverture, gardez ses protections actives et faites vérifier le fichier. Vous pouvez refuser l’accès aux données protégées.
3. Lisez le résultat dans Terminal, en particulier la rubrique **Portée et limites**. Vous pouvez laisser les navigateurs ouverts. La lecture des caches peut prendre quelques minutes.

| Dans le menu de Terminal | Effet de votre choix |
| --- | --- |
| **Entrée** | Quitter sans enregistrer. C’est le choix par défaut. |
| **R** puis **Entrée** | Enregistrer un rapport texte dans votre dossier personnel. Dans le Finder, utilisez **⇧⌘H** pour le retrouver. |
| **G** puis **Entrée** | Lire l’une des cinq fiches du guide. Aucune opération de nettoyage ne se déclenche. |

Le [guide facultatif](docs/guide.fr.md) explique les conséquences des choix manuels. Vous pouvez tout laisser en place.

### Options dans Terminal

Le script utilise le Perl de macOS (`/usr/bin/perl`) et des [outils système](docs/technical.fr.md). Il ne demande aucun droit administrateur. Dans le dossier décompressé, choisissez une commande.

```sh
./JMC-Privacy-Inspector.command --aide
./JMC-Privacy-Inspector.command --lang fr --texte
./JMC-Privacy-Inspector.command --lang en --text
./JMC-Privacy-Inspector.command --json
```

La langue est choisie automatiquement, sauf si vous utilisez `--lang`. Les clés JSON restent les mêmes dans les deux langues. Utilisez **R**, `--rapport` ou `--report` pour enregistrer un rapport texte. Le mode `--releve` fournit les compteurs de comparaison sur la sortie standard.

### Quatre contrôles facultatifs

Le double-clic les laisse désactivés. Leur lecture peut prendre plus de temps.

- `--agents` vérifie certaines autorisations déclarées dans la session.
- `--skills` lit les fichiers SKILL.md des dossiers de compétences pris en charge.
- `--ressources` recherche des termes dans certains fichiers de Claude Desktop, de ChatGPT et de Codex. Le script ne les exécute pas.
- `--base-journaux` ajoute des comptages dans la base locale de journaux de Codex. Les archives de conversations restent exclues.

La première commande inclut les quatre options sans enregistrer le résultat. Les deux autres vérifient un fichier seul ou comparent deux relevés JMC 1.7 existants.

```sh
./JMC-Privacy-Inspector.command --lang fr --texte --ressources --base-journaux --agents --skills
./JMC-Privacy-Inspector.command --lang fr --skill-file ./SKILL.md
./JMC-Privacy-Inspector.command --lang fr --comparer avant.json apres.json
```

## Vos données

Les compteurs, dates, navigateurs et versions peuvent révéler vos habitudes. **Gardez les rapports réels confidentiels.** Le rapport exclut les URL complètes, chemins personnels, valeurs des cookies, titres des pages et extraits des journaux. Pour les échanges publics, utilisez les [données fictives](examples/synthetic.json). [Confidentialité et sécurité](SECURITY.md)

## Contexte et sources

Anthropic a décrit [son test de prévention de la fraude](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) et, séparément, [les données partagées avec Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider). La [documentation d’OpenAI](https://learn.chatgpt.com/docs/config-file/config-reference) décrit les réglages de Codex. [Les indicateurs, leurs limites et leurs sources](docs/technical.fr.md) sont détaillés pour chaque vérification.

[Contribuer](CONTRIBUTING.md) · [Notes de version](CHANGELOG.md) · [Licence MIT](LICENSE)

---

**Jean-Michel Cambot** · Inventeur du logiciel Business Objects

Projet personnel indépendant, sans affiliation avec Apple, Anthropic ou OpenAI ni approbation de leur part.

Mac et macOS sont des marques d’Apple Inc., déposées aux États-Unis et dans d’autres pays et régions.

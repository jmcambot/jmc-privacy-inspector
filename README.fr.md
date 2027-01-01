# JMC Privacy Inspector

*pour macOS*　 ·　 [English](README.md) · **Français**　 |　 [Exemple de rapport](examples/report.fr.txt) · [Code source](JMC-Privacy-Inspector.command) · [Fiche technique](docs/technical.fr.md)

![macOS · Perl 5 · Français et anglais · 96 tests sur données fictives · Sans envoi · MIT](docs/status.fr.svg)

**Quelles traces de Claude et de Codex restent sur mon Mac ?** J’ai créé cet outil pour voir ce que mon Mac conserve après une mise à jour ou une désinstallation.

**Le diagnostic s’exécute en lecture seule.** Il ne contacte aucun serveur, ne modifie aucun réglage et ne supprime rien. Vous pouvez lire le résultat dans Terminal et quitter sans l’enregistrer.

## Ce que vérifie la version 1.4.0

- **Claude Desktop** · Versions, noms de fichiers associés à Umber Finch et mentions de Glistening Summit dans certains journaux.
- **Sift et données web** · Références à `s-cdn.anthropic.com` et, dans certains caches, présence d’un champ pouvant contenir un titre. Sa valeur reste masquée.
- **ChatGPT et Codex** · Mentions de deux marqueurs liés aux modifications Git dans les journaux de Codex, dossiers de points de contrôle et réglages locaux de télémétrie. Le diagnostic ne consulte ni vos projets ni vos conversations.

Une trace locale ne permet pas de savoir ce qu’un serveur a reçu ou conservé.

## Lire un résultat

Le [rapport fictif](examples/report.fr.txt) illustre le contrôle étendu. Chaque ligne répond à une question distincte.

| Observation | Comment l’interpréter |
| --- | --- |
| Fichier nommé `umber-finch.json` | Le nom seul ne prouve aucune exécution. |
| Champ `t` dans une adresse d’image en cache | Ce champ peut contenir un titre ou un libellé générique. |
| Mention de `turn_diff_analytics` | Un journal contient ce texte. Il ne prouve aucun transfert. |
| `analytics.enabled` désactivé | Le fichier local contient ce réglage. Son application effective reste à vérifier. |

## Lancer le diagnostic

**[Télécharger le ZIP 1.4.0](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.4.0/jmc-privacy-inspector-1.4.0.zip)** · [Empreinte SHA-256](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.4.0/jmc-privacy-inspector-1.4.0.zip.sha256)

1. Décompressez le ZIP et ouvrez le dossier **jmc-privacy-inspector-1.4.0**. Le [script en texte clair](JMC-Privacy-Inspector.command) est sans signature ni notarisation. Sur un Mac professionnel, suivez les consignes du service informatique.
2. Double-cliquez sur **JMC-Privacy-Inspector.command**. Si macOS empêche l’ouverture, gardez ses protections actives et faites vérifier le fichier. Vous pouvez refuser l’accès aux données protégées.
3. Lisez le résultat dans Terminal, en particulier la rubrique **Portée et limites**. Vous pouvez laisser les navigateurs ouverts. La lecture des caches peut prendre quelques minutes.

| Au menu | Effet de votre choix |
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

La langue est choisie automatiquement, sauf si vous utilisez `--lang`. Les clés JSON restent les mêmes dans les deux langues. Seuls **R**, `--rapport` ou `--report` créent un rapport.

**Option facultative** · Dans Terminal, ajoutez `--ressources` pour chercher des formulations d’avertissement et un marqueur Glistening Summit dans deux ressources de Claude Desktop. Le script ne les exécute pas. Une correspondance ne permet de déduire ni l’intention de l’auteur ni un effet sur un assistant.

## Vos données

Les compteurs, dates, navigateurs et versions peuvent révéler vos habitudes. **Gardez les rapports réels confidentiels.** Le rapport exclut les URL complètes, chemins personnels, valeurs des cookies, titres des pages et extraits des journaux. Pour les échanges publics, utilisez les [données fictives](examples/synthetic.json). [Confidentialité et sécurité](SECURITY.md)

## Contexte et sources

Anthropic a décrit [son test de prévention de la fraude](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) et, séparément, [les données partagées avec Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider). La [documentation d’OpenAI](https://learn.chatgpt.com/docs/config-file/config-reference) décrit les réglages de Codex. [Les indicateurs, leurs limites et leurs sources](docs/technical.fr.md) sont détaillés pour chaque vérification.

[Contribuer](CONTRIBUTING.md) · [Notes de version](CHANGELOG.md) · [Licence MIT](LICENSE)

---

**Jean-Michel Cambot** · Inventeur du logiciel Business Objects

Projet personnel indépendant, sans affiliation avec Apple, Anthropic ou OpenAI ni approbation de leur part.

Mac et macOS sont des marques d’Apple Inc., déposées aux États-Unis et dans d’autres pays et régions.

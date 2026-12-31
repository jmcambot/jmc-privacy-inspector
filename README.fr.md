# JMC Privacy Inspector

*pour macOS*　 ·　 [English](README.md) · **Français**　 |　 [Exemple de rapport](examples/report.fr.txt) · [Code source](JMC-Privacy-Inspector.command) · [Fiche technique](docs/technical.fr.md)

![macOS · Perl 5 · Français et anglais · 76 tests sur données fictives · Sans envoi · MIT](docs/status.fr.svg)

**Que reste-t-il sur mon Mac après une mise à jour ou une désinstallation ?** Je me suis posé cette question après avoir lu [l’annonce d’Anthropic sur le retrait d’un test de prévention de la fraude](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude). J’ai écrit ce petit outil pour que chacun puisse faire la même vérification, en privé.

**Le diagnostic se fait en lecture seule, sur votre Mac.** Il ne contacte aucun serveur, ne modifie aucun réglage et ne supprime rien. Vous pouvez lire le résultat dans Terminal et quitter sans l’enregistrer.

## Ce que vérifie la version 1.3.0

- **Application.** Le script relève la version de Claude Desktop lorsqu’elle est disponible et recherche des noms de fichiers et des mentions dans les journaux associés à Umber Finch. Il ne lit pas le code de l’application.
- **Navigation.** Il recherche séparément les références à `s-cdn.anthropic.com` dans certains historiques et caches. Il vérifie aussi si le fichier local `hosts` contient une entrée pour ce nom.

Ces vérifications sont ciblées. Une référence dans un navigateur ne permet pas de conclure qu’Umber Finch a fonctionné sur ce Mac.

## Lire un résultat

Voici trois observations tirées d’un [rapport fictif](examples/report.fr.txt). Vous pouvez le consulter avant de lancer le script.

| Observation | Comment l’interpréter |
| --- | --- |
| Fichier nommé `umber-finch.json` | Ce nom seul ne prouve ni l’exécution du test ni une collecte. Le script ne lit pas ce fichier. |
| Image GIF de 1 × 1 pixel en cache | Le navigateur a conservé une réponse de cet hôte. La taille de l’image ne révèle pas son usage. |
| Accès à Safari indisponible | La vérification est partielle. Le rapport ne permet pas de se prononcer sur ces données. |

Le rapport ne permet pas de savoir si des documents ont été transmis. L’absence de résultat ne permet pas non plus de reconstituer une activité passée. [Détail des indicateurs et des limites](docs/technical.fr.md)

## Lancer le diagnostic

**[Télécharger le ZIP 1.3.0](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.3.0/jmc-privacy-inspector-1.3.0.zip)** · [Empreinte SHA-256](https://github.com/jmcambot/jmc-privacy-inspector/releases/download/v1.3.0/jmc-privacy-inspector-1.3.0.zip.sha256)

1. Décompressez le ZIP et ouvrez le dossier **jmc-privacy-inspector-1.3.0**. Le [script en texte clair](JMC-Privacy-Inspector.command) est sans signature ni notarisation. Sur un Mac professionnel, suivez les consignes du service informatique.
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

## Vos données

Les compteurs, dates, navigateurs et versions peuvent révéler vos habitudes. **Gardez les rapports réels confidentiels.** Le rapport exclut les URL complètes, chemins personnels, valeurs des cookies, titres des pages et extraits des journaux. Pour les échanges publics, utilisez les [données fictives](examples/synthetic.json). [Confidentialité et sécurité](SECURITY.md)

## Contexte et sources

[Anthropic indique](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) que le test a concerné une partie des utilisateurs de Claude Desktop du 15 au 27 décembre 2026, puis a été désactivé pour tous. L’entreprise précise qu’elle a recueilli certaines informations sur les appareils, sans lire les conversations, les documents ni le texte saisi. Son article explique comment retirer le code devenu inactif par une mise à jour.

Les noms recherchés proviennent des travaux indépendants de [Patrick Wardle](https://objective-see.org/blog/blog_0x8B.html) et de [LayoutXML](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for). La [documentation réseau de Desktop](https://code.claude.com/docs/fr/desktop) mentionne l’hôte web. Le diagnostic ne présume aucun lien entre les deux observations.

[Contribuer](CONTRIBUTING.md) · [Notes de version](CHANGELOG.md) · [Licence MIT](LICENSE)

---

**Jean-Michel Cambot** · Inventeur du logiciel Business Objects

Projet personnel indépendant, sans affiliation avec Apple ou Anthropic ni approbation de leur part.

Mac et macOS sont des marques d’Apple Inc., déposées aux États-Unis et dans d’autres pays et régions.

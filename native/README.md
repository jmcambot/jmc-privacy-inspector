# JMC Privacy Inspector · macOS

[English](../README.md) · [Français](../README.fr.md) · [MIT](../LICENSE)

## Build from source

The macOS 13+ SwiftUI application runs the same Perl source as the command-line edition. You need Xcode with the macOS SDK and Python 3 to build. The application uses the system Perl and the utilities in the [technical reference](../docs/technical.en.md). Python is not a runtime dependency.

From the project root, use a fresh output directory.

```sh
python3 -B -m unittest discover -s tests
python3 -B native/build.py --output dist/local
```

The build produces a universal Intel and Apple silicon app with a local ad hoc signature. It never uses a Developer ID, submits software to Apple or publishes files. A local rebuild does not carry the distributed app’s signature or notarization ticket.

The app verifies the embedded script against the digest in its bundle, then runs the system Perl in taint mode without a shell. Only selected flags are passed. Both translations are rendered from the same observation set. The example uses bundled synthetic text. The application never invokes cleanup actions. Only the save dialog exports a report. A newly created report has permissions no broader than 0600. Existing files are never replaced.

The two new optional checks inspect user permission settings and SKILL.md text. The standalone file check and snapshot comparison never start a full scan. Save a JSON snapshot explicitly to compare later. No automatic history is stored. To exercise the rendering harness on Apple silicon, build with `--preview` and pass the preview executable an empty directory and the synthetic output of the test bridge as described below.

## Compiler les sources

L’application SwiftUI pour macOS 13 et versions ultérieures utilise le même code Perl que la version en ligne de commande. Pour la compiler, utilisez Xcode avec le SDK macOS et Python 3. À l’exécution, l’application utilise le Perl du système et les outils de la [fiche technique](../docs/technical.fr.md). Python sert uniquement à la préparation et aux tests.

Exécutez les deux commandes ci-dessus depuis la racine du projet en choisissant un dossier de sortie neuf. La compilation produit une application universelle Intel et Apple Silicon avec une signature ad hoc locale. Elle n’utilise aucun certificat Developer ID, ne soumet rien à Apple et ne publie aucun fichier. Une compilation locale ne reprend ni la signature de distribution ni le ticket de notarisation.

L’application vérifie l’empreinte du script intégré puis lance Perl en mode contrôlé sans interpréteur de commandes. Les deux traductions proviennent des mêmes observations. L’exemple utilise des textes fictifs intégrés. L’application n’effectue aucun nettoyage. Seule la boîte de dialogue d’enregistrement permet d’exporter un rapport. Les droits du nouveau fichier sont au plus de 0600. Aucun fichier existant n’est remplacé.

Les deux nouvelles options examinent les droits déclarés et le texte des SKILL.md. La vérification d’un fichier seul et la comparaison de relevés ne lancent aucun diagnostic complet. Il faut enregistrer volontairement un relevé JSON pour pouvoir le comparer plus tard. Aucun historique automatique.

## Synthetic preview · Aperçu fictif

Apple silicon only. Run from the source root, using an unused output path. Sur Apple Silicon, lancez ces commandes depuis la racine dans un dossier de sortie neuf. Les écrans, relevés et fichiers de test sont fictifs.

```sh
python3 -B native/build.py --preview --output dist/preview
mkdir dist/preview/screens
/usr/bin/perl -T -e 'require "./JMC-Privacy-Inspector.command"; binmode STDOUT,":encoding(UTF-8)"; print app_output(JSON::PP->new->utf8->decode(do{local $/;<STDIN>}));' < examples/synthetic.json > dist/preview/demo.json
"dist/preview/JMC Privacy Inspector.app/Contents/MacOS/Inspector" dist/preview/screens dist/preview/demo.json
```

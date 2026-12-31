# Contributing · Contribuer

[English overview](README.md) · [Présentation en français](README.fr.md) · [Security / Sécurité](SECURITY.md)

## English

Questions and contributions in English or French are welcome. For a missed or misleading finding, include the tool version, macOS version, relevant browser family, expected code and observed code. Recreate the case with invented data using [the example](examples/synthetic.json). Never attach personal history, actual scan output, cookies, logs or secrets.

- Keep scans local, read-only and limited to the requested sources. Never add a request to the domain being examined.
- Describe the file name, log entry or cached response that was observed. Keep possible explanations separate. Give a source for interpretations and include a counterexample test.
- Update both languages, the guide and the relevant tests. Keep the default action safe and the JSON schema stable.
- The supported platform is macOS. A Windows proposal should describe its own data locations and include synthetic fixtures and a Windows tester. Please discuss the scope before starting a large port.

## Français

Questions et contributions sont bienvenues en français comme en anglais. Pour une trace manquée ou un résultat trompeur, indiquez la version du script, celle de macOS, la famille du navigateur et les codes attendus et observés. Reproduisez le cas avec des données inventées à partir de [l’exemple](examples/synthetic.json). Ne joignez ni historique personnel, ni rapport réel, ni cookies, journaux ou secrets.

- Limitez les contrôles aux sources prévues, en local et en lecture seule. N’ajoutez aucun appel au domaine examiné.
- Décrivez le nom de fichier, la mention dans un journal ou la réponse en cache observée. Présentez les hypothèses séparément. Citez une source pour les interprétations et ajoutez un test avec un contre-exemple.
- Actualisez les deux langues, le guide et les tests concernés. Conservez un choix par défaut sans effet et un format JSON stable.
- Le projet prend en charge macOS. Pour proposer un portage Windows, précisez les emplacements à contrôler, prévoyez des données fictives et un testeur équipé de Windows. Discutons du périmètre avant un portage important.

## Local checks · Vérifications locales

Run at the repository root on macOS, without administrator privileges. The tests use temporary profiles. Python 3.9+ is only for development. The last two commands print the fictional sample without scanning a Mac.

Depuis la racine du dépôt sous macOS, sans privilège administrateur. Les tests utilisent des profils temporaires. Python 3.9 ou ultérieur sert uniquement au développement. Les deux dernières commandes affichent l’exemple fictif sans analyser de Mac.

```sh
/usr/bin/perl -T -c JMC-Privacy-Inspector.command
python3 -B -m unittest discover -s tests -v
/usr/bin/perl -T tools/example.pl en
/usr/bin/perl -T tools/example.pl fr
```

To build the ZIP and SHA-256 file in a new directory, run `python3 -B tools/package.py`. It uses a fixed list of files. The archive excludes local reports and Git history.

Pour créer le ZIP et son empreinte SHA-256 dans un nouveau dossier, lancez `python3 -B tools/package.py`. La liste de fichiers est explicite. L’archive exclut les rapports locaux et l’historique Git.

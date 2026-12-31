# JMC Privacy Inspector · 1.3.0

[English overview](README.md) · [Présentation en français](README.fr.md)

## English

*For macOS*

This release focuses on what you can observe directly on your own Mac.

- Inspect selected application records and browser data separately. The report describes each finding and explains where the check was incomplete.
- Identify installed versions and known file names without opening application archives or examining program code. An item stored only inside an archive will not be detected.
- Read a short guide to browser records from the optional menu. It explains what a cache entry can tell you. The tool leaves network settings alone.
- View a fictional example in English or French before running the script. Saving a real report is optional.

For anyone who tested an earlier build, the launcher is now `JMC-Privacy-Inspector.command`. Saved reports use the same name followed by the date and time. The JSON output no longer includes an application archive check.

## Français

*Pour macOS*

Cette version s’intéresse à ce que chacun peut observer directement sur son Mac.

- Les données de l’application et celles des navigateurs sont examinées séparément. Le rapport décrit les observations et précise les limites de lecture.
- Le diagnostic relève des versions et des noms de fichiers connus sans ouvrir les archives de l’application ni examiner son code. Un élément présent uniquement dans une archive ne sera donc pas détecté.
- Dans le guide facultatif, une fiche explique comment interpréter une entrée de cache. Le script laisse les réglages réseau intacts.
- Un exemple fictif en français et en anglais permet de découvrir le rapport avant de lancer le script. Son enregistrement reste facultatif.

Pour les personnes qui ont essayé une version antérieure, le script s’appelle désormais `JMC-Privacy-Inspector.command`. Les rapports enregistrés reprennent ce nom suivi de la date et de l’heure. Le résultat JSON ne contient plus de contrôle des archives de l’application.

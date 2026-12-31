# JMC Privacy Inspector · Fiche technique

**Version 1.3.0** *pour macOS* · [Présentation](../README.fr.md) · [Guide d’utilisation](guide.fr.md) · [Technical reference in English](technical.en.md) · [English overview](../README.md) · [English guide](guide.en.md)

JMC Privacy Inspector examine des traces locales associées à Claude Desktop, dont certains noms de fichiers liés à Umber Finch. Il présente séparément les traces web concernant `s-cdn.anthropic.com`. Il relève aussi les entrées explicites pour cet hôte dans le fichier hosts du Mac.

**Une trace web ne permet pas de conclure au lancement de Claude Desktop ou à l’activation d’Umber Finch.** Les constats ne prouvent ni collecte ni transmission de données. Vous pouvez conserver l’application et vos réglages. Pour les mises à jour, privilégiez la [page officielle de téléchargement de Claude Desktop](https://claude.ai/download) ou le canal de votre service informatique. Si vous devez préserver l’état actuel du Mac pour examen, laissez les fichiers d’origine en place avant toute intervention.

## Lancer le diagnostic

Vérifiez la provenance du script et examinez son code en texte clair avant de l’exécuter. Le script est distribué sans signature ni notarisation. Si vous diffusez une archive, comparez son empreinte à une valeur obtenue par un canal indépendant de confiance. Faites un essai sur un Mac représentatif en appliquant vos règles de sécurité habituelles. Ne contournez pas les protections de macOS.

Depuis la racine du projet, ouvrez le Terminal dans la session de la personne concernée, sans `sudo`. La première commande vérifie la syntaxe Perl. Les suivantes sont des exemples de lancements indépendants.

```sh
/usr/bin/perl -T -c JMC-Privacy-Inspector.command
./JMC-Privacy-Inspector.command --aide
./JMC-Privacy-Inspector.command --lang fr
./JMC-Privacy-Inspector.command --texte --lang auto
./JMC-Privacy-Inspector.command --rapport --lang=fr
./JMC-Privacy-Inspector.command --json
```

| Mode | Résultat |
|---|---|
| `--aide` ou `--help` | Affiche l’aide sans lancer le diagnostic. |
| Sans option de sortie | Affiche le rapport texte. Le menu apparaît uniquement si l’entrée et la sortie standard sont reliées à un terminal. |
| `--texte` ou `--text` | Affiche le rapport texte sans pause ni menu. |
| `--rapport` ou `--report` | Affiche le rapport et crée un fichier texte UTF-8 dans le dossier personnel de la session. |
| `--json` | Écrit les résultats agrégés sur la sortie standard sans enregistrer de fichier. |

Choisissez un seul mode à la fois. La langue se règle avec `--lang fr`, `--lang en` ou `--lang auto`. La forme `--lang=fr` est également admise. Dans les deux langues, au menu principal, **Entrée** quitte le programme, **G** puis **1 à 5** affiche une fiche et **R** enregistre le rapport. Dans le guide, **Entrée** ramène au menu principal. La lecture d’une fiche ne déclenche aucun nettoyage. Le rapport enregistré ne contient ni les fiches ni les choix du menu.

En mode automatique, l’outil examine les paramètres de langue exploitables dans l’ordre `LC_ALL`, `LC_MESSAGES`, puis `LANG`. Si la langue reste indéterminée, notamment avec les valeurs `C` ou `POSIX`, il consulte la préférence macOS `AppleLanguages` par `/usr/bin/defaults`. À défaut, il utilise l’anglais.

Le nom du fichier suit le modèle `~/JMC-Privacy-Inspector-YYYYMMDD-HHMMSS.txt`, à l’heure locale. La création est exclusive, avec des droits limités à `0600` au maximum. Si un fichier du même nom existe déjà, l’enregistrement échoue et préserve le fichier existant.

### Dépendances et déploiement sur un parc

Le script utilise le Perl système en mode de contrôle des données externes (`-T`), des modules Perl dont `JSON::PP` et `Socket`, ainsi que les utilitaires macOS `plutil`, `ps` et `sqlite3`. La lecture des journaux gzip nécessite aussi `IO::Uncompress::Gunzip`. Vérifiez leur disponibilité sur chaque version de macOS gérée. Le programme ne télécharge rien, n’installe aucun agent et ne modifie aucune autorisation.

Le diagnostic refuse le compte root et les sessions dont les identifiants utilisateur réel et effectif diffèrent. Il retrouve le dossier personnel dans les informations du compte, vérifie son propriétaire et la présence de `Library`. Un outil d’administration doit l’exécuter sous l’identité de l’utilisateur concerné. Examinez les avertissements avant d’envisager des droits supplémentaires. Sur un parc géré, vérifiez aussi la conservation de la sortie standard par l’outil d’administration.

## Interpréter le résultat

### Codes de sortie et JSON

| Code | Signification |
|---|---|
| `0` | L’aide ou le rapport a été produit. Le diagnostic peut contenir des indices ou être partiel. |
| `1` | Échec de l’exécution ou de l’enregistrement demandé. Le texte du rapport peut déjà avoir été affiché. |
| `64` | Arguments de ligne de commande invalides. |

Pour automatiser le traitement, choisissez `--json` et vérifiez d’abord le code de sortie. La version 1.3 utilise les mêmes champs JSON de premier niveau et les libellés de sources français d’origine dans les deux langues. Elle prévoit 28 codes de constat et 13 motifs d’avertissement. Examinez `partial`, `warnings` et `coverage` avant `findings`. Un compteur absent signifie uniquement qu’aucune occurrence n’a été relevée dans les sources examinées.

| Champ | Interprétation |
|---|---|
| `version`, `date` | Version du diagnostic et date locale de l’exécution. |
| `partial` | Entier `1` dès qu’un avertissement est enregistré, sinon `0`. La valeur `0` n’exclut pas les sources ou formats non pris en charge. |
| `warnings` | Nombre d’avertissements par motif et par source. Une source peut en générer plusieurs. |
| `coverage` | Compteurs du travail réalisé, dont `cache_keys`, `cache_dirs`, `databases`, `states`, `firefox`, `log`, `launch`, `bridges`, `ps` et `hosts`. |
| `findings` | Comptages positifs par code d’indicateur et par source. Utilisez les codes pour l’automatisation. |
| `cache_days` | Première et dernière dates locales de modification des fichiers de cache Chromium correspondants avec réponse 2xx, par source. |
| `browsers`, `versions` | Emplacements de données reconnus et liste des versions d’application lisibles. Ces éléments ne suffisent pas à confirmer l’installation ou l’utilisation actuelle. |

### Claude Desktop et Umber Finch

Le script cherche `Claude.app` et certaines variantes de nom directement dans `/Applications` et `~/Applications`, ainsi que dans certains caches de mise à jour. Lorsque l’identifiant est lisible, il le compare à `com.anthropic.claudefordesktop` et aux variantes de suffixe admises. Il n’authentifie pas les signatures du code. Les images disque, installateurs compressés, éléments de la Corbeille et emplacements d’installation personnalisés restent hors périmètre.

| Code | Observation locale |
|---|---|
| `APP`, `APP_NAME`, `UPDATE` | Identifiant compatible, application candidate à l’identité illisible ou copie candidate dans un cache de mise à jour. Pour une copie en cache, recherchez aussi un éventuel avertissement `identity`. |
| `RUNNING` | Un chemin d’exécutable relevé par `ps` contient `/Claude.app/Contents/` ou `/Claude-3p.app/Contents/` au moment du contrôle. Plusieurs auxiliaires peuvent être comptés. |
| `DATA`, `LAUNCH` | Présence de certains dossiers ou préférences, ou référence à Desktop dans le nom ou le contenu d’un fichier plist de démarrage. La relance automatique reste à confirmer. |
| `BRIDGE`, `EXT` | Un manifeste Native Messaging pointe dans une application Desktop reconnue, ou le dossier de l’extension Claude existe. Le diagnostic ne vérifie pas leur activation. |
| `UF_BIN` | Présence d’un fichier nommé `umber-finch.bin` dans un des dossiers de données ou de ressources examinés. |
| `UF_INIT` | Présence d’un fichier nommé `umber-finch.json`. |
| `UF_2`, `UF_3` | Présence d’un fichier nommé respectivement `umber-finch-2.json` ou `umber-finch-3.json`. |
| `UF_WORKER` | Un journal de Claude examiné contient la mention `[umber-finch] worker forked`. |
| `UF_OTHER` | Un autre nom de fichier correspond au motif de recherche d’Umber Finch. |

L’outil examine les noms de fichiers dans certains emplacements de Claude, Claude-3p et Claude Nest, dont des dossiers de données migrées. Il ne lit pas le contenu des fichiers d’Umber Finch et n’inspecte pas le code des applications. Il recherche des mentions précises dans certains journaux. Chaque journal compte au plus une fois par indicateur, quel que soit le nombre de lignes correspondantes. Les noms et les mentions relevés ne permettent de conclure ni à l’exécution du composant, ni à une collecte, ni à la réception d’un rapport par un serveur.

### Traces web

Le diagnostic couvre les emplacements habituels de Chrome, Chrome Beta et Canary, Chromium, Edge et Edge Dev, Brave, Arc, Dia, Atlas, Opera et Opera GX, Vivaldi et les caches Electron de Claude Desktop. Il examine aussi certains historiques de Firefox et Safari, les métadonnées `cache2` de Firefox et certaines tables Apple `Cache.db`. La couverture du cache Safari est partielle. Des profils personnalisés, déplacés, privés ou purgés peuvent ne laisser aucune trace lisible.

| Code | Élément détecté |
|---|---|
| `WEB_KEY` | L’URL de ressource en fin de clé Chromium Simple Cache v5 vise l’hôte exact `s-cdn.anthropic.com`. |
| `WEB_PARTITION` | Une clé correspondante indique aussi `claude.ai` comme site de contexte. |
| `WEB_RESPONSE` | Une clé correspondante possède des métadonnées de réponse HTTP 2xx dans la structure attendue du cache. |
| `WEB_PIXEL` | Une entrée 2xx correspondante présente aussi le type MIME `image/gif` et un en-tête GIF de 1 × 1 pixel. Ces dimensions ne précisent pas la finalité de la ressource. |
| `WEB_FIREFOX`, `WEB_APPLE` | URL correspondante dans les métadonnées du cache Firefox ou clé de requête dans un cache Apple. Le statut de réponse n’est pas vérifié. |
| `WEB_STATE` | Entrée de serveur dans les propriétés réseau conservées par Chromium. Elle ne permet pas de reconstituer une requête précise. |
| `WEB_TEXT`, `WEB_LOG` | Mention textuelle dans un fichier d’état réseau sans entrée de serveur correspondante, ou mention dans un journal de Claude examiné. |
| `WEB_HISTORY`, `SITE` | Lignes d’URL d’historique pour l’hôte exact recherché ou pour `claude.ai`, respectivement. Leur nombre ne mesure pas celui des visites. |

**N’additionnez pas ces compteurs.** Une seule entrée peut alimenter `WEB_KEY`, `WEB_PARTITION`, `WEB_RESPONSE` et `WEB_PIXEL`. Plusieurs copies peuvent représenter le même échange. La date de modification d’un fichier peut différer de celle de la requête. Dans les bases SQL, la recherche couvre HTTP et HTTPS avec le port par défaut, explicite ou implicite.

### Fichier hosts

Le diagnostic lit `/private/etc/hosts` et compte les entrées explicites pour le nom exact, en ignorant les commentaires. `HOSTS_V4` couvre `0.0.0.0` et les adresses de bouclage IPv4. `HOSTS_V6` couvre `::` et `::1`. `HOSTS_OTHER` correspond à une autre valeur, y compris une adresse mal formée. Ces compteurs décrivent seulement le contenu du fichier. Le script ne le modifie pas et n’émet aucune requête DNS ou HTTP.

## Confidentialité, exclusions et limites

Le script examine localement certaines clés de cache, entrées d’historique, données réseau et journaux applicatifs. Le rapport exclut les URL brutes, paramètres de requête, identifiants de compte, chemins nominatifs, valeurs de cookies, titres de pages et textes des journaux. Les dates, compteurs, versions et noms de navigateurs restent sensibles. Limitez la diffusion du rapport aux destinataires autorisés et évitez de transmettre les bases sources.

Le script exclut les liens symboliques. Il n’examine ni le trousseau, ni les autorisations de confidentialité macOS, ni les journaux unifiés, ni le registre complet des tâches d’arrière-plan, ni les messageries, projets, réglages autonomes de Claude Code ou extensions de VS Code. Il ne lance aucune application inspectée. Le rapport facultatif est le seul fichier que l’outil crée.

Les requêtes SQLite fournissent des agrégats en lecture seule et en mode `immutable`. Des changements récents dans un journal d’écriture anticipée (WAL) peuvent manquer. Les fichiers peuvent changer pendant le contrôle. Une exécution réussie ne permet pas d’exclure une activité ancienne.

| Codes d’avertissement | Interprétation |
|---|---|
| `access`, `changing`, `symlink` | Chemin inaccessible, modifié en cours de lecture ou exclu. |
| `format`, `gzip`, `sqlite`, `wal` | Données non reconnues, erreur de journal compressé, base ou schéma illisibles, ou modifications relevées dans un journal de base de données. |
| `identity`, `version`, `process`, `hosts` | Métadonnées de l’application, liste des processus ou fichier hosts indisponibles. |
| `size`, `limit` | Limite de lecture ou de parcours atteinte. Certains formats non pris en charge peuvent ne produire aucun indice. |

Les limites par élément sont de 128 Mio de journal après décompression, 16 Mio pour l’état réseau, 2 Mio pour un fichier plist de démarrage ou une lecture de clé ou de métadonnées de cache, et 1 Mio pour un manifeste Native Messaging ou le fichier hosts. Le script traite au maximum 400 000 entrées correspondant au format de nom attendu par répertoire de cache.

## Références

- [Présentation du test de prévention de la fraude par Anthropic](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) et [exigences réseau de Desktop](https://code.claude.com/docs/fr/desktop)
- [Analyse indépendante d’Objective-See](https://objective-see.org/blog/blog_0x8B.html) et [documentation indépendante des marqueurs](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for)
- [Format Simple Cache de Chromium](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/simple/simple_entry_format.h) et [options des URI SQLite](https://www.sqlite.org/uri.html)

# JMC Privacy Inspector · Fiche technique

**Version 1.7.1** *pour macOS* · [Présentation](../README.fr.md) · [Guide d’utilisation](guide.fr.md) · [Technical reference in English](technical.en.md) · [English overview](../README.md) · [English guide](guide.en.md)

JMC Privacy Inspector examine des traces locales associées à Claude Desktop, dont certains noms de fichiers liés à Umber Finch. Il présente séparément les traces web concernant `s-cdn.anthropic.com`. Il relève aussi les entrées explicites pour cet hôte dans le fichier hosts du Mac. Il examine séparément quelques traces locales de Codex, notamment dans les journaux de l’application de bureau.

**Une trace web ne permet pas de conclure au lancement de Claude Desktop ou à l’activation d’Umber Finch.** Les constats ne prouvent ni collecte ni transmission de données. Vous pouvez conserver l’application et vos réglages. Pour les mises à jour, privilégiez la [page officielle de téléchargement de Claude Desktop](https://claude.ai/download) ou le canal de votre service informatique. Si vous devez préserver l’état actuel du Mac pour examen, laissez les fichiers d’origine en place avant toute intervention.

## Bilan du diagnostic

La sortie `--json` ajoute `verdict` avec la valeur `green`, `orange`, `red` ou `unknown`. Le moteur produit le même bilan dans les deux rapports texte. Le format des relevés comparables reste `jmc-1.7`. Une comparaison ne constitue pas un nouveau diagnostic et ne reçoit aucun tampon.

Les entrées redirigées vers une adresse de bouclage ou non spécifiée et une autre adresse valide pour la même famille déclenchent `hosts_conflict_v4` ou `hosts_conflict_v6` dans `coverage`. Ce conflit est le seul motif rouge et reste prioritaire si le contrôle est partiel. Une redirection sur une seule famille ou une autre adresse demande vérification. Ni la présence d’une double redirection locale ni son absence ne constitue une alerte en soi.

Le résultat et la couverture sont indépendants. Si aucun signal n’appelle de vérification, un contrôle partiel affiche « Aucun problème détecté » uniquement pour les éléments accessibles. Si les compteurs ne confirment la lecture d’aucune source applicative, de navigateur, de démarrage, de réglages ou de compétence, un contrôle partiel sans signal affiche « Non concluant ». Les vérifications de hosts et des processus ne suffisent pas à elles seules dans ce cas. Le contrôle individuel d’un SKILL.md porte uniquement sur le fichier choisi. Aucun tampon n’atteste l’absence de logiciel malveillant.

## Compétences, autorisations et comparaison

Les options `--skills` et `--agents` sont indépendantes. Elles ne lancent ni les assistants, ni leurs commandes, ni les serveurs MCP. Aucun projet n’est parcouru. Une règle de projet, une politique administrateur ou un paramètre de lancement peuvent changer les droits réels.

### Instructions

`--skills` lit uniquement les fichiers nommés `SKILL.md` sous les dossiers `skills` de `~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini` et `~/.agents`. Les caches d’extensions externes, les liens symboliques, `.git` et `node_modules` restent hors périmètre. Limites globales de 4 niveaux sous chaque racine, 12 000 entrées, 512 fichiers et 16 Mio. Chaque fichier doit être en UTF-8 et ne pas dépasser 512 Kio. `--skill-file CHEMIN` lit seulement le SKILL.md choisi. Les documents et scripts liés restent fermés.

| Code | Un comptage par motif et fichier |
|---|---|
| `SK_BIDI` | Contrôles Unicode pouvant changer le sens de lecture. |
| `SK_INVISIBLE` | Certains caractères invisibles, espaces sans chasse et balises Unicode. La marque UTF-8 initiale est ignorée. Les jointures U+200D sont ignorées uniquement dans les séquences complètes d’emojis répertoriées par Unicode (RGI Emoji ZWJ, version 18.0). Le script inclut une copie des séquences sous licence Unicode V3. Les autres caractères ciblés et les consignes restent contrôlés, même à côté d’un emoji. [Unicode](https://www.unicode.org/Public/emoji/latest/emoji-zwj-sequences.txt) |
| `SK_OVERRIDE` | Formulations françaises ou anglaises invitant à ignorer des instructions. |
| `SK_SECRET` | Verbe d’envoi proche d’une référence à des identifiants ou à des secrets. |
| `SK_PIPE` | Forme textuelle associant téléchargement et interpréteur de commandes. |

Ces motifs simples peuvent manquer une instruction ou relever une citation. Les textes, noms des compétences, chemins et valeurs des règles ne sont pas restitués. Le rapport regroupe les résultats par famille. `skills_read` et `skill_roots` indiquent la couverture.

### Réglages utilisateur

`--agents` examine au plus 1 Mio par fichier. Il reconnaît certaines déclarations simples à la racine de `~/.codex/config.toml` et la clé réseau de `sandbox_workspace_write`, les permissions de `~/.claude/settings.json` et de `~/.cursor/cli-config.json`, ainsi que les champs general et tools de `~/.gemini/settings.json`. Les fichiers JSON doivent être lisibles sans commentaires. Les profils nommés ne sont pas développés. Les règles contradictoires ne sont pas arbitrées. Une clé ou un format inconnu peut rester hors champ.

| Code | Sens de la déclaration |
|---|---|
| `AG_BYPASS`, `AG_FULL`, `AG_WIDE` | Contournement des confirmations, accès complet ou règle large de commande ou d’écriture. |
| `AG_APPROVAL`, `AG_EDIT`, `AG_NETWORK` | Absence de demande d’approbation, édition automatique ou écriture dans l’espace de travail, réseau autorisé dans le mode correspondant. |
| `AG_ALLOW`, `AG_DENY`, `AG_HOOK` | Nombre de règles d’autorisation, de refus ou d’exclusion et de groupes de déclencheurs. |
| `AG_RESTRICT`, `AG_CUSTOM` | Déclaration standard ou restrictive, autre mode ou profil nommé. |

La synthèse privilégie les droits étendus, les consignes inhabituelles et les redirections locales inattendues. Le second niveau demande du contexte. Le dernier explique les limites. Aucun niveau n’est un verdict de compromission.

### Relevé pour comparaison

`--snapshot` ou `--releve` fournit sur la sortie standard un objet `jmc-1.7` limité à la date, l’état partiel, quatre indicateurs d’options et des compteurs prédéfinis. `--comparer A.json B.json` ou `--compare A.json B.json` lit deux relevés locaux de 64 Kio maximum chacun sans nouveau diagnostic. L’ordre est celui de la sélection. Les options doivent correspondre. Les écarts de couverture et les contrôles partiels sont signalés. Les règles d’agents sont ventilées par agent, les autres indicateurs sont agrégés. Les relevés ne permettent pas de vérifier l’identité du Mac, l’authenticité des données ou un changement à nombre constant. Conservez-les dans un dossier privé.

Les modes internes `--app-skill` et `--app-compare` rendent les deux langues. Le second accepte aussi le relevé courant sur l’entrée standard. Les chemins sélectionnés figurent temporairement dans les arguments du processus local. Ils ne sont pas repris dans les rapports.

[Claude Code](https://code.claude.com/docs/en/permissions) · [Codex](https://developers.openai.com/codex/config-reference/) · [Gemini CLI](https://geminicli.com/docs/reference/configuration/)

## Application native

L’[application SwiftUI](../native/README.md) fonctionne sur Mac Intel et Apple Silicon à partir de macOS 13. L’application de distribution 1.7.1 est signée par TellMePlus SA et notarisée par Apple. Elle vérifie l’empreinte SHA-256 du script intégré, puis le lance avec `/usr/bin/perl -T` sans passer par un interpréteur de commandes. Les deux versions utilisent les mêmes outils système.

Le mode interne `--app-output` fournit les champs JSON `version`, `partial`, `snapshot`, `fr` et `en` par un canal local entre les deux processus. Les deux textes décrivent le même diagnostic. L’exemple utilise des données fictives intégrées. L’enregistrement crée un nouveau fichier texte avec des droits de 0600 ou plus restrictifs. L’application ne remplace aucun rapport existant.

Le mode interne peut aussi fournir `permissions` avec une empreinte SHA-256 calculée par `Digest::SHA`, la liste des droits concernés et les deux traductions du rapport après confirmation. La case est proposée après lecture des réglages des agents sans erreur. Elle couvre uniquement les catégories `AG_EDIT`, `AG_NETWORK`, `AG_APPROVAL`, `AG_FULL`, `AG_BYPASS` et `AG_WIDE` affichées. Les modes personnalisés et les déclencheurs restent à vérifier.

La confirmation facultative mémorise une seule empreinte dans les préférences macOS du compte sur ce Mac. Le calcul inclut les valeurs des clés de droits Codex reconnues, les objets d’autorisations ou d’outils JSON, les modes et les déclencheurs lus. Une configuration différente ne correspond plus à l’empreinte. Aucun chemin, rapport ou contenu de réglage n’est stocké dans cette préférence. Le rapport texte reflète la confirmation et les droits observés. Les relevés JSON et le script autonome restent indépendants de ce choix. Une baisse du nombre d’alertes ne signifie aucun changement des droits effectifs.

## Lancer le diagnostic

Vérifiez la provenance du script et examinez son code en texte clair avant de l’exécuter. Le script autonome est distribué sans signature ni notarisation. Si vous diffusez une archive, comparez son empreinte à une valeur obtenue par un canal indépendant de confiance. Faites un essai sur un Mac représentatif en appliquant vos règles de sécurité habituelles. Ne contournez pas les protections de macOS.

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

Pour automatiser le traitement, choisissez `--json` et vérifiez d’abord le code de sortie. La version 1.7.1 ajoute le champ `verdict` et garde les libellés de sources français d’origine dans les deux langues. Elle prévoit 90 codes de constat et 15 motifs d’avertissement. Examinez `partial`, `warnings` et `coverage` avant `findings`. Un compteur absent signifie uniquement qu’aucune occurrence n’a été relevée dans les sources examinées.

| Champ | Interprétation |
|---|---|
| `version`, `date` | Version du diagnostic et date locale de l’exécution. |
| `verdict` | `green` pour les éléments examinés, `orange` pour une observation à vérifier, `red` pour un conflit local, `unknown` si les données sont insuffisantes. |
| `partial` | Entier `1` en cas d’avertissement, de lecture impossible de hosts ou des processus, ou de contrôle facultatif demandé sans donnée exploitable. Sinon `0`. Lisez ce champ même si le résultat est vert. |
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

L’outil examine les noms de fichiers dans certains emplacements de Claude, Claude-3p et Claude Nest, dont des dossiers de données migrées. Il ne lit pas le contenu des fichiers d’Umber Finch et, par défaut, ne recherche aucun texte dans les ressources de l’application. Il recherche des mentions précises dans certains journaux. Chaque journal compte au plus une fois par indicateur, quel que soit le nombre de lignes correspondantes. Les noms et les mentions relevés ne permettent de conclure ni à l’exécution du composant, ni à une collecte, ni à la réception d’un rapport par un serveur.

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

### Sift et titres possibles

Dans les clés de cache Chromium v5 et les métadonnées Firefox cache2, le contrôle se limite ici à l’hôte exact `s-cdn.anthropic.com`. Le script examine les adresses localement et ne restitue aucune valeur de paramètre. Il ne tente pas cette identification dans Safari.

| Code | Observation |
|---|---|
| `SIFT_SCRIPT`, `SIFT_IMAGE` | Le chemin correspond à `/s.js` ou à `/images/` suivi de chiffres et de `.gif`. |
| `TITLE_GENERIC` | Dans l’adresse de l’image, le champ `t` ou `%74` contient le libellé simple « Claude », en ignorant la casse et les espaces codés par `+` ou `%20` en bordure. |
| `TITLE_FIELD` | Le champ contient une autre valeur non vide. Il peut aussi s’agir d’un autre libellé générique. Le script ne décode pas les titres. |
| `TITLE_2XX` | Sous-ensemble de `TITLE_FIELD` avec une réponse HTTP 2xx dans la même entrée Chromium. |

Les compteurs se recoupent. Ils ne mesurent ni le nombre de conversations ni les données conservées par un destinataire.

### Glistening Summit et ressources facultatives

`GS_LOG` compte les journaux de Claude contenant `cai_glistening_summit`. Ajoutez `--ressources` ou `--resources` à un mode de sortie pour examiner aussi deux fichiers dans les copies installées de Claude Desktop dont l’identifiant est reconnu. Les copies du cache de mise à jour sont exclues.

```sh
./JMC-Privacy-Inspector.command --lang fr --texte --ressources
```

Le script lit au plus 256 Mio par fichier dans `Contents/Resources/ion-dist.asar` et `Contents/Frameworks/libScripText.dylib`, sans extraction ni exécution. `GS_RESOURCE` compte les fichiers contenant le même marqueur. `NOTICE_TEXT` compte ceux qui contiennent les trois fragments « Anti-fraud », « fraud evasion guide » et « bot detection », même éloignés. Les deux recherches sont indépendantes. Une correspondance ne permet de déduire ni l’intention de l’auteur, ni une exécution, ni un effet sur un assistant. Un contenu compressé ou reformulé peut échapper au contrôle.

### ChatGPT et Codex

Le diagnostic se limite à certains emplacements de Codex. Il ne couvre pas toutes les versions de ChatGPT. Il ne lit ni le contenu des points de contrôle, ni les projets Git, ni les archives de conversations.

- `CX_LOCAL` et `CX_EVENT` comptent les journaux contenant respectivement `turn_diff_analytics` et `codex_turn_diff_event`. Un fichier compte au plus une fois par indicateur, même si le texte vient d’une commande citée dans le journal.
- La recherche porte sur les fichiers `.log` ou `.log.N` dans `~/Library/Logs/com.openai.codex` et `~/.codex/log`, avec trois niveaux de sous-dossiers numériques au plus. Limites de 512 sous-dossiers, 1 500 fichiers, 64 Mio par fichier et 512 Mio au total.
- `CX_SNAPSHOT` compte uniquement les sous-dossiers visibles directement sous `~/.codex/turn-diff-snapshots/checkpoints`. Leur présence ne dit rien du contenu ou d’un éventuel transfert.

**Réglages déclarés.** Le script reconnaît certaines lignes simples de `~/.codex/config.toml` (1 Mio au plus), dans les sections `[analytics]` et `[otel]` ou avec des clés pointées à la racine. Il ne valide pas toute la syntaxe TOML. Dans le JSON, `preferences` est absent si le fichier manque ou n’a pas pu être lu. Si `status` vaut `read`, `enabled` résume `analytics.enabled` par `on`, `off` ou `unset`. Les champs `exporter`, `trace_exporter` et `metrics_exporter` résument les déclarations OpenTelemetry par `none`, `custom`, `unset` ou, pour les métriques, `statsig`. Les adresses et identifiants sont exclus. `unset` indique qu’aucune déclaration reconnue n’a été relevée. En cas d’ambiguïté détectée, `status` vaut `unknown` et l’avertissement `config` apparaît.

Les compteurs `coverage` incluent aussi `resources_requested`, `resources`, `codex_logs`, `checkpoint_root` et `config`. Ils renseignent sur la demande de lecture des ressources et les sources examinées. Aucune vérification du trafic, des préférences du compte, des règles d’administration ou d’un correctif côté serveur n’est effectuée.

### Inventaire MCP et extensions

Le contrôle porte uniquement sur les déclarations simples de `~/.codex/config.toml`. Il ne lance aucune commande déclarée, ne résout aucun nom, ne lit aucun code d’extension et ne contacte aucun serveur MCP. Les noms, adresses, arguments et valeurs d’environnement restent exclus du rapport. Les paramètres de projet, profils, services fournis par des extensions et règles administrées ne sont pas inventoriés.

| Codes | Unité et portée |
|---|---|
| `MCP_OFF` | Entrée avec `enabled=false`, comptée à part. Les autres entrées ne sont pas nécessairement actives. |
| `MCP_PROCESS` | Commande locale déclarée. Le programme correspondant pourrait utiliser le réseau. |
| `MCP_LOOP` | Adresse HTTP ou HTTPS de bouclage reconnue, dont localhost, 127.0.0.1 et [::1]. |
| `MCP_HTTP`, `MCP_HTTPS` | Autre adresse littérale. Il peut s’agir d’un service interne. Aucun test de disponibilité ou de propriété. |
| `MCP_UNKNOWN` | Adresse ambiguë, commande et adresse simultanées ou type de connexion indéterminé. |
| `PLUGIN_ON` | Extension explicitement activée. Ce nombre est indépendant du nombre de serveurs. |

Le lecteur reconnaît des tables `[mcp_servers.nom]` et `[plugins.nom]` ainsi que des clés pointées simples. Les chaînes multilignes, doublons et formes non prises en charge peuvent donner un avertissement `inventory` ou échapper au contrôle. Vérifiez `coverage.inventory` avant d’interpréter `coverage.mcp_entries`. Une source indisponible ne signifie pas zéro serveur.

### Lignes de journaux et noms de fichiers

Chaque indicateur ci-dessous compte une fois par ligne physique reconnue dans les journaux texte de Codex. Les lignes de plus de 1 Mio sont écartées de cette analyse et signalées. Les compteurs par fichier de la section précédente restent indépendants. Une commande citée dans le journal peut déclencher une correspondance.

| Codes | Interprétation |
|---|---|
| `IMP_LINE`, `IMP_OK` | Mention de `external-agent-import` ou d’une variante avec tirets bas. Le second compteur requiert aussi un terme de détection et un statut de réussite. |
| `IMP_ZERO`, `IMP_POS` | Sur une ligne du module, les compteurs reconnus de type `claude…Count` ou `cursor…Count` sont tous nuls, ou au moins un est positif. Un champ absent ne vaut pas zéro. Une détection ne prouve aucune copie. |
| `LOG_META`, `LOG_ID` | Mention de `x-codex-turn-metadata` ou d’un champ d’identifiant d’installation. |
| `LOG_GIT`, `LOG_PAIR` | Champ `associated_remote_urls` ou `latest_git_commit_hash`. Le second compteur exige aussi un terme MCP ou `tools/call` sur la même ligne. Le contenu et la destination ne sont pas vérifiés. |
| `LOG_HW`, `LOG_ATTEST`, `LOG_WIN` | Termes liés à un numéro de série ou UUID, à l’attestation ou à des mécanismes Windows. |
| `LOG_DIFF_FAIL` | Ligne contenant `turn_diff_analytics` et un indicateur de réussite à faux. La ligne ne permet pas de déduire le résultat d’un transfert. |

Séparément, `WIN_FILE` compte les fichiers nommés `user-assist.json` à la racine des dossiers Codex et ChatGPT dans `~/Library/Application Support` et de `~/.codex`. Leur contenu reste fermé.

### Ressources et base de journaux

```sh
./JMC-Privacy-Inspector.command --lang fr --texte --ressources --base-journaux
```

**Fichiers des applications.** En plus des deux ressources de Claude, `--ressources` ou `--resources` examine certains fichiers de ChatGPT.app et Codex.app sous `/Applications` et `~/Applications`. L’identifiant déclaré doit correspondre à `com.openai.codex` ou `com.openai.chat`. Le script cherche du texte brut dans app.asar, les exécutables Codex connus et jusqu’à quatre versions de Codex Framework, sans décompresser ni exécuter ces fichiers. Limites de 384 Mio par fichier et 1 536 Mio pour l’ensemble ChatGPT et Codex. Les compteurs `codex_bundles` et `codex_resources` décrivent la couverture.

Chaque fichier compte au plus une fois par terme ou groupe. `RES_META`, `RES_GIT`, `RES_MCP` et `RES_ID` concernent les métadonnées de requête, Git, l’appel d’outil et l’installation. `RES_IMPORT` concerne le module d’importation. `RES_HW`, `RES_ATTEST` et `RES_WIN` regroupent notamment `IOPlatformSerialNumber`, `IOPlatformUUID`, `devicecheck` et `Get-UserAssistEntries` selon leur catégorie. `RES_DEFAULT` indique la présence de `--analytics-default-enabled` et `RES_DIFF` un terme associé à l’analyse des différences Git. Le texte peut appartenir à du code partagé ou inutilisé. Aucun identifiant matériel n’est demandé au système.

**Base de journaux.** `--base-journaux` ou `--log-db` examine uniquement `~/.codex/logs_2.sqlite` (256 Mio au plus), en mode immuable. Le script compte les lignes de la table `logs` dont la cible correspond à une catégorie sélectionnée (MCP, statistiques, télémétrie, Git, métadonnées, importation ou attestation). Seuls des nombres sortent de SQLite. `DB_META`, `DB_PAIR`, `DB_IMPORT`, `DB_HW` et `DB_DIFF` correspondent aux champs de métadonnées ou d’installation, aux champs Git sur une ligne de cible MCP, au module d’importation, aux termes matériels et aux différences Git. Consultez `log_db_requested`, `log_db` et `log_rows` dans `coverage`. Les changements récents dans le WAL restent exclus. Une base absente ou illisible ne permet pas de conclure.

### Fichier hosts

Le diagnostic lit `/private/etc/hosts` et compte les entrées explicites pour le nom exact, en ignorant les commentaires. `HOSTS_V4` couvre `0.0.0.0` et les adresses de bouclage IPv4. `HOSTS_V6` couvre `::` et `::1`. `HOSTS_OTHER` correspond à une autre valeur, y compris une adresse mal formée. Ces compteurs décrivent seulement le contenu du fichier. Le script ne le modifie pas et n’émet aucune requête DNS ou HTTP.

## Confidentialité, exclusions et limites

Le script examine localement certaines clés de cache, entrées d’historique, données réseau et journaux applicatifs. Le rapport exclut les URL brutes, paramètres de requête, identifiants de compte, chemins nominatifs, valeurs de cookies, titres de pages et textes des journaux. Les dates, compteurs, versions et noms de navigateurs restent sensibles. Limitez la diffusion du rapport aux destinataires autorisés et évitez de transmettre les bases sources.

Le script exclut les liens symboliques. Il n’examine ni le trousseau, ni les autorisations de confidentialité macOS, ni les journaux unifiés, ni le registre complet des tâches d’arrière-plan, ni les messageries, projets, réglages autonomes de Claude Code ou extensions de VS Code. Il ne lance aucune application inspectée. Le script autonome n’écrit sur disque que sur demande de rapport.

Les requêtes SQLite fournissent des agrégats en lecture seule et en mode `immutable`. Des changements récents dans un journal d’écriture anticipée (WAL) peuvent manquer. Les fichiers peuvent changer pendant le contrôle. Une exécution réussie ne permet pas d’exclure une activité ancienne.

| Codes d’avertissement | Interprétation |
|---|---|
| `access`, `changing`, `symlink` | Chemin inaccessible, modifié en cours de lecture ou exclu. |
| `format`, `gzip`, `sqlite`, `wal` | Données non reconnues, erreur de journal compressé, base ou schéma illisibles, ou modifications relevées dans un journal de base de données. |
| `identity`, `version`, `process`, `hosts` | Métadonnées de l’application, liste des processus ou fichier hosts indisponibles. |
| `size`, `limit` | Limite de lecture ou de parcours atteinte. Certains formats non pris en charge peuvent ne produire aucun indice. |

Les limites par élément sont de 128 Mio par journal de Claude après décompression, 16 Mio pour l’état réseau, 2 Mio pour un fichier plist de démarrage ou une lecture de clé ou de métadonnées de cache, et 1 Mio pour un manifeste Native Messaging ou le fichier hosts. Le script traite au maximum 400 000 entrées correspondant au format de nom attendu par répertoire de cache.

## Références

- [Présentation du test de prévention de la fraude par Anthropic](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) et [exigences réseau de Desktop](https://code.claude.com/docs/fr/desktop)
- [Analyse indépendante d’Objective-See](https://objective-see.org/blog/blog_0x8B.html) et [documentation indépendante des marqueurs](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for)
- [Format Simple Cache de Chromium](https://chromium.googlesource.com/chromium/src/+/main/net/disk_cache/simple/simple_entry_format.h) et [options des URI SQLite](https://www.sqlite.org/uri.html)
- [Précisions d’Anthropic sur Sift](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider)
- [Exemples de cache publiés par David Bellamy](https://github.com/DavidBellamy/claude-sift-beacon-evidence)
- [Contexte rapporté par Axios](https://www.axios.com/2027/01/01/anthropics-data-tracking-scandal-claude)
- [Signalement public dans le dépôt Codex](https://github.com/openai/codex/issues/71902)
- [Réponse de Thibault Sottiaux sur 𝕏](https://x.com/thsottiaux/status/2138705110570336332)
- [Référence des réglages de Codex](https://learn.chatgpt.com/docs/config-file/config-reference)
- [Signalement et essais indépendants sur les métadonnées MCP](https://github.com/openai/codex/issues/64587)
- [Code public de Codex relatif aux métadonnées](https://github.com/openai/codex/blob/main/codex-rs/core/src/turn_metadata.rs)

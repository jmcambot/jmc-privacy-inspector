# JMC Privacy Inspector · Guide facultatif

**Version 1.7.1** *pour macOS* · [Présentation](../README.fr.md) · [Fiche technique](technical.fr.md) · [English guide](guide.en.md)

## Lire le tampon

Le tampon résume les résultats du diagnostic. La mention orange **Contrôle partiel** indique séparément que certains éléments n’ont pas pu être vérifiés. Cliquez dessus pour consulter les limites en rubrique 12.

- 🟢 **Tout va bien** · Le diagnostic a couvert le périmètre choisi et aucun signal ne demande vérification.
- 🟢 **Aucun problème détecté** · Le contrôle est partiel. Aucun signal ne demande vérification dans les éléments accessibles.
- 🟠 **À vérifier** · Une observation demande du contexte ou une autorisation mérite confirmation. Une trace ne prouve aucun envoi.
- 🔴 **Problème** · Deux règles du fichier hosts se contredisent pour le même domaine et la même famille d’adresses.
- ⚪ **Non concluant** · Trop peu de données ont pu être lues pour tirer une conclusion.

Les contrôles désactivés restent hors du périmètre choisi.

La ligne **s-cdn.anthropic.com** mène à la rubrique 4. Elle indique les redirections IPv4 et IPv6 trouvées dans hosts. L’absence de règle reste neutre. L’outil ne modifie pas le réseau, ne compte pas les tentatives de connexion et ne déduit aucun transfert de données de ces règles.

La case **Je confirme avoir choisi ces droits** se trouve en haut du cadre **Droits à confirmer**, au-dessus de la liste des autorisations. Les droits restent visibles en rubrique 10. Quand ils sont le seul motif d’alerte, le tampon passe au vert. La mention « Contrôle partiel » reste visible si nécessaire. Une modification des droits reconnus demande une nouvelle confirmation.

L’application mémorise uniquement une empreinte de la configuration des droits pour votre compte sur ce Mac. Décochez la case ou choisissez **Oublier la confirmation des droits** à l’accueil. Les autorisations des agents restent inchangées.

Cliquez sur le logo pour ouvrir **À propos** et consulter la version, le numéro de compilation, la date et l’auteur.

**Activer tous les tests** coche les quatre contrôles facultatifs et affiche les options avancées. Vous pouvez ajuster votre sélection ou choisir **Tout décocher**. Seul **Lancer le diagnostic** démarre l’analyse du Mac.

Les jointures des emojis reconnus, comme 🏃‍♂️, ne déclenchent plus à elles seules une alerte dans les fichiers SKILL.md. Les autres caractères invisibles ciblés restent signalés.

Le bouton **Comment bloquer ce domaine ?** est accessible sous le tampon et dans la rubrique 4. Il ouvre une fiche hors ligne. Elle explique les effets possibles, les étapes manuelles, la vérification et le retour en arrière. Cette fiche ne demande aucun droit administrateur et ne modifie aucun réglage.

## Avant et après une mise à jour

1. Choisissez les contrôles utiles sur l’accueil. Les quatre options sont indépendantes et désactivées au départ. Les deux plus anciennes sont sous **Ressources et journaux avancés**.
2. Lancez le diagnostic et vérifiez **Portée et limites**. Dans **Enregistrer…**, sélectionnez **Relevé JSON pour comparaison…**. Choisissez un nouveau nom dans un dossier privé non synchronisé. Le rapport texte sert à la lecture.
3. Après la mise à jour, refaites le diagnostic avec les mêmes options, dans la même session. Cliquez sur **Comparer…** et ouvrez le relevé précédent. Pour deux fichiers déjà enregistrés, utilisez **Comparer deux relevés JSON…** à l’accueil, dans l’ordre avant puis après.
4. Vérifiez d’abord les sources lues. Une baisse peut venir d’un accès refusé ou d’un cache purgé. Des totaux identiques peuvent recouvrir des éléments différents. Si les options diffèrent, les compteurs ne sont pas comparés.

Les relevés utilisent le format JMC 1.7. Les anciens rapports texte et la sortie technique `--json` ne sont pas des relevés. Aucun historique automatique. L’enregistrement d’un résultat de comparaison produit un texte, sans modifier les deux relevés.

## Examiner les consignes et les droits

Utilisez **Vérifier un SKILL.md…** pour choisir un seul fichier local, sans diagnostic du Mac. Le contrôle automatique facultatif couvre les dossiers indiqués dans la fiche technique. Le diagnostic lit le texte sans exécuter les instructions. Le rapport groupe les signaux par famille et masque les noms et extraits. Pour isoler un doute, vérifiez un fichier à la fois.

Relisez les passages concernés dans un éditeur qui affiche les caractères invisibles. Un émoji, une citation ou un exemple de sécurité peuvent déclencher un signal. Pour un agent, vérifiez si vous avez voulu lui donner l’accès indiqué. Une permission déclarée ne prouve pas qu’elle a été utilisée. Aucun bouton ne modifie les droits des agents.

## Guide du menu Terminal

Dans l’application Mac, **Voir un exemple** présente des données fictives. Après un diagnostic, consultez **Portée et limites** pour connaître les sources qui ont pu être lues. Si vous refusez un accès, vous pouvez conserver un résultat partiel. Le menu **G** appartient à la version Terminal.

**Vous pouvez conserver Claude Desktop et ne rien changer à vos réglages.** Ce guide reprend les cinq rubriques du menu **G**. Leur consultation est facultative et ne déclenche aucune action. L’outil n’installe aucune mise à jour, n’efface aucune donnée et ne désinstalle aucune application.

Si vous devez préserver l’état du Mac pour un examen, laissez l’application, les journaux, les caches et les fichiers en place. Conservez le rapport dans un espace privé. Sur un Mac géré, consultez votre service informatique avant tout changement.

## 1. Conserver Claude Desktop et vérifier sa version

**Glistening Summit.** Une mention dans un journal peut subsister après une mise à jour. Pour rechercher aussi un marqueur et des formulations d’avertissement dans deux ressources de Claude Desktop, ajoutez `--ressources` dans Terminal. Cette option examine également certains fichiers de ChatGPT et de Codex. Elle peut prolonger la lecture. Elle ne permet pas de savoir si un texte a influencé un assistant.

**Pour les mises à jour, privilégiez la [page officielle de téléchargement de Claude Desktop](https://claude.ai/download)** ou la version proposée par votre service informatique. Si l’application est déjà ouverte, vous pouvez consulter **Claude → À propos de Claude**. Le rapport peut aussi afficher les versions de copies en cache ou dont l’identité reste à confirmer.

Avant une mise à jour, enregistrez votre travail et sauvegardez vos projets et les réglages des connecteurs locaux (MCP). La mise à jour peut fermer l’application et modifier certaines fonctions. Le retour à une version antérieure peut être difficile. Vérifiez ensuite les fonctions et connecteurs que vous utilisez.

En décembre 2026, [Anthropic a annoncé la fin d’un test de prévention de la fraude](https://support.claude.com/fr/articles/19289096-suppression-d-un-test-de-prevention-de-la-fraude-de-claude) et indiqué les versions suivantes pour le retrait du code de test.

| Canal | Version citée dans l’annonce |
| --- | --- |
| stable | 20.3155.2 |
| latest | 20.9373.0 |
| staggered | 19.39161.8 |

Ces versions constituent des repères historiques. Comparez uniquement les versions d’un même canal. Un numéro de version ou un nom de fichier local ne permet pas de savoir si le test a été exécuté sur ce Mac.

## 2. Données du navigateur

Vous pouvez conserver l’historique, les données de site et le cache. Si vous envisagez un effacement, examinez les conséquences de chaque choix séparément. Certaines modifications peuvent être irréversibles.

| Données | Conséquences possibles d’un effacement |
| --- | --- |
| Cookies et données de site | Déconnexion, perte de préférences ou de brouillons locaux. Se reconnecter ne les restaure pas toujours. Safari peut aussi affecter d’autres apps. |
| Historique | Les visites choisies peuvent disparaître du compte et des appareils synchronisés, y compris via iCloud. |
| Cache | L’opération peut toucher tous les sites du profil et entraîner de nouveaux téléchargements. Certains navigateurs regroupent le cache et les données de site. |

Vérifiez le profil actif et la synchronisation. Sauvegardez vos brouillons. Le navigateur peut présenter séparément les données de site, l’historique et le cache. Une entrée pour `claude.ai` et une entrée pour `s-cdn.anthropic.com` n’ont pas la même signification. La [rubrique 4](#4-comprendre-les-traces-web) précise comment les lire.

**Annulez** si le navigateur regroupe des entrées sous `anthropic.com` ou inclut d’autres sites, mots de passe ou formulaires que vous souhaitez conserver. Évitez les boutons « Tout supprimer » et les périodes globales pour une intervention ciblée.

Si vous choisissez de retirer certaines entrées, vérifiez la sélection avant confirmation. Les intitulés varient selon la version.

- **[Chrome et navigateurs Chromium](https://support.google.com/chrome/answer/95647?hl=fr)** — Dans **Paramètres → Confidentialité et sécurité → Cookies tiers**, ouvrez la liste des données et autorisations des sites. Retirez uniquement l’entrée visée. Pour les visites, recherchez le nom dans **Historique** et vérifiez le domaine de chaque ligne sélectionnée.
- **[Safari](https://support.apple.com/fr-fr/guide/safari/sfri11471/mac)** — Dans **Safari → Réglages → Confidentialité → Gérer les données du site web**, sélectionnez le site avant de cliquer sur **Supprimer**. Pour les visites, ouvrez **Historique → Afficher tout l’historique** et limitez l’effacement aux lignes choisies. [Vérifiez la synchronisation iCloud](https://support.apple.com/fr-fr/guide/safari/sfri47acf5d6/mac).
- **[Firefox](https://support.mozilla.org/fr/kb/effacer-cookies-donnees-site-firefox)** — Dans **Paramètres → Vie privée et sécurité**, cherchez la gestion des données par site. Vérifiez la sélection avant d’enregistrer les changements. Pour les visites, sélectionnez les lignes voulues dans **Historique → Afficher tout l’historique**.

Si vous acceptez qu’un vidage du cache touche plusieurs sites dans Chrome ou Firefox, ouvrez la boîte de suppression des données de navigation et cochez uniquement les fichiers en cache. En cas de doute sur la portée, annulez.

## 3. Autorisations, démarrage et extensions

**MCP et extensions.** MCP permet à un assistant d’utiliser des outils. Le diagnostic lit les déclarations du fichier principal de Codex. Une commande peut démarrer un programme local qui utilise le réseau. Une adresse de bouclage désigne ce Mac. Une autre adresse peut correspondre à un service interne. Aucun serveur n’est interrogé. Une extension activée peut proposer ses propres outils. Le script ne consulte pas le code des extensions.

**Interpréter les traces.** La recherche de réglages que l’on pourrait importer depuis Claude ou Cursor peut se terminer sans copier de données. Une ligne avec un compteur positif mérite d’être examinée localement. Évitez de publier le journal. Les noms de champs Git, MCP et matériels peuvent figurer dans du texte cité ou dans un composant commun à plusieurs plateformes.

**Deux lectures au choix.** Dans Terminal, ajoutez `--ressources` pour examiner certains fichiers des applications ou `--base-journaux` pour obtenir les compteurs de la base de journaux de Codex. Les deux options fonctionnent ensemble. Vous pouvez aussi les omettre et garder les applications ouvertes.

**ChatGPT et Codex.** Un réglage « non précisé » signifie que le script n’a trouvé aucune déclaration reconnue dans le fichier local. Le diagnostic ne vérifie pas les réglages effectifs. Il compte les dossiers de points de contrôle sans en ouvrir le contenu. Aucun redémarrage ni changement de configuration n’est nécessaire. Gardez les journaux et la configuration pour vous.

**Avant tout changement**, tenez compte des fonctions qui en dépendent. Un droit retiré peut empêcher le partage d’écran ou l’accès au microphone ou à des fichiers. Désactiver le démarrage automatique peut obliger à lancer Claude manuellement. Désactiver une extension interrompt son intégration. La supprimer peut effacer ses réglages.

Vous pouvez consulter ces réglages manuellement sans les modifier. Le diagnostic ne lit pas les autorisations de confidentialité de macOS et ne vérifie pas si une extension du navigateur est active.

- [Réglages Système → Confidentialité et sécurité](https://support.apple.com/fr-fr/guide/mac-help/mchl211c911f/mac) — Vérifiez Accessibilité, Surveillance de l’entrée, Enregistrement de l’écran, Microphone, Fichiers et dossiers, Automatisation et Accès complet au disque.
- [Réglages Système → Général → Ouverture et extensions](https://support.apple.com/fr-fr/guide/mac-help/mtusr003/mac) — Examinez les éléments d’ouverture et les tâches en arrière-plan.
- **Extensions du navigateur** — Vérifiez si l’extension est active. Un fichier de liaison (`NativeMessagingHosts`) peut subsister seul.

Si vous décidez de modifier un réglage, notez sa valeur initiale. Changez un seul élément identifié, vérifiez la fonction concernée et rétablissez la valeur précédente si nécessaire. Laissez intacts les réglages gérés et les extensions VS Code. Faites examiner tout agent ou fichier de liaison inconnu.

## 4. Comprendre les traces web

**Titres et Sift.** Le rapport distingue le libellé « Claude » d’autres valeurs possibles dans certaines adresses d’images en cache. Les valeurs sont masquées. Évitez de partager les adresses originales, même sous forme de capture d’écran.

La [documentation réseau d’Anthropic](https://code.claude.com/docs/fr/desktop) cite `s-cdn.anthropic.com` parmi les hôtes utilisés par Claude Desktop. Ce nom seul ne révèle ni l’application à l’origine du chargement ni sa finalité. Un navigateur peut enregistrer des traces lors de l’affichage d’une page web.

| Élément du rapport | Ce qu’il indique |
| --- | --- |
| Ligne d’historique pour `claude.ai` | Une adresse de page a été enregistrée. Elle ne suffit pas à établir une requête vers `s-cdn.anthropic.com`. |
| Mention ou propriété réseau pour `s-cdn.anthropic.com` | Un fichier local fait référence à cet hôte. Il peut ne contenir aucune requête individuelle. |
| Clé de cache pour cet hôte | Une adresse de ressource enregistrée désigne cet hôte. Seuls certains formats de cache fournissent aussi des métadonnées de réponse lisibles. |
| Réponse HTTP 2xx en cache | Le diagnostic a reconnu un code de succès dans une entrée du cache Chromium. Pour un GIF, il peut aussi relever des dimensions de 1 × 1 pixel. Ces dimensions ne précisent pas la finalité de la ressource. |

Ces observations peuvent se recouper. Une seule entrée de cache peut alimenter plusieurs compteurs. Les dates affichées correspondent à la modification des fichiers de cache et peuvent différer de la date de la requête. Une entrée du fichier hosts décrit uniquement la configuration locale. L’outil la laisse inchangée et n’effectue aucun test réseau.

**Les traces web et les marqueurs d’Umber Finch sont distincts.** Pour Umber Finch, l’outil recherche certains noms de fichiers et une mention dans les journaux locaux de l’application. Ces observations ne permettent de conclure ni à une activation, ni à une collecte, ni à une transmission. L’absence de résultat ne permet pas d’exclure une activité ancienne.

### Comment bloquer ce domaine ?

Cette option est facultative. Le bouton sous le tampon ou dans la rubrique 4 ouvre uniquement une fiche d’information. L’application ne lance aucune commande de blocage. Une redirection dans `/etc/hosts` concerne tous les utilisateurs de ce Mac. Certaines ressources de Claude pourraient ne plus se charger. Seul le nom exact indiqué est visé.

1. Consultez la rubrique 4 d’un diagnostic réel. Si une règle existe déjà, si le contrôle est incomplet ou si votre Mac est géré, demandez conseil au service informatique. Si vous n’êtes pas sûr de pouvoir modifier et restaurer ce fichier système, laissez-le intact.
2. Si vous administrez ce Mac et souhaitez poursuivre, sauvegardez d’abord `/etc/hosts` dans un emplacement privé. Dans le Finder, appuyez sur **⇧⌘G** et saisissez `/etc`. Ouvrez `hosts` avec un éditeur de texte brut autorisé à modifier ce fichier. Si l’éditeur propose de créer une copie, arrêtez-vous.
3. Ajoutez uniquement les deux lignes suivantes à la fin du fichier. Gardez les autres entrées intactes et enregistrez sous le nom d’origine, sans extension. Ces lignes ne sont pas des commandes à exécuter.

```text
0.0.0.0  s-cdn.anthropic.com
::       s-cdn.anthropic.com
```

**Vérification et retour en arrière** — Relancez le diagnostic et vérifiez les deux redirections IPv4 et IPv6 dans la rubrique 4. Pour annuler, retirez uniquement les deux lignes que vous venez d’ajouter, enregistrez puis relancez le diagnostic pour confirmer leur absence. Les caches, les connexions déjà ouvertes ou un autre mécanisme de résolution DNS peuvent limiter l’effet de cette règle. L’inspecteur ne mesure aucune tentative de connexion. Pour le format du fichier, consultez le manuel macOS `man 5 hosts`.

## 5. Si vous avez déjà décidé de ne plus utiliser Claude Desktop

**Aucun résultat du diagnostic ne justifie à lui seul une désinstallation.** Si vous hésitez, laissez l’application et ses données en place. La rubrique 1 permet de vérifier sa version.

### A. Application

**Conséquences possibles.** Toutes les personnes qui utilisent cette copie en perdront l’accès. Des connecteurs peuvent cesser de fonctionner. Quitter sans enregistrer peut faire perdre du travail. Le compte en ligne, l’abonnement et les données distantes restent distincts. Des données locales peuvent subsister. Un retour en arrière peut nécessiter une réinstallation et la restauration des réglages.

Si le retrait est déjà décidé, vérifiez les utilisateurs concernés, les connecteurs et la sauvegarde des projets et réglages. Confiez toute copie gérée au service informatique. Si l’application est absente, inutile de la réinstaller.

Pour une copie personnelle, après sauvegarde, quittez Claude avec **⌘Q**. Vérifiez l’identité de `Claude.app` dans `/Applications` ou `~/Applications`. Si un utilitaire de désinstallation est fourni, examinez ses options. Annulez s’il efface aussi des données sans votre accord. À défaut, placez uniquement l’application dans la corbeille, sans la vider. [Procédure Apple](https://support.apple.com/fr-fr/102610)

**Vous pouvez vous arrêter ici.** Le retrait de l’application et l’effacement de ses données locales sont deux décisions distinctes.

### B. Données locales, décision séparée

**Des projets, sessions, réglages et accès aux connecteurs peuvent être perdus définitivement.** Les fichiers de configuration comme `claude_desktop_config.json` sont confidentiels. Préservez les journaux et les fichiers `umber-finch*.json` utiles à une analyse. Une intervention locale n’efface rien de ce qu’un service aurait déjà reçu.

Après décision distincte et sauvegarde vérifiée, ces chemins servent uniquement à repérer les éléments. Dans le Finder, **⇧⌘G** ouvre « Aller au dossier ». Le signe `~` désigne votre dossier personnel.

```text
~/Library/Application Support/Claude
~/Library/Preferences/com.anthropic.claudefordesktop.plist
~/Library/Caches/com.anthropic.claudefordesktop
~/Library/Caches/com.anthropic.claudefordesktop.ShipIt
~/Library/Caches/Claude
~/Library/HTTPStorages/com.anthropic.claudefordesktop
~/Library/HTTPStorages/com.anthropic.claudefordesktop.binarycookies
~/Library/WebKit/com.anthropic.claudefordesktop
~/Library/Saved Application State/com.anthropic.claudefordesktop.savedState
```

Vérifiez l’origine et le contenu de chaque élément. Conservez les projets partagés, les réglages MCP, les accès API, Claude Code (`~/.claude`), VS Code et ses extensions. Ne déplacez jamais en bloc le dossier `Application Support/Claude` ou un dossier parent.

Pour les seuls éléments retenus, privilégiez un déplacement réversible vers un espace chiffré autorisé. Notez leur chemin initial pour pouvoir les restaurer, application fermée. Vous pouvez ensuite comparer deux diagnostics. Un journal conservé peut toujours produire un indice.

## Pour aller plus loin

Les analyses indépendantes [d’Objective-See](https://objective-see.org/blog/blog_0x8B.html) et [de LayoutXML](https://github.com/LayoutXML/Umber-Finch-check#what-it-looks-for) décrivent des observations sur certaines versions. La [fiche technique](technical.fr.md) détaille les contrôles et leurs limites.

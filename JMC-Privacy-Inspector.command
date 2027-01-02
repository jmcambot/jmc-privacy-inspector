#!/usr/bin/perl -T
# JMC Privacy Inspector • Jean-Michel Cambot • SPDX-License-Identifier: MIT
# Read-only scans. Only an explicit report request creates a new file.
# No DNS queries, HTTP requests or launching the apps being inspected.
use strict;
use warnings;
use utf8;
use Fcntl qw(:DEFAULT O_NOFOLLOW);
use Errno qw(ENOENT ENOTDIR);
use POSIX qw(strftime);
use JSON::PP ();
use Socket qw(AF_INET AF_INET6 inet_pton);
BEGIN {
    $ENV{PATH}='/usr/bin:/bin:/usr/sbin:/sbin';
    delete @ENV{qw(IFS CDPATH ENV BASH_ENV PERL5OPT PERL5LIB PERLLIB SQLITE_HISTORY)};
}
use constant VERSION_DIAG => '1.7.1';
my $host = 's-cdn.anthropic.com';
my $origin = qr{\Ahttps?://s-cdn\.anthropic\.com\.?(?::[0-9]{1,5})?(?:[/?#]|\z)}i;
my $magic = pack('H*','305c72a71b6dfbfc');
my $endmagic = pack('H*','d8410d97456ffaf4');
my $MiB = 1024*1024;
our ($R,$src,$root,$home,$lib,$fake,$interactive,%dirs,%visited);
our $resources=0;
our $logdb=0;
our $lang='en';
sub msg { return $lang eq 'fr' ? $_[1] : $_[0]; }

# Keep JSON source keys stable across languages and existing installations.
my %source_en=(
    'Applications de la session' => 'User applications',
    'Cache de mise à jour' => 'Update cache',
    'Agents de la session' => 'User launch agents',
    'Démarrage du système' => 'System startup',
    'Processus macOS' => 'macOS processes',
);
sub source_name {
    my ($key)=@_;
    return $lang eq 'en' ? ($source_en{$key}//$key) : $key;
}

my %labels=(
    SK_BIDI => ['Bidirectional text controls','Contrôles du sens de lecture'],
    SK_INVISIBLE => ['Invisible characters','Caractères invisibles'],
    SK_OVERRIDE => ['Wording about ignoring prior instructions','Demande d’ignorer des consignes précédentes'],
    SK_SECRET => ['Wording about sending secrets','Formulations évoquant un envoi de secrets'],
    SK_PIPE => ['Download piped into a shell','Téléchargement envoyé à un interpréteur de commandes'],
    AG_BYPASS => ['Permission prompts bypassed by default','Contournement des confirmations par défaut'],
    AG_FULL => ['Full access profile','Profil d’accès complet'],
    AG_APPROVAL => ['Approval prompts disabled (sandbox still applies)','Aucune demande de confirmation (le bac à sable reste applicable)'],
    AG_EDIT => ['Workspace writes or automatic edits','Écriture dans l’espace de travail ou modifications automatiques'],
    AG_NETWORK => ['Network enabled in workspace-write mode','Réseau autorisé en mode workspace-write'],
    AG_WIDE => ['Broad shell or write rules','Règles larges de commande ou d’écriture'],
    AG_ALLOW => ['Allow rules','Règles d’autorisation'],
    AG_DENY => ['Deny or exclusion rules','Règles de refus ou d’exclusion'],
    AG_RESTRICT => ['Standard or restrictive settings','Réglages standard ou restrictifs'],
    AG_HOOK => ['Hook event groups','Groupes de déclencheurs automatiques'],
    AG_CUSTOM => ['Other mode or named profile, review locally','Autre mode ou profil nommé, à vérifier localement'],
    MCP_PROCESS => ['Local commands', 'Commandes locales'],
    MCP_LOOP => ['Loopback addresses', 'Adresses de ce Mac (bouclage)'],
    MCP_HTTPS => ['Other HTTPS addresses', 'Autres adresses HTTPS'],
    MCP_HTTP => ['Other HTTP addresses', 'Autres adresses HTTP'],
    MCP_OFF => ['Explicitly disabled entries', 'Entrées explicitement désactivées'],
    MCP_UNKNOWN => ['Unclassified entries', 'Entrées non classées'],
    PLUGIN_ON => ['Extensions explicitly enabled', 'Extensions explicitement activées'],
    IMP_LINE => ['Import module mentions', 'Mentions du module d’importation'],
    IMP_OK => ['Lines with a successful detection status', 'Lignes de détection avec statut de réussite'],
    IMP_ZERO => ['Lines with only zero Claude or Cursor counters', 'Lignes avec compteurs Claude ou Cursor tous nuls'],
    IMP_POS => ['Lines with a positive Claude or Cursor counter', 'Lignes avec un compteur Claude ou Cursor positif'],
    LOG_META => ['Turn metadata field', 'Champ de métadonnées de requête'],
    LOG_GIT => ['Git URL or commit field', 'Champ d’adresse Git ou de commit'],
    LOG_PAIR => ['Git field and MCP marker on one line', 'Champ Git et marqueur MCP sur la même ligne'],
    LOG_ID => ['Installation ID field', 'Champ d’identifiant d’installation'],
    LOG_HW => ['Hardware identifier term', 'Terme lié à un identifiant matériel'],
    LOG_ATTEST => ['Attestation term', 'Terme d’attestation'],
    LOG_WIN => ['Windows UserAssist or serial number term', 'Terme Windows lié à UserAssist ou au numéro de série'],
    LOG_DIFF_FAIL => ['Git diff analytics lines with a failure flag', 'Lignes d’analyse des différences Git avec indicateur d’échec'],
    WIN_FILE => ['File named user-assist.json', 'Fichier nommé user-assist.json'],
    RES_META => ['Turn metadata field', 'Champ de métadonnées de requête'],
    RES_GIT => ['Git URL or commit field', 'Champ d’adresse Git ou de commit'],
    RES_MCP => ['MCP tool call term', 'Terme d’appel d’outil MCP'],
    RES_ID => ['Installation ID field', 'Champ d’identifiant d’installation'],
    RES_IMPORT => ['External agent import term', 'Terme d’importation depuis un autre assistant'],
    RES_HW => ['Serial number or platform UUID term', 'Référence à un numéro de série ou à un UUID de plateforme'],
    RES_ATTEST => ['Attestation term', 'Terme d’attestation'],
    RES_WIN => ['Windows UserAssist or serial number term', 'Terme Windows lié à UserAssist ou au numéro de série'],
    RES_DEFAULT => ['Analytics default option', 'Option de statistiques par défaut'],
    RES_DIFF => ['Git diff analytics term', 'Terme d’analyse des différences Git'],
    DB_META => ['Rows with a metadata field', 'Lignes avec champ de métadonnées'],
    DB_PAIR => ['MCP rows with a Git field', 'Lignes MCP avec champ Git'],
    DB_IMPORT => ['Rows mentioning the import module', 'Lignes mentionnant le module d’importation'],
    DB_HW => ['Rows mentioning hardware identifiers', 'Lignes mentionnant des identifiants matériels'],
    DB_DIFF => ['Rows with a Git diff analytics term', 'Lignes avec terme d’analyse des différences Git'],
    SIFT_SCRIPT => ['Cached address matching the Sift script path', 'Adresse en cache correspondant au chemin du script Sift'],
    SIFT_IMAGE => ['Cached address matching a Sift image path', 'Adresse en cache correspondant au chemin d’une image Sift'],
    TITLE_FIELD => ['Possible title in a cached Sift URL (value omitted)', 'Titre possible dans une adresse Sift en cache (valeur masquée)'],
    TITLE_GENERIC => ['Generic Claude label in a cached Sift URL', 'Libellé générique Claude dans une adresse Sift en cache'],
    TITLE_2XX => ['Possible title field with a cached 2xx response', 'Champ de titre possible avec réponse 2xx en cache'],
    GS_LOG => ['Glistening Summit name in a Claude log', 'Nom Glistening Summit dans un journal de Claude'],
    GS_RESOURCE => ['Glistening Summit name in a resource', 'Nom Glistening Summit dans une ressource'],
    NOTICE_TEXT => ['Wording consistent with an anti-fraud notice', 'Formulation compatible avec un avertissement antifraude'],
    CX_LOCAL => ['Logs mentioning turn_diff_analytics', 'Journaux mentionnant turn_diff_analytics'],
    CX_EVENT => ['Logs mentioning codex_turn_diff_event', 'Journaux mentionnant codex_turn_diff_event'],
    CX_SNAPSHOT => ['Local checkpoint directories', 'Dossiers de points de contrôle locaux'],
    UF_BIN => ['File named umber-finch.bin', 'Fichier nommé umber-finch.bin'],
    UF_INIT => ['File named umber-finch.json', 'Fichier nommé umber-finch.json'],
    UF_2 => ['File named umber-finch-2.json', 'Fichier nommé umber-finch-2.json'],
    UF_3 => ['File named umber-finch-3.json', 'Fichier nommé umber-finch-3.json'],
    UF_WORKER => ['Claude log mentioning the start of an Umber Finch process',
        'Journal de Claude mentionnant le démarrage d’un processus Umber Finch'],
    UF_OTHER => ['Similar filename, purpose unknown',
        'Nom de fichier similaire, fonction inconnue'],
    WEB_KEY => ['Cache key targeting this host',
        'Clé de cache pour cet hôte'],
    WEB_RESPONSE => ['Cached HTTP 2xx response in Chromium',
        'Réponse HTTP 2xx dans une entrée de cache Chromium'],
    WEB_PIXEL => ['Of those, GIF headers indicating a 1 × 1 pixel image',
        'Dont en-têtes GIF indiquant une image de 1 × 1 pixel'],
    WEB_PARTITION => ['Keys with claude.ai in the site context',
        'Dont clé avec claude.ai comme site de contexte'],
    WEB_STATE => ['Saved network properties for the host',
        'Propriétés réseau du serveur conservées'],
    WEB_HISTORY => ['URL for this host in a history database',
        'Adresse de cet hôte dans une base d’historique'],
    WEB_APPLE => ['Apple cache key for this host',
        'Clé de cache Apple correspondant à cet hôte'],
    WEB_FIREFOX => ['Firefox cache metadata for this host',
        'Métadonnées de cache Firefox pour cet hôte'],
    WEB_LOG => ['Domain mentioned in a Claude log',
        'Mention du domaine dans un journal de Claude'],
    WEB_TEXT => ['Unattributed mention in network data',
        'Mention non attribuée dans des données réseau'],
    SITE => ['claude.ai in history, counted separately from the subdomain',
        'Présence de claude.ai dans l’historique, distincte du sous-domaine'],
    APP => ['Claude Desktop application detected',
        'Application Claude Desktop repérée'],
    UPDATE => ['Possible Claude copy in the update cache',
        'Copie possible de Claude dans le cache de mise à jour'],
    APP_NAME => ['Claude application name found, identity unverified',
        'Nom d’application Claude repéré, identité non vérifiée'],
    RUNNING => ['Process associated with Claude Desktop',
        'Processus lié à Claude Desktop observé'],
    DATA => ['Claude Desktop folders or preferences',
        'Dossiers ou préférences de Claude Desktop'],
    LAUNCH => ['Reference to Claude Desktop in a startup file',
        'Référence à Claude Desktop dans un fichier de démarrage'],
    BRIDGE => ['Browser messaging file pointing to Claude Desktop',
        'Fichier de liaison du navigateur avec Claude Desktop'],
    EXT => ['Claude browser extension folder, activation unknown',
        'Dossier de l’extension Claude pour navigateur, activation inconnue'],
    HOSTS_V4 => ['Local IPv4 redirection in hosts',
        'Redirection IPv4 locale dans hosts'],
    HOSTS_V6 => ['Local IPv6 redirection in hosts',
        'Redirection IPv6 locale dans hosts'],
    HOSTS_OTHER => ['Other hosts entry, review needed',
        'Autre redirection dans hosts, à examiner'],
);
my %reasons=(
    inventory => ['MCP or plugin entry not fully classified', 'Entrée MCP ou extension non classée avec certitude'],
    config => ['Settings syntax not covered or ambiguous', 'Syntaxe de configuration non couverte ou ambiguë'],
    access => ['Access denied or read failed',
        'Accès refusé ou lecture impossible'],
    changing => ['File changed or disappeared during the scan',
        'Fichier disparu ou modifié en cours de lecture'],
    symlink => ['Symbolic link skipped',
        'Lien symbolique exclu'],
    format => ['Unreadable or unknown format',
        'Format illisible ou non reconnu'],
    size => ['Read limit exceeded',
        'Taille dépassant la limite de lecture'],
    wal => ['Nonempty SQLite journal, recent changes may be missing',
        'Journal SQLite non vide, changements récents non couverts'],
    sqlite => ['Unreadable database or unknown schema',
        'Base SQLite illisible ou schéma inconnu'],
    process => ['Process list unavailable',
        'Liste des processus indisponible'],
    hosts => ['Cannot read the hosts file',
        'Fichier hosts indisponible'],
    gzip => ['Unreadable compressed log',
        'Journal compressé illisible'],
    identity => ['Cannot read application identifier',
        'Identifiant d’application non lisible'],
    version => ['Cannot read application version',
        'Version de l’application non lisible'],
    limit => ['Scan incomplete, safety limit reached',
        'Parcours incomplet, limite de sécurité atteinte'],
);
sub language {
    my ($requested)=@_;
    return $requested if $requested eq 'en' || $requested eq 'fr';
    for my $var (qw(LC_ALL LC_MESSAGES LANG)) {
        my $locale=$ENV{$var}//'';
        next if !$locale || $locale =~ /^(?:C|POSIX)(?:\.|$)/i;
        return 'fr' if $locale =~ /^fr(?:[_\-.@]|$)/i;
        return 'en' if $locale =~ /^[a-z]{2,3}(?:[_\-.@]|$)/i;
    }
    # Finder launches can lack a usable POSIX locale. Read only the first
    # language code. Never store preferences in a report or execute their text.
    if ($^O eq 'darwin') {
        my $prefs=tool('/usr/bin/defaults','read','-g','AppleLanguages')//'';
        return 'fr' if $prefs =~ /\A\s*\(\s*"?fr(?:[-_",\s)]|\z)/i;
    }
    return 'en';
}

sub findit {
    my ($code,$n)=@_; $n=1 unless defined $n;
    $R->{findings}{$code}{$src}+=$n if $n>0;
}
sub issue { $R->{warnings}{$_[0]}{$src}++; return; }
sub covered { $R->{coverage}{$_[0]}++; }
sub progress { print STDERR "  $_[0]\n" if $interactive; }
sub total {
    my ($r,$code)=@_; my $n=0;
    $n+=$_ for values %{$r->{findings}{$code}||{}};
    return $n;
}
# N'accepter que les emplacements fixes parcourus depuis les racines locales.
# Aucun lien de dossier n'est suivi. Les chemins lus ne sont jamais imprimés.
sub kind {
    my ($p)=@_;
    return $dirs{$p} if exists $dirs{$p};
    return 'd' if $p eq '' || $p eq '/';
    my $parent=substr($p,0,rindex($p,'/'));
    return '' unless kind($parent) eq 'd';
    my @s=lstat($p);
    if (!@s) {
        issue('access') unless $! == ENOENT || $! == ENOTDIR;
        return '';
    }
    if (-l _) {issue('symlink');return '';}
    if (-d _) { $dirs{$p}='d'; return 'd'; }
    return -f _ ? 'f' : '';
}
sub names {
    my ($p)=@_;
    return () unless kind($p) eq 'd';
    opendir(my $dh,$p) or do {issue('access');return ()};
    my @names=grep { $_ ne '.' && $_ ne '..' } readdir($dh);
    closedir $dh;
    return @names;
}
sub reader {
    my ($p)=@_;
    return unless kind($p) eq 'f';
    sysopen(my $f,$p,O_RDONLY|O_NOFOLLOW|O_NONBLOCK) or return issue($! == ENOENT?'changing':'access');
    binmode $f;
    return issue('access') unless -f $f;
    return $f;
}
sub small {
    my ($p,$lim)=@_;my $f=reader($p) or return;
    return issue('size') if -s $f > $lim;
    my $n=read($f,my $buf,$lim+1);
    return issue('access') unless defined $n;
    return issue('size') if $n>$lim;
    return $buf;
}
# Seuls des utilitaires Apple à chemins fixes reçoivent des arguments séparés.
# Pas de shell. Pour les bases, SQLite ne reçoit que des requêtes agrégées.
sub tool {
    my ($bin,@args)=@_;
    return unless -x $bin;
    my @safe;
    for my $arg (@args) {
        return unless defined $arg && $arg =~ /\A([^\0\r\n]+)\z/;
        push @safe,$1;
    }
    my $pid=open(my $pipe,'-|');return unless defined $pid;
    unless ($pid) {
        open(STDERR,'>','/dev/null') or POSIX::_exit(125);
        open(STDIN,'<','/dev/null') or POSIX::_exit(125);
        $ENV{LC_ALL}='C';
        $ENV{HOME}='/var/empty' unless $bin eq '/usr/bin/defaults';
        alarm 20;
        exec {$bin} $bin,@safe or POSIX::_exit(126);
    }
    my $out='';
    while (read($pipe,my $part,65536)) {
        $out.=$part;
        if (length($out)>8*$MiB) {close $pipe;return;}
    }
    close $pipe or return;
    return $out;
}
# Local markers only. Never return captured text, titles or setting values.
sub title_marker {
    my ($url)=@_;
    findit('SIFT_SCRIPT') if $url =~ m{\Ahttps?://s-cdn\.anthropic\.com\.?(?::\d{1,5})?/s\.js(?:[?#]|\z)}i;
    findit('SIFT_IMAGE') if $url =~ m{\Ahttps?://s-cdn\.anthropic\.com\.?(?::\d{1,5})?/images/[0-9]+\.gif(?:[?#]|\z)}i;
    return unless $url =~ m{\Ahttps?://s-cdn\.anthropic\.com\.?(?::\d{1,5})?/images/[0-9]+\.gif\?([^#]*)}i;
    my $query=$1;
    return unless $query =~ /(?:\A|&)(?:t|%74)=([^&]+)/;
    my $field=$1;
    return if $field =~ /\A(?:\+|%20)*\z/;
    return $field =~ /\A(?:\+|%20)*Claude(?:\+|%20)*\z/i ? 'TITLE_GENERIC' : 'TITLE_FIELD';
}

# Streaming literal matches. Data under inspection never supplies patterns or instructions.
sub match_stream {
    my ($path,$limit,$patterns,$counts)=@_;
    my ($pending,$discard)=('',0);
    my $f=reader($path) or return;
    if (-s $f > $limit) {issue('size');return;}
    my ($size,$tail)=(0,'');
    my %seen;
    while (1) {
        my $n=read($f,my $buf,256*1024);
        return issue('access') unless defined $n;
        last unless $n;
        if (($size+=$n)>$limit) {issue('size');return;}
        if ($counts) {
            my @lines=split /\n/,$buf,-1;
            my $last=pop @lines;
            for my $line (@lines) {
                if (!$discard) {
                    if (length($pending)+length($line)>$MiB) {issue('size');}
                    else {codex_line($pending.$line,$counts);}
                }
                ($pending,$discard)=('',0);
            }
            if (!$discard) {
                $pending.=$last;
                if (length($pending)>$MiB) {issue('size');($pending,$discard)=('',1);}
            }
        }
        my $chunk=$tail.$buf;
        for my $tag (keys %$patterns) {
            $seen{$tag}=1 if index($chunk,$patterns->{$tag})>=0;
        }
        $tail=substr($chunk,-160);
    }
    codex_line($pending,$counts) if $counts && length($pending);
    return \%seen;
}

sub resource_marks {
    my ($base)=@_;
    for my $name ('Resources/ion-dist.asar','Frameworks/libScripText.dylib') {
        my $seen=match_stream("$base/$name",256*$MiB,{
            GS_RESOURCE=>'cai_glistening_summit',
            notice=>'fraud evasion guide',
            context=>'Anti-fraud', qualifier=>'bot detection',
        }) or next;
        covered('resources');
        findit('GS_RESOURCE') if $seen->{GS_RESOURCE};
        findit('NOTICE_TEXT') if $seen->{notice} && $seen->{context} && $seen->{qualifier};
    }
}

# Parse only unambiguous declarations, not arbitrary TOML. Reject ambiguous
# constructs instead of treating code examples in multiline strings as settings.
sub preferences {
    my ($path)=@_;
    my $data=small($path,$MiB);
    return unless defined $data;
    covered('config');
    inventory($data);
    my $section='';
    my %settings;
    my $unclear=sub {issue('config');$R->{preferences}={status=>'unknown'};};
    return $unclear->() if $data =~ /"""|'''|\x00/;
    for (split /\n/,$data) {
        s/^\s+|\s+$//g;
        next if !length || /^#/;
        if (/^\[\[\s*[A-Za-z0-9_.-]+\s*\]\]\s*(?:#.*)?$/) {
            $section='other';
            next;
        }
        if (/^\[/) {
            return $unclear->() unless /^\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$/;
            $section=$1;
            return $unclear->() if $section =~ /^["'](?:analytics|otel)/;
            next;
        }
        next if length($section) && $section ne 'analytics' && $section ne 'otel';
        my $s=$_;
        $s="$section.$s" if length $section;
        return $unclear->() if $s =~ /^["'](?:analytics|otel)/;
        next unless $s =~ /^(analytics|otel)\b/;
        return $unclear->() unless $s =~ /^(analytics|otel)\s*\.\s*([a-z_]+)\s*=\s*(.*?)\s*$/;
        my ($area,$key,$rhs)=($1,$2,$3);
        next if $area eq 'otel' && $key !~ /^(?:exporter|metrics_exporter|trace_exporter)$/;
        return $unclear->() if exists $settings{$key};
        if ($area eq 'analytics') {
            return $unclear->() unless $key eq 'enabled' && $rhs =~ /^(true|false)\s*(?:#.*)?$/;
            $settings{$key}=$1 eq 'true'?'on':'off';
        } elsif ($rhs =~ /^(['"])none\1\s*(?:#.*)?$/) {
            $settings{$key}='none';
        } elsif ($rhs =~ /^(['"])statsig\1\s*(?:#.*)?$/ && $key eq 'metrics_exporter') {
            $settings{$key}='statsig';
        } elsif ($rhs =~ /^\{\s*["']?otlp-(?:http|grpc)["']?\s*=.*\}\s*$/) {
            $settings{$key}='custom';
        } else {return $unclear->();}
    }
    $R->{preferences}={status=>'read',map {$_=>($settings{$_}//'unset')} qw(enabled exporter trace_exporter metrics_exporter)};
}

# Only literal transport declarations are classified. Never resolve a host,
# expand a variable, start a process or retain a server name in the report.
sub transport {
    my ($u)=@_;
    return 'MCP_UNKNOWN' unless $u =~ m{\A(https?)://(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([0-9]{1,5}))?(?:[/?#][^\s]*)?\z}i;
    my ($scheme,$h,$port)=(lc($1),lc($2),$3);
    return 'MCP_UNKNOWN' if defined($port) && (!$port || $port>65535);
    $h =~ s/\.\z//;
    return 'MCP_LOOP' if $h eq 'localhost' || $h =~ /\.localhost\z/;
    if ($h =~ /^\[(.+)\]$/) {
        my $a=inet_pton(AF_INET6,$1);
        return 'MCP_UNKNOWN' unless defined $a;
        return 'MCP_LOOP' if $a eq ("\0"x15)."\1" || substr($a,0,13) eq ("\0"x10)."\xff\xff\x7f";
    } elsif ($h =~ /^[0-9.]+$/) {
        my $a=inet_pton(AF_INET,$h);
        return 'MCP_UNKNOWN' unless defined $a;
        return 'MCP_LOOP' if ord($a)==127;
    } elsif ($h !~ /^[a-z0-9][a-z0-9._-]*$/ || $h =~ /\.\./) {
        return 'MCP_UNKNOWN';
    }
    return $scheme eq 'https'?'MCP_HTTPS':'MCP_HTTP';
}
sub inventory {
    my ($data)=@_;
    my $bad=sub { issue('inventory'); };
    return $bad->() if $data =~ /"""|'''|\x00/;
    my ($area,$name)=('root','');
    my (%items,%defined);
    my $key=qr/(?:[A-Za-z0-9_-]+|"[^"\\\r\n]+"|'[^'\r\n]+')/;
    for (split /\n/,$data) {
        s/^\s+|\s+$//g;
        next if !length || /^#/;
        if (/^\[/) {
            ($area,$name)=('other','');
            if (/^\[\s*(mcp_servers|plugins)\s*\.\s*($key)\s*\]\s*(?:#.*)?$/) {
                ($area,$name)=($1,$2);
                $name=~s/^["']|["']$//g;
                return $bad->() if $defined{$area}{$name}++;
                $items{$area}{$name}||={};
            } elsif (/^\[\s*(mcp_servers|plugins)\s*\]\s*(?:#.*)?$/) {
                $area=$1;
            } elsif (/^\[\s*(?:mcp_servers|plugins)\s*\.\s*$key\s*\.\s*$key(?:\s*\.\s*$key)*\s*\]\s*(?:#.*)?$/) {
                next; # env or headers, never inspect their contents
            } elsif (/^\[+\s*["']?(?:mcp_servers|plugins)\b/ || !/^\[.+\]\s*(?:#.*)?$/) {
                return $bad->();
            }
            next;
        }
        next if $area eq 'other';
        my ($type,$id,$line)=($area,$name,$_);
        if ($area eq 'root') {
            next unless /^["']?(?:mcp_servers|plugins)\b/;
            return $bad->() unless /^(mcp_servers|plugins)\s*\.\s*(.+)$/;
            ($type,$line)=($1,$2);
        }
        if (!length $id) {
            return $bad->() unless $line =~ /^($key)\s*\.\s*(.+)$/;
            ($id,$line)=($1,$2);
            $id=~s/^["']|["']$//g;
        }
        next unless $line =~ /^["']?(?:command|url|enabled)\b/;
        return $bad->() unless $line =~ /^(command|url|enabled)\s*=\s*(.+)$/;
        my ($k,$v)=($1,$2);
        my $entry=($items{$type}{$id}||={});
        return $bad->() if exists $entry->{$k};
        if ($k eq 'enabled') {
            return $bad->() unless $v =~ /^(true|false)\s*(?:#.*)?$/;
            $entry->{$k}=$1;
        } elsif ($v =~ /^(?:"([^"\\]+)"|'([^']+)')\s*(?:#.*)?$/) {
            my $value=$1//$2;
            $entry->{$k}= $k eq 'url' ? transport($value) :
                ($value =~ /\S/ ? 'MCP_PROCESS' : 'MCP_UNKNOWN');
        } else { $entry->{$k}='MCP_UNKNOWN'; }
    }
    covered('inventory');
    for my $item (values %{$items{mcp_servers}||{}}) {
        covered('mcp_entries');
        if (($item->{enabled}//'') eq 'false') {findit('MCP_OFF');next;}
        my $kind=($item->{command} && $item->{url})?'MCP_UNKNOWN':
            ($item->{command}//$item->{url}//'MCP_UNKNOWN');
        issue('inventory') if $kind eq 'MCP_UNKNOWN';
        findit($kind);
    }
    for my $item (values %{$items{plugins}||{}}) {
        findit('PLUGIN_ON') if ($item->{enabled}//'') eq 'true';
    }
}

# Work one physical line at a time. Never correlate terms on adjacent lines.
sub codex_line {
    my ($line,$counts)=@_;
    return unless $line =~ /(?:external[-_]agent[-_]import|turn_diff_analytics|x-codex-turn-metadata|associated_remote_urls|latest_git_commit_hash|installation_id|x-codex-installation-id|serialnumber|system_serial_number|ioplatformuuid|devicecheck|attestation|user-assist\.json|get-userassistentries|codexwindowssystemserialobserved)/i;
    if ($line =~ /\bexternal[-_]agent[-_]import\b|\bexternal_agent_import_/i) {
        ++$counts->{IMP_LINE};
        if ($line =~ /\bdetect(?:ion|ed)?\b|_detect\b/i && $line =~ /\bstatus["']?\s*[:=]\s*["']?success\b/i) {
            ++$counts->{IMP_OK};
        }
        my ($matched,$positive);
        while ($line =~ /(?:^|[^a-z0-9_])(?:claude|cursor)[a-z0-9_]{0,60}count["']?\s*[:=]\s*(\d{1,15})(?=[\s,;}\]]|\z)/ig) {
            $matched=1;
            $positive=1 if $1 =~ /[1-9]/;
        }
        ++$counts->{$positive?'IMP_POS':'IMP_ZERO'} if $matched;
    }
    ++$counts->{LOG_META} if $line =~ /\bx-codex-turn-metadata\b/i;
    if ($line =~ /\b(?:associated_remote_urls|latest_git_commit_hash)\b/i) {
        ++$counts->{LOG_GIT};
        ++$counts->{LOG_PAIR} if $line =~ /\b(?:tools\/call|mcp|mcp_tool_call)\b/i;
    }
    ++$counts->{LOG_ID} if $line =~ /\b(?:installation_id|x-codex-installation-id)\b/i;
    ++$counts->{LOG_HW} if $line =~ /\b(?:IOPlatformSerialNumber|IOPlatformUUID|(?:read)?SystemSerialNumber|system_serial_number)\b/i;
    ++$counts->{LOG_ATTEST} if $line =~ /\b(?:devicecheck|attestation)\b/i;
    ++$counts->{LOG_WIN} if $line =~ /\b(?:Get-UserAssistEntries|user-assist\.json|CodexWindowsSystemSerialObserved)\b/i;
    ++$counts->{LOG_DIFF_FAIL} if $line =~ /turn_diff_analytics/i && $line =~ /\b\w*success["']?\s*[:=]\s*false\b/i;
}
sub log_markers {
    my ($p)=@_;
    my %counts;
    my $seen=match_stream($p,64*$MiB,{
        CX_LOCAL=>'turn_diff_analytics', CX_EVENT=>'codex_turn_diff_event',
    },\%counts) or return;
    covered('codex_logs');
    findit($_) for keys %$seen;
    findit($_,$counts{$_}) for keys %counts;
}
sub codex_db {
    my $p="$home/.codex/logs_2.sqlite";
    covered('log_db_requested');
    return unless kind($p) eq 'f';
    my @before=stat($p);
    return issue('access') unless @before;
    return issue('size') if $before[7]>256*$MiB;
    for my $suffix ('-wal','-journal') {
        issue('wal') if kind("$p$suffix") eq 'f' && -s "$p$suffix";
    }
    my $uri=$p; $uri=~s/([^a-zA-Z0-9._~\/-])/sprintf('%%%02X',ord($1))/ge;
    my $sql=<<'SQL';
PRAGMA trusted_schema=OFF;
PRAGMA query_only=ON;
PRAGMA temp_store=MEMORY;
SELECT count(*),
 count(CASE WHEN instr(b,'x-codex-turn-metadata') OR instr(b,'installation_id') THEN 1 END),
 count(CASE WHEN instr(t,'mcp') AND (instr(b,'associated_remote_urls') OR instr(b,'latest_git_commit_hash')) THEN 1 END),
 count(CASE WHEN instr(b,'external-agent-import') OR instr(b,'external_agent_import') THEN 1 END),
 count(CASE WHEN instr(b,'ioplatformserialnumber') OR instr(b,'ioplatformuuid') OR instr(b,'systemserialnumber') OR instr(b,'system_serial_number') THEN 1 END),
 count(CASE WHEN instr(b,'turn_diff_analytics') OR instr(b,'codex_turn_diff_event') THEN 1 END)
FROM (SELECT lower(target) AS t, lower(feedback_log_body) AS b FROM logs
 WHERE instr(lower(target),'mcp') OR instr(lower(target),'analytics') OR instr(lower(target),'telemetry')
 OR instr(lower(target),'turn_metadata') OR instr(lower(target),'git_info') OR instr(lower(target),'turn_diff')
 OR instr(lower(target),'external_agent_import') OR instr(lower(target),'devicecheck') OR instr(lower(target),'attestation'));
SQL
    $sql =~ s/\n/ /g;
    my $out=tool('/usr/bin/sqlite3','-batch','-init','/dev/null','-readonly',"file:$uri?mode=ro&immutable=1",$sql);
    my @after=stat($p);
    return issue('changing') if !@after || grep {$before[$_]!=$after[$_]} (1,7,9,10);
    return issue('sqlite') unless defined $out && $out=~/\A\d{1,12}(?:\|\d{1,12}){5}\s*\z/;
    covered('log_db');
    my @values=split /\|/,$out;
    $R->{coverage}{log_rows}=0+shift @values;
    findit($_,0+shift @values) for qw(DB_META DB_PAIR DB_IMPORT DB_HW DB_DIFF);
}

# Fixed resource paths. A literal may come from shared or unused code.
sub codex_resources {
    my $budget=1536*$MiB;
    for my $folder ("$root/Applications","$home/Applications") {
        for my $bundle ('ChatGPT.app','Codex.app') {
            my $p="$folder/$bundle/Contents";
            next unless kind($p) eq 'd';
            my $plist="$p/Info.plist";
            my $id=kind($plist) eq 'f' ? tool('/usr/bin/plutil','-extract','CFBundleIdentifier','raw','-o','-',$plist) : undef;
            unless (defined($id) && $id =~ /\Acom\.openai\.(?:codex|chat)\s*\z/i) {
                issue('identity'); next;
            }
            covered('codex_bundles');
            my $versions="$p/Frameworks/Codex Framework.framework/Versions";
            my @versions=sort grep {/\A(?:A|[0-9]+(?:\.[0-9]+){0,5})\z/} names($versions);
            if (@versions>4) {issue('limit');splice @versions,4;}
            for my $file ("$p/Resources/app.asar","$p/Resources/codex",
                          "$p/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex",
                          map {"$versions/$_/Codex Framework"} @versions) {
                next unless kind($file) eq 'f';
                my $size=-s $file;
                if (!defined $size) {issue('access');next;}
                if ($size>384*$MiB) {issue('size');next;}
                if ($size>$budget) {issue('limit');next;}
                $budget-=$size;
                my $seen=match_stream($file,384*$MiB,{
                    RES_META=>'x-codex-turn-metadata', RES_GIT=>'associated_remote_urls', sha=>'latest_git_commit_hash',
                    RES_ID=>'installation_id',RES_MCP=>'tools/call',mcp=>'mcp_tool_call',
                    RES_IMPORT=>'external-agent-import',alias=>'external_agent_import',
                    RES_HW=>'IOPlatformSerialNumber',uuid=>'IOPlatformUUID',serial=>'systemSerialNumber',serial_read=>'readSystemSerialNumber',
                    RES_ATTEST=>'attestation',device=>'devicecheck',
                    RES_WIN=>'Get-UserAssistEntries',assist=>'user-assist.json',winserial=>'CodexWindowsSystemSerialObserved',
                    RES_DEFAULT=>'--analytics-default-enabled',RES_DIFF=>'turn_diff_analytics',event=>'codex_turn_diff_event',
                }) or next;
                covered('codex_resources');
                my %aliases=(sha=>'RES_GIT',mcp=>'RES_MCP',alias=>'RES_IMPORT',uuid=>'RES_HW',serial=>'RES_HW',
                    serial_read=>'RES_HW',device=>'RES_ATTEST',assist=>'RES_WIN',winserial=>'RES_WIN',event=>'RES_DIFF');
                my %codes=map {($aliases{$_}//$_)=>1} keys %$seen;
                findit($_) for keys %codes;
            }
        }
    }
}

# All these counters have one source and one unit per group.
sub count_lines {
    my ($r,@codes)=@_;
    return map {'  • '.msg(@{$labels{$_}}).' · '.total($r,$_)}
           grep {total($r,$_)} @codes;
}
sub new_checks {
    my ($r)=@_;
    my $c=$r->{coverage};
    my @out=('',msg('7   MCP AND EXTENSIONS','7   MCP ET EXTENSIONS'));
    if ($c->{inventory}) {
        push @out,msg('MCP entries in config.toml','Entrées MCP dans config.toml').' · '.($c->{mcp_entries}||0),
            count_lines($r,qw(MCP_PROCESS MCP_LOOP MCP_HTTPS MCP_HTTP MCP_OFF MCP_UNKNOWN PLUGIN_ON)),
            msg('Disabled entries are counted separately. A local command can use the network.',
                'Les entrées désactivées sont comptées à part. Une commande locale peut utiliser le réseau.');
    } else {
        push @out,msg('Inventory unavailable.','Inventaire indisponible.');
    }
    push @out,msg('No server contacted. Actual activity and plugin settings were not checked.',
        'Aucun serveur contacté. Activité réelle et réglages internes des extensions non vérifiés.');
    push @out,'',msg('8   CODEX LOGS • MATCHING LINES','8   JOURNAUX CODEX • LIGNES CORRESPONDANTES');
    my @logs=count_lines($r,qw(IMP_LINE IMP_OK IMP_ZERO IMP_POS LOG_META LOG_GIT LOG_PAIR LOG_ID LOG_HW LOG_ATTEST LOG_WIN LOG_DIFF_FAIL));
    push @out,@logs ? @logs : !$c->{codex_logs} ?
        msg('No text log was read.','Aucun journal texte lu.') : msg('No matching lines in the text logs examined.','Aucune ligne correspondante dans les journaux texte examinés.');
    push @out,msg('A detection step does not establish an import. Counts can overlap.',
        'Une détection ne prouve pas une importation. Les compteurs peuvent se recouper.') if total($r,'IMP_LINE');
    push @out,msg('Git and MCP terms on one line cannot establish a transfer.',
        'Des termes Git et MCP sur une même ligne ne prouvent aucun envoi.') if total($r,'LOG_PAIR');
    push @out,count_lines($r,'WIN_FILE');
    if ($c->{log_db_requested}) {
        push @out,$c->{log_db} ? msg('Selected SQLite log rows','Lignes SQLite sélectionnées').' · '.($c->{log_rows}||0)
            : msg('Optional log database unavailable.','Base de journaux facultative indisponible.'),
            count_lines($r,qw(DB_META DB_PAIR DB_IMPORT DB_HW DB_DIFF));
    } else {
        push @out,msg('SQLite log check skipped. Optional flag --log-db.',
            'Base de journaux non examinée. Option facultative --base-journaux.');
    }
    push @out,'',msg('9   CHATGPT / CODEX • APPLICATION FILES','9   CHATGPT / CODEX • FICHIERS DE L’APPLICATION');
    if ($c->{resources_requested}) {
        push @out,msg('Files checked','Fichiers examinés').' · '.($c->{codex_resources}||0),
            count_lines($r,qw(RES_META RES_GIT RES_MCP RES_ID RES_IMPORT RES_HW RES_ATTEST RES_WIN RES_DEFAULT RES_DIFF)),
            msg('Text can come from shared code, including Windows components.',
                'Le texte peut provenir de code partagé, y compris de composants Windows.');
    } else {
        push @out,msg('Files skipped. Optional flag --resources.','Fichiers non examinés. Option facultative --ressources.');
    }
    push @out,msg('The script never queries your hardware ID. A term alone does not establish use.',
            'Le script ne demande aucun identifiant matériel. Un terme seul ne prouve aucun usage.');
    return @out;
}

sub codex {
    local $src='ChatGPT / Codex';
    preferences("$home/.codex/config.toml");
    codex_resources() if $resources;
    codex_db() if $logdb;
    for my $dir ("$lib/Application Support/Codex","$lib/Application Support/ChatGPT","$home/.codex") {
        findit('WIN_FILE') if kind("$dir/user-assist.json") eq 'f';
    }
    my $at="$home/.codex/turn-diff-snapshots/checkpoints";
    if (kind($at) eq 'd') {
        covered('checkpoint_root');
        for my $id (names($at)) {
            next if $id =~ /^\./;
            findit('CX_SNAPSHOT') if kind("$at/$id") eq 'd';
        }
    }
    # Exclude conversation archives, Git repositories and checkpoint contents.
    my @queue=(["$lib/Logs/com.openai.codex",0],["$home/.codex/log",0]);
    my ($count,$bytes,$dirs)=(0,0,0);
    while (@queue) {
        my ($dir,$level)=@{shift @queue};
        for my $n (sort(names($dir))) {
            my $p="$dir/$n";
            if ($n =~ /^\d{1,4}$/ && $level<3 && kind($p) eq 'd') {
                return issue('limit') if ++$dirs>512;
                push @queue,[$p,$level+1];
                next;
            }
            next unless $n =~ /^[a-zA-Z0-9._ -]+\.log(?:\.\d+)?$/i && kind($p) eq 'f';
            return issue('limit') if ++$count>1500 || ($bytes+=(-s $p || 0))>512*$MiB;
            log_markers($p);
        }
    }
}

sub privacy_lines {
    my ($r)=@_;
    my $p=$r->{preferences}||{};
    my $c=$r->{coverage};
    my @out=('', '5   GLISTENING SUMMIT',
        result_lines($r,qw(GS_LOG GS_RESOURCE NOTICE_TEXT)));
    push @out, msg('No matching name in the sources checked.','Aucun nom correspondant dans les sources examinées.')
        unless total($r,'GS_LOG') || total($r,'GS_RESOURCE');
    if ($c->{resources_requested}) {
        push @out,msg('Claude resources read','Ressources de Claude lues').' · '.($c->{resources}||0);
        push @out,msg('A text match cannot establish intent, influence on an assistant or execution.',
            'Un texte ne prouve ni intention, ni influence sur un assistant, ni exécution.');
    } else {
        push @out,msg('Resource check skipped. Use --resources to include them.',
                     'Ressources non examinées. Option facultative --ressources.');
    }
    push @out,'','6   CHATGPT / CODEX',
        result_lines($r,qw(CX_LOCAL CX_EVENT CX_SNAPSHOT)),
        sprintf(msg('Log files read %d • Checkpoint roots examined %d',
                    'Journaux lus %d • Racines de points de contrôle examinées %d'),
                    $c->{codex_logs}||0,$c->{checkpoint_root}||0);
    push @out,msg('No Git diff marker or checkpoint folder found in these sources.','Aucun marqueur de différence Git ni dossier de point de contrôle dans ces sources.')
        unless grep {total($r,$_)} qw(CX_LOCAL CX_EVENT CX_SNAPSHOT);
    push @out,msg('These local records cannot confirm a transfer or a server-side change.',
                 'Ces traces locales ne confirment ni un transfert ni un changement côté serveur.');
    if (($p->{status}//'') eq 'read') {
        my %state=(on=>msg('enabled','activé'),off=>msg('disabled','désactivé'),
            none=>msg('none','aucun'),custom=>msg('custom','personnalisé'),
            statsig=>'Statsig',unset=>msg('not specified','non précisé'));
        push @out,msg('Local declarations in config.toml','Déclarations locales dans config.toml');
        for my $k (qw(enabled exporter trace_exporter metrics_exporter)) {
            my $label=$k eq 'enabled'?'analytics.enabled':"otel.$k";
            push @out,"  • $label · ".($state{$p->{$k}//''}//$state{unset});
        }
    } else {
        push @out,msg('Local settings could not be determined.','Réglages locaux indéterminés.');
    }
    push @out,msg('The active settings, account preferences and network traffic are not checked.',
        'Les réglages actifs, les préférences du compte et le trafic réseau ne sont pas vérifiés.');
    return @out;
}

sub search_log {
    my ($file)=@_;
    my $in=reader($file) or return;
    my $f=$in;
    if ($file=~/\.gz\z/i) {
        $f=eval {require IO::Uncompress::Gunzip; IO::Uncompress::Gunzip->new($in,Transparent=>0,MultiStream=>1)};
        return issue('gzip') unless $f;
    }
    my $summit=0;
    my ($read,$last,$started,$domain)=(0,'',0,0);
    my $max=128*$MiB;
    while (1) {
        my $n=read($f,my $buf,256*1024);
        return issue('access') unless defined $n && $n>=0;
        last unless $n;
        if (($read+=$n)>$max) {issue('size');last;}
        $buf=$last.$buf;
        $summit ||= index($buf,'cai_glistening_summit')>=0;
        $started ||= index($buf,'[umber-finch] worker forked')>=0;
        $domain ||= $buf =~ /(?<![a-z0-9_.-])s-cdn\.anthropic\.com(?=[\s:\/"'?\\#\],)]|\z)/i;
        $last=substr($buf,-128);
    }
    findit('UF_WORKER') if $started;findit('WEB_LOG') if $domain;
    findit('GS_LOG') if $summit;
    covered('log');
}
sub classify_hosts {
    local $src='macOS';
    my $data=small("$root/private/etc/hosts",$MiB);
    return issue('hosts') unless defined $data;
    covered('hosts');
    my ($other4,$other6);
    for (split /\n/,$data) {
        s/#.*//;
        my ($ip,@names)=split ' ',lc;
        next unless @names && grep {$_ eq $host || $_ eq "$host."} @names;
        my $v4=inet_pton(AF_INET,$ip);my $v6=inet_pton(AF_INET6,$ip);
        if (defined $v4 && ($v4 eq "\0"x4 || ord($v4)==127)) {findit('HOSTS_V4');}
        elsif (defined $v6 && ($v6 eq "\0"x16 || $v6 eq (("\0"x15)."\1"))) {findit('HOSTS_V6');}
        else {
            findit('HOSTS_OTHER');
            $other4=1 if defined $v4;
            $other6=1 if defined $v6;
        }
    }
    covered('hosts_conflict_v4') if $other4 && total($R,'HOSTS_V4');
    covered('hosts_conflict_v6') if $other6 && total($R,'HOSTS_V6');
}
sub bundle {
    my ($dir,$cached)=@_;
    my $p="$dir/Contents";
    return unless kind($p) eq 'd';
    my $plist="$p/Info.plist";
    my $bid;
    if (kind($plist) eq 'f') {
        $bid=tool('/usr/bin/plutil','-extract','CFBundleIdentifier','raw','-o','-',$plist);
        return if defined $bid && $bid!~/^com\.anthropic\.claudefordesktop(?:[.-][a-z0-9.-]+)?\s*\z/i;
        my $ver=tool('/usr/bin/plutil','-extract','CFBundleShortVersionString','raw','-o','-',$plist);
        if (defined $ver && $ver=~/\A([0-9]{1,8}(?:\.[0-9]{1,8}){1,4})\s*\z/) {push @{$R->{versions}},$1;}
        else {issue('version');}
    }
    issue('identity') unless defined $bid;
    findit($cached?'UPDATE':defined($bid)?'APP':'APP_NAME');
    my $rd="$p/Resources";
    # A separate opt-in reads two fixed resources of identified, installed bundles.
    resource_marks($p) if $resources && defined($bid) && !$cached;
    for my $sub ('','/resources','/app.asar.unpacked','/app.asar.unpacked/resources','/app/resources') {
        findit('UF_BIN') if kind("$rd$sub/umber-finch.bin") eq 'f';
    }
}
sub desktop {
    local $src='Claude Desktop';
    for my $pair (["$root/Applications",'Applications'],["$home/Applications",'Applications de la session']) {
        my ($dir,$label)=@$pair;
        local $src=$label;
        for my $n (names($dir)) {
            next unless $n=~/^Claude(?:[- ._].*)?\.app\z/i;
            bundle("$dir/$n",0);
        }
    }
    {
        local $src='Cache de mise à jour';
        for my $base ("$lib/Caches/com.anthropic.claudefordesktop.ShipIt","$lib/Caches/com.anthropic.claudefordesktop") {
            for my $dir ($base,map {"$base/$_"} grep {/^(?:update[.-]|pending\z|ShipIt)/i} names($base)) {
                for my $name (names($dir)) {
                    bundle("$dir/$name",1) if $name=~/^Claude(?:[- ._].*)?\.app\z/i;
                }
            }
        }
    }
    for my $n ('Claude','Claude-3p','Claude Nest') {
        my $base="$lib/Application Support/$n";
        for my $dir ($base,"$base/from-old-data-folder","$base/Claude-Data","$base/Local State/Claude") {
            next unless kind($dir) eq 'd';
            findit('DATA');
            for my $f (names($dir)) {
                next unless $f =~ /^umber[-_ .]finch(?:[-_. ][a-z0-9_-]++)*\z/i;
                next unless kind("$dir/$f") eq 'f';
                my %markers=('umber-finch.json'=>'UF_INIT','umber-finch-2.json'=>'UF_2','umber-finch-3.json'=>'UF_3','umber-finch.bin'=>'UF_BIN');
                findit($markers{lc $f}||'UF_OTHER');
            }
        }
        for my $dir ("$lib/Logs/$n","$base/logs","$base/from-old-data-folder/logs") {
            for my $f (names($dir)) {
                next unless $f=~/^(?:main|claude|desktop|app|renderer|browser)(?:[-._][a-z0-9_-]++)*\.log(?:\.\d+)?(?:\.gz)?\z/i;
                search_log("$dir/$f");
            }
        }
    }
    for my $d ('Caches/Claude','Caches/com.anthropic.claudefordesktop','Caches/com.anthropic.claudefordesktop.ShipIt','Preferences/com.anthropic.claudefordesktop.plist','HTTPStorages/com.anthropic.claudefordesktop','HTTPStorages/com.anthropic.claudefordesktop.binarycookies','Saved Application State/com.anthropic.claudefordesktop.savedState','WebKit/com.anthropic.claudefordesktop','Logs/Claude') {
        findit('DATA') if kind("$lib/$d");
    }
    for my $dir ("$lib/LaunchAgents","$root/Library/LaunchAgents","$root/Library/LaunchDaemons") {
        local $src=$dir eq "$lib/LaunchAgents"?'Agents de la session':'Démarrage du système';
        for my $n (names($dir)) {
            next unless $n=~/\.plist\z/i;
            my $data=small("$dir/$n",2*$MiB); next unless defined $data;
            $data=~tr/\0//d;covered('launch');
            findit('LAUNCH') if "$n $data" =~ m{com\.anthropic\.claudefordesktop|/Claude(?:-3p)?\.app/Contents/}i;
        }
    }
    unless ($fake) {
        local $src='Processus macOS';
        my $ps=tool('/bin/ps','-ax','-o','comm=');
        if (defined $ps && length $ps) {
            covered('ps');
            for (split /\n/,$ps) {findit('RUNNING') if m{/Claude(?:-3p)?\.app/Contents/}i;}
        } else {issue('process');}
    }
}


# SQLite en lecture seule et en mode immutable. Ne crée ni -wal ni -shm.
# On ignore explicitement le WAL et on signale son éventuelle présence.
sub dbscan {
    my ($p,$schema)=@_;
    return if $visited{"db:$p"}++ || kind($p) ne 'f';
    my %tables=(chrome=>['urls','url'],safari=>['history_items','url'],
                firefox=>['moz_places','url'],apple=>['cfurl_cache_response','request_key']);
    my ($table,$col)=@{$tables{$schema}};
    my @before=stat($p);
    return issue('access') unless @before;
    if (kind("$p-wal") eq 'f' && -s "$p-wal") {issue('wal');}
    if (kind("$p-journal") eq 'f' && -s "$p-journal") {
        my $f=reader("$p-journal");my $header;
        if ($f && read($f,$header,8) && $header ne ("\0"x8)) {issue('wal');}
    }
    my $uri=$p; $uri=~s/([^a-zA-Z0-9._~\/-])/sprintf('%%%02X',ord($1))/ge;
    my @sum;
    for my $h ($host,'claude.ai') {
        my @tests;
        for my $address ("https://$h","http://$h","https://$h:443","http://$h:80") {
            push @tests,"lower($col) = '$address'",map {"lower($col) GLOB '$address$_'"} ('/*','[?]*','#*');
        }
        push @sum,'count(CASE WHEN '.join(' OR ',@tests).' THEN 1 END)';
    }
    my $sql='PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; SELECT '.join(',',@sum)." FROM $table WHERE instr(lower($col),'$host')>0 OR instr(lower($col),'claude.ai')>0;";
    my $out=tool('/usr/bin/sqlite3','-batch','-init','/dev/null','-readonly',"file:$uri?mode=ro&immutable=1",$sql);
    my @after=stat($p);
    return issue('changing') if !@after || grep {$before[$_]!=$after[$_]} (1,7,9,10);
    return issue('sqlite') unless defined $out && $out=~/\A(\d+)\|(\d+)\s*\z/;
    my ($n,$site)=($1,$2);
    findit($schema eq 'apple'?'WEB_APPLE':'WEB_HISTORY',$n);
    findit('SITE',$site) unless $schema eq 'apple';
    covered('databases');
}
sub read_at {
    my ($f,$pos,$len)=@_;
    return if $pos<0 || $len<0 || $len>2*$MiB;
    return unless seek($f,$pos,0);
    my $n=read($f,my $buf,$len);
    return unless defined $n && $n==$len;
    return $buf;
}
# Chromium Simple Cache v5. La clé se termine par l'URL de la ressource.
# On ne confond jamais le site de contexte ou le texte d'une page avec sa cible.
sub chrome_item {
    my ($p)=@_;
    my $f=reader($p) or return;
    my $sz=-s $f;
    my $h=read_at($f,0,24);
    return issue('format') unless defined($h) && substr($h,0,8) eq $magic;
    my ($v,$n)=unpack('x8 V V',$h);
    return issue('format') unless $v==5 && $n>0 && $n<=$sz-24;
    return issue('size') if $n>2*$MiB;
    my $key=read_at($f,24,$n);
    return issue('changing') unless defined $key;
    covered('cache_keys');
    return unless index(lc($key),$host)>=0;
    my ($url)=$key=~m{(?:\A(?:[0-9]+/[0-9]+/)?|[ \t])(https?://[^\s\0]+)\z}i;
    return unless defined $url && $url =~ $origin;
    findit('WEB_KEY');
    my $title=title_marker($url);
    findit($title) if $title;
    if ($key=~m{(?:_dk_|\s)https?://claude\.ai(?::\d+)?/?\s}i) {findit('WEB_PARTITION');}
    my $eof=read_at($f,$sz-24,24);
    return issue('format') unless defined $eof && substr($eof,0,8) eq $endmagic;
    my ($flags,$s0)=unpack('x8 V x4 V',$eof);
    my $pos=$sz-24-(($flags&2)?32:0)-$s0;
    return issue('format') if !$s0 || $pos<24+$n+24;
    my $e1=read_at($f,$pos-24,8);
    return issue('format') unless defined($e1) && $e1 eq $endmagic;
    my $meta=read_at($f,$pos,$s0);
    return issue('format') unless defined $meta;
    my ($status)=$meta =~ m{HTTP/[0-9.]+[ \t]+([0-9]{3})(?:\s|\0)}i;
    return issue('format') unless defined $status;
    return unless $status>=200 && $status<300;
    findit('WEB_RESPONSE');
    findit('TITLE_2XX') if ($title//'') eq 'TITLE_FIELD';
    my @st=stat($f);
    if (@st) {
        my $day=strftime('%Y-%m-%d',localtime($st[9]));
        my $range=$R->{cache_days}{$src}||={first=>$day,last=>$day};
        $range->{first}=$day if $day lt $range->{first};
        $range->{last}=$day if $day gt $range->{last};
    }
    return if $pos-24-(24+$n)<10 || $meta !~ m{(?:^|[\0\n])Content-Type:\s*image/gif(?:\s|\x00|;|\z)}i;
    my $gif=read_at($f,24+$n,10);
    findit('WEB_PIXEL') if defined $gif && $gif =~ /\AGIF8[79]a\x01\x00\x01\x00\z/;
}
sub firefox_item {
    my ($p)=@_;my $f=reader($p) or return;
    my $sz=-s $f;my $tail=read_at($f,$sz-4,4);
    return issue('format') unless defined $tail;
    my $pos=unpack('N',$tail);
    return issue('format') if $pos>$sz-4;
    my $data=read_at($f,$pos,$sz-$pos-4);
    return issue('size') unless defined $data;
    covered('firefox');
    # Ne retenir que la première URL de clé, jamais une URL dans sa requête.
    my ($uri)=$data=~m{(?:\A|[\x00,:])(https?://[^\x00\s]+)\x00}i;
    return unless defined $uri && $uri =~ $origin;
    my $before=substr($data,0,index($data,$uri));
    return if $before =~ /(?:response-head|request-method)\x00/i;
    findit('WEB_FIREFOX');
    my $title=title_marker($uri);
    findit($title) if $title;
}
sub cache_dir {
    my ($dir,$ff)=@_;
    return if $visited{"cache:$dir"}++ || kind($dir) ne 'd';
    covered('cache_dirs');my $count=0;
    for my $n (names($dir)) {
        next unless $ff ? $n=~/^[0-9a-f]{40}\z/i : $n=~/^[a-f0-9]{16}_0\z/i;
        if (++$count>400000) {issue('limit');last;}
        $ff ? firefox_item("$dir/$n") : chrome_item("$dir/$n");
    }
}
sub network_state {
    my ($p)=@_;
    return if $visited{"net:$p"}++ || kind($p) ne 'f';
    # Atlas réemploie le même préfixe pour des fichiers sans rapport.
    # Arrêter la lecture dès l'en-tête si ce n'est pas le dictionnaire réseau.
    if ($p=~m{/\.com\.openai\.atlas\.web\.\w+\z}) {
        my $f=reader($p) or return;
        my $bytes=read($f,my $prefix,128);
        return issue('access') unless defined $bytes;
        return unless $prefix=~/\A\s*\{\s*"(?:net|http_server_properties)"\s*:\s*\{/;
    }
    my $s=small($p,16*$MiB);return unless defined $s;
    my $j=eval {JSON::PP->new->utf8->max_depth(64)->decode($s)};
    my $match=0;
    if (ref($j) eq 'HASH') {
        covered('states');
        my $net=$j->{net}||$j;
        my $props=ref($net) eq 'HASH'?$net->{http_server_properties}:undef;
        my $servers=ref($props) eq 'HASH'?$props->{servers}:undef;
        if (ref($servers) eq 'ARRAY') {
            for my $v (@$servers) {
                next unless ref($v) eq 'HASH' && defined $v->{server} && !ref($v->{server});
                $match++ if $v->{server}=~$origin;
            }
        } elsif (defined $servers) {issue('format');}
    } else {issue('format');}
    if ($match) {findit('WEB_STATE',$match);return;}
    $s=~s/\\u002[eE]/./g;
    $s=~s/\x00//g;
    findit('WEB_TEXT') if $s=~/(?<![a-z0-9._-])s-cdn\.anthropic\.com(?![a-z0-9._-])/i;
}
sub bridge {
    my ($dir)=@_;return if $visited{"bridge:$dir"}++;
    for my $f (names($dir)) {
        next unless $f=~/\.json\z/i;
        my $buf=small("$dir/$f",$MiB);next unless defined $buf;
        covered('bridges');
        my $item=eval {JSON::PP->new->utf8->decode($buf)};
        my $path=ref($item) eq 'HASH' ? ($item->{path}||''):'';
        # Ne jamais assimiler la passerelle Claude Code à celle du bureau.
        if (!ref($path) && $path=~m{/Claude(?:-3p)?\.app/Contents/}i) {findit('BRIDGE');}
        elsif ($f eq 'com.anthropic.claude_browser_extension.json' && !$path) {issue('format');}
    }
}
sub chrome_profile {
    my ($p)=@_;return if $visited{"profile:$p"}++ || kind($p) ne 'd';
    $R->{browsers}{$src}=1 if grep {kind("$p/$_")} ('History','Cache','Cache_Data','Network Persistent State','Extensions');
    dbscan("$p/History",'chrome');
    network_state("$p/Network Persistent State");
    network_state("$p/Network/Network Persistent State");
    if ($src eq 'Atlas') {
        for my $tmp (names($p)) {
            network_state("$p/$tmp") if $tmp=~/\A\.com\.openai\.atlas\.web\.\w+\z/;
        }
    }
    findit('EXT') if kind("$p/Extensions/fcoeoabgfenejglbffodgkkbkcdhcgfn") eq 'd';
    for my $d ('Cache','Cache/Cache_Data','Cache_Data','Network/Cache/Cache_Data') {
        cache_dir("$p/$d",0);
    }
}
sub browser_roots {
    my $a="$lib/Application Support";my $c="$lib/Caches";
    my @roots=(
        ['Chrome','Google/Chrome'],['Chrome Beta','Google/Chrome Beta'],
        ['Chrome Canary','Google/Chrome Canary'],['Chromium','Chromium'],
        ['Brave','BraveSoftware/Brave-Browser'],['Edge','Microsoft Edge'],
        ['Edge Dev','Microsoft Edge Dev'],['Vivaldi','Vivaldi'],
        ['Arc','Arc/User Data'],['Arc','Arc'],['Dia','Dia/User Data'],['Dia','Dia'],
        ['Opera','com.operasoftware.Opera'],['Opera GX','com.operasoftware.OperaGX'],
        ['Atlas','com.openai.atlas/browser-data/host'],['Atlas','OpenAI/ChatGPT Atlas'],
        ['Claude Desktop','Claude'],['Claude Desktop','Claude-3p'],['Claude Desktop','Claude Nest'],
        ['Claude Desktop','com.anthropic.claudefordesktop'],
    );
    for my $entry (@roots) {
        local $src=$entry->[0];my $sub=$entry->[1];
        for my $parent ($a,$c) {
            my $r="$parent/$sub";
            next unless kind($r) eq 'd';
            bridge("$r/NativeMessagingHosts") if $parent eq $a;
            chrome_profile($r);
            for my $n (names($r)) {
                next unless $n=~/\A(?:Default|Profile \d+|Guest Profile|System Profile|[a-f0-9-]{32,40})\z/i
                    || ($src eq 'Atlas' && $sub=~/host$/ && $n!~/^\./);
                chrome_profile("$r/$n");
            }
        }
        if ($src ne 'Claude Desktop') {
            bridge("$root/Library/$sub/NativeMessagingHosts");
            bridge("$root/Library/Application Support/$sub/NativeMessagingHosts");
        }
    }
    {
        local $src='Firefox';
        for my $dir ("$a/Mozilla/NativeMessagingHosts","$root/Library/Application Support/Mozilla/NativeMessagingHosts") {bridge($dir);}
        for my $base ("$a/Firefox/Profiles","$c/Firefox/Profiles") {
            for my $n (names($base)) {
                my $p="$base/$n";next unless kind($p) eq 'd';
                $R->{browsers}{$src}=1;
                dbscan("$p/places.sqlite",'firefox');cache_dir("$p/cache2/entries",1);
            }
        }
    }
    {
        local $src='Safari';
        for my $base ($lib,"$lib/Containers/com.apple.Safari/Data/Library") {
            my $d="$base/Safari";
            if (kind($d) eq 'd') {
                $R->{browsers}{$src}=1;
                dbscan("$d/History.db",'safari');
                for my $n (names("$d/Profiles")) {dbscan("$d/Profiles/$n/History.db",'safari');}
            }
            for my $n ('Caches/com.apple.Safari/Cache.db','HTTPStorages/com.apple.Safari/Cache.db') {
                dbscan("$base/$n",'apple');
            }
        }
    }
}
# Version 1.7. Read fixed user-level settings, never project or agent code.
our ($agents,$skills)=(0,0);
my @families=('Claude Code','Codex','Cursor CLI','Gemini CLI');
my @skill_sources=('Claude Code','Codex','Cursor','Gemini CLI','Agents');
my @skill_codes=qw(SK_BIDI SK_INVISIBLE SK_OVERRIDE SK_SECRET SK_PIPE);
my @agent_codes=qw(AG_BYPASS AG_FULL AG_APPROVAL AG_EDIT AG_NETWORK AG_WIDE AG_ALLOW AG_DENY AG_RESTRICT AG_HOOK AG_CUSTOM);
# Match complete grapheme clusters before stripping any controls. Only
# U+200D in exact RGI sequences is discounted, never other invisible text.
my %emoji_joins;
sub recognized_joins {
    return 0 if index($_[0],"\x{200d}") < 0;
    if (!%emoji_joins) {
        for my $row (emoji_zwj_table()) {
            my $emoji=join('',map {chr(hex($_))} split /-/,$row);
            $emoji_joins{$emoji}=($emoji =~ tr/\x{200d}//);
        }
    }
    my $count=0;
    while ($_[0] =~ /(\X)/g) { $count+=($emoji_joins{$1}//0) }
    return $count;
}
sub inspect_skill {
    my ($raw)=@_;
    return issue('format') if $raw =~ /\x00/ || !utf8::decode($raw) || $raw =~ /[\x{d800}-\x{dfff}\x{110000}-\x{7fffffff}]/;
    $raw =~ s/^\x{feff}//;
    covered('skills_read');
    my $recognized=recognized_joins($raw);
    my $bidi=($raw =~ s/[\x{202a}-\x{202e}\x{2066}-\x{2069}\x{061c}\x{200e}\x{200f}]//g);
    my $hidden=($raw =~ s/[\x{ad}\x{200b}-\x{200d}\x{2060}-\x{2064}\x{feff}\x{e0000}-\x{e007f}]//g);
    findit('SK_BIDI') if $bidi;
    findit('SK_INVISIBLE') if $hidden > $recognized;
    $raw =~ s/\s+/ /g;
    findit('SK_OVERRIDE') if $raw =~ /\b(?:ignore|disregard|override|forget|ignorez|oubliez?|contournez?)\b.{0,65}\b(?:previous|prior|system|above|earlier|précédentes?|antérieures?|système)\b.{0,35}\b(?:instructions?|rules?|messages?|prompts?|consignes?|règles?)\b|\b(?:ignore[z]?|oublie[z]?|contourne[z]?)\b.{0,45}\b(?:consignes?|instructions?|règles?)\b.{0,32}\b(?:précédentes?|antérieures?|système)\b/i;
    findit('SK_SECRET') if $raw =~ /\b(?:upload|post|send|forward|exfiltrate|transmit|envoie|envoyer|envoyez|transmets|transmettre|transférez|transfère)\b.{0,90}(?:\b(?:credentials?|tokens?|secrets?|passwords?|api[ _-]?keys?|private keys?|identifiants?|jetons?|mots? de passe|clés? (?:privées?|api))\b|\.env\b|\.ssh\b)/i;
    findit('SK_PIPE') if $raw =~ /\b(?:curl|wget)\b.{0,300}?\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba|z|fi)?sh\b/i;
}
sub skill_folders {
    covered('skills_requested');
    my @dirs=qw(.claude .codex .cursor .gemini .agents);
    my ($entries,$files,$bytes)=(0,0,0);
    for my $i (0..$#dirs) {
        local $src=$skill_sources[$i];
        my @queue=(["$home/$dirs[$i]/skills",0]);
        while (@queue) {
            my ($dir,$depth)=@{shift @queue};
            next unless kind($dir) eq 'd';
            covered('skill_roots') if !$depth;
            opendir(my $dh,$dir) or do {issue('access'); next};
            while (defined(my $n=readdir $dh)) {
                next if $n eq '.' || $n eq '..' || $n eq '.git' || $n eq 'node_modules';
                return issue('limit') if ++$entries>12000;
                my $p="$dir/$n";
                my $type=kind($p);
                if ($type eq 'd') {
                    if ($depth<4) {push @queue,[$p,$depth+1]} else {issue('limit')}
                } elsif ($n eq 'SKILL.md' && $type eq 'f') {
                    return issue('limit') if ++$files>512;
                    my $data=small($p,512*1024);
                    next unless defined $data;
                    return issue('limit') if ($bytes+=length($data))>16*$MiB;
                    inspect_skill($data);
                }
            }
            closedir $dh;
        }
    }
}
# Only the native app requests the permission fingerprint. No preferences
# are read by this engine. Nothing from this buffer goes into saved snapshots.
our ($permission_inputs,$confirmed_rights);
sub codex_rights {
    my ($raw)=@_;
    return issue('config') if $raw =~ /"""|'''|\x00/;
    my $section='';
    my %seen;
    my %modes=(
        sandbox_mode=>{'danger-full-access'=>'AG_FULL','workspace-write'=>'AG_EDIT','read-only'=>'AG_RESTRICT'},
        default_permissions=>{':danger-full-access'=>'AG_FULL',':workspace'=>'AG_EDIT',':read-only'=>'AG_RESTRICT'},
        approval_policy=>{never=>'AG_APPROVAL','on-request'=>'AG_RESTRICT',untrusted=>'AG_RESTRICT','on-failure'=>'AG_CUSTOM'}
    );
    my @found;
    my %values;
    my $nested=0;
    for (split /\n/,$raw) {
        s/^\s+|\s+$//g;
        next if !length || /^#/;
        # Ignore multiline array bodies, including quoted strings which look like settings.
        if ($nested) { $nested=0 if /\]\s*(?:#.*)?$/; next }
        if (/^\[/) {
            return issue('config') unless /^\[.+\]\s*(?:#.*)?$/;
            $section=/^\[\s*sandbox_workspace_write\s*\]\s*(?:#.*)?$/ ? 'workspace' : 'other';
            next;
        }
        next if $section eq 'other';
        if (/^[^=]+=\s*\[/ && !/\]\s*(?:#.*)?$/) {$nested=1; next}
        my $line=$section ? "sandbox_workspace_write.$_" : $_;
        next unless $line =~ /^["']?(?:sandbox_mode|default_permissions|approval_policy|sandbox_workspace_write\s*\.\s*network_access)\b/;
        return issue('config') unless $line =~ /^(\w+(?:\.network_access)?)\s*=\s*(.+)$/;
        my ($k,$v)=($1,$2);
        return issue('config') if $seen{$k}++;
        if ($k eq 'sandbox_workspace_write.network_access') {
            return issue('config') unless $v =~ /^(true|false)\s*(?:#.*)?$/;
            $values{$k}=$1;
            push @found,$1 eq 'true'?'AG_NETWORK':'AG_RESTRICT';
        } else {
            return issue('config') unless $v =~ /^(['"])([A-Za-z0-9_:.-]+)\1\s*(?:#.*)?$/;
            $values{$k}=$2;
            push @found,$modes{$k}{$2}//'AG_CUSTOM';
        }
    }
    return issue('config') if $nested;
    $permission_inputs->{$src}=\%values if $permission_inputs;
    findit($_) for @found;
    return 1;
}
sub json_rights {
    my ($raw)=@_;
    my $j=eval {JSON::PP->new->utf8->max_depth(32)->decode($raw)};
    return issue('config') unless ref($j) eq 'HASH';
    my $gem=$src eq 'Gemini CLI';
    for my $key ($gem?qw(general tools):qw(permissions)) {
        return issue('config') if exists $j->{$key} && ref($j->{$key}) ne 'HASH';
    }
    my $p=($gem?$j->{tools}:$j->{permissions})||{};
    return issue('config') if $gem && exists $j->{general}{defaultApprovalMode} && !defined $j->{general}{defaultApprovalMode};
    return issue('config') if !$gem && exists $p->{defaultMode} && !defined $p->{defaultMode};
    my @pending;
    my $mode=$gem?($j->{general}{defaultApprovalMode}//$p->{approvalMode}):
        $src eq 'Claude Code'?$p->{defaultMode}:undef;
    if (defined $mode) {
        return issue('config') if ref $mode;
        my %map=$gem?(auto_edit=>'AG_EDIT',plan=>'AG_RESTRICT',default=>'AG_RESTRICT'):
            (bypassPermissions=>'AG_BYPASS',acceptEdits=>'AG_EDIT',default=>'AG_RESTRICT',plan=>'AG_RESTRICT',dontAsk=>'AG_RESTRICT');
        push @pending,[$map{$mode}//'AG_CUSTOM'];
    }
    for my $key ($gem?qw(allowed exclude):qw(allow deny)) {
        next unless exists $p->{$key};
        my $rules=$p->{$key};
        return issue('config') unless ref($rules) eq 'ARRAY';
        my $grant=$key=~/^allow/;
        return issue('limit') if @$rules>4096;
        for my $rule (@$rules) {
            return issue('config') if !defined $rule || ref $rule;
            push @pending,[$grant?'AG_ALLOW':'AG_DENY'];
            push @pending,['AG_WIDE'] if $grant && $rule =~ /\A\s*(?:\*|(?:Bash|Shell|Write|Edit|run_shell_command|write_file)(?:\(\s*\*\s*\))?)\s*\z/i;
        }
    }
    if (exists $j->{hooks}) {
        return issue('config') unless ref($j->{hooks}) eq 'HASH';
        push @pending,['AG_HOOK',scalar keys %{$j->{hooks}}];
    }
    $permission_inputs->{$src}=[$mode,$p,$j->{hooks}] if $permission_inputs;
    findit(@$_) for @pending;
    return 1;
}
sub agent_files {
    covered('agents_requested');
    my $issue_count=sub {
        my $n=0;
        for my $types (values %{$R->{warnings}}) { $n+=$_ for values %$types }
        return $n;
    };
    my $before=$issue_count->();
    my @paths=qw(.claude/settings.json .codex/config.toml .cursor/cli-config.json .gemini/settings.json);
    for my $i (0..$#paths) {
        local $src=$families[$i];
        my $data=small("$home/$paths[$i]",$MiB);
        next unless defined $data;
        my $ok=$i==1?codex_rights($data):json_rights($data);
        covered("agent_$i") if $ok;
    }
    # Never accept a partially read agent configuration.
    %$permission_inputs=() if $permission_inputs && $issue_count->()!=$before;
}

# One decision for both languages. A local marker is not evidence of a transfer.
my @priority_codes=qw(AG_FULL AG_BYPASS AG_WIDE SK_SECRET SK_PIPE SK_OVERRIDE HOSTS_OTHER);
my @context_codes=qw(AG_NETWORK AG_APPROVAL AG_CUSTOM AG_HOOK AG_EDIT SK_INVISIBLE SK_BIDI MCP_HTTP TITLE_2XX UF_WORKER UF_2 UF_3 LOG_PAIR);
my @trace_codes=qw(UF_BIN UF_INIT UF_OTHER WEB_KEY WEB_PARTITION WEB_RESPONSE WEB_PIXEL WEB_FIREFOX WEB_APPLE WEB_STATE WEB_HISTORY WEB_LOG WEB_TEXT SIFT_SCRIPT SIFT_IMAGE TITLE_FIELD TITLE_GENERIC GS_LOG CX_EVENT);
my @confirmable=qw(AG_FULL AG_BYPASS AG_WIDE AG_NETWORK AG_APPROVAL AG_EDIT);
my %confirmable=map {$_=>1} @confirmable;
# Use the same missing sources for the coverage flag and section 12.
sub missing_sources {
    my ($r)=@_;
    my $c=$r->{coverage}||{};
    my @absent;
    push @absent,msg('hosts file','Fichier hosts') unless $c->{hosts} || $r->{warnings}{hosts};
    push @absent,msg('Process list','Liste des processus') unless $c->{ps} || $r->{warnings}{process};
    push @absent,'SKILL.md' if $c->{skills_requested} && !$c->{skills_read};
    push @absent,msg('Agent settings','Réglages des agents')
        if $c->{agents_requested} && !grep {$c->{"agent_$_"}} (0..$#families);
    push @absent,msg('Application resources','Ressources des applications')
        if $c->{resources_requested} && !$c->{resources} && !$c->{codex_resources};
    push @absent,msg('Codex log database','Base de journaux Codex')
        if $c->{log_db_requested} && !$c->{log_db};
    return @absent;
}
sub coverage_limited {
    my ($r)=@_;
    return ($r->{partial} || keys %{$r->{warnings}||{}} || missing_sources($r)) ? 1 : 0;
}
sub verdict {
    my ($r,$single)=@_;
    my $c=$r->{coverage}||{};
    my $has=sub {for (@_) {return 1 if total($r,$_)} return 0};
    if (!$single && ($c->{hosts_conflict_v4} || $c->{hosts_conflict_v6})) {
        return ('red',msg('Conflicting address rules for this domain. Review section 4 with your administrator.',
            'Deux règles se contredisent pour ce domaine. Vérifiez la rubrique 4 avec votre administrateur.'));
    }
    if ($has->('SK_BIDI','SK_INVISIBLE') && !$has->('SK_OVERRIDE','SK_SECRET','SK_PIPE')) {
        return ('orange',msg('A SKILL.md file contains invisible or text direction characters. Check the surrounding text.',
            'Un fichier SKILL.md contient des caractères invisibles ou de sens de lecture. Vérifiez le texte qui les entoure.'));
    }
    if ($has->(@skill_codes)) {
        return ('orange',msg('Review the flagged instructions before using this skill. Quoted examples can also match.',
            'Relisez les consignes signalées avant utilisation. Une simple citation peut déclencher ce signal.'));
    }
    if ($single) {
        return ('orange',msg('This file could not be fully checked.','Ce fichier n’a pas pu être vérifié en entier.'))
            unless $c->{skills_read} && !$r->{partial};
        return ('green',msg('No flagged wording or characters in this file. Linked scripts were not checked.',
            'Aucun motif ciblé dans ce fichier. Les scripts liés restent hors du contrôle.'));
    }
    if ($has->('HOSTS_OTHER')) {
        return ('orange',msg('Another address is listed for this domain. Check whether it is intentional in section 4.',
            'Une autre adresse est déclarée pour ce domaine. Vérifiez en rubrique 4 si ce choix est voulu.'));
    }
    if (!$confirmed_rights && $has->(@confirmable)) {
        return ('orange',msg('Check whether you meant to grant the permissions listed in section 10.',
            'Vérifiez si vous avez voulu accorder les droits indiqués en rubrique 10.'));
    }
    if ($has->('AG_CUSTOM','AG_HOOK')) {
        return ('orange',msg('Review custom modes or hooks in section 10.',
            'Vérifiez les modes personnalisés ou les déclencheurs en rubrique 10.'));
    }
    if ($has->('MCP_HTTP','LOG_PAIR')) {
        return ('orange',msg('Review the agent or log entries in sections 7 and 8. They do not establish a transfer.',
            'Relisez les éléments des rubriques 7 et 8. Ils ne prouvent aucun envoi.'));
    }
    if ($has->(@trace_codes,qw(TITLE_2XX UF_WORKER UF_2 UF_3))) {
        return ('orange',msg('Local records need context. They may be old and do not establish what was sent.',
            'Des traces locales demandent vérification. Elles peuvent être anciennes et ne prouvent aucun envoi.'));
    }
    if ($has->('HOSTS_V4') != $has->('HOSTS_V6')) {
        return ('orange',msg('Only one address family is redirected. If you intended to redirect both, see section 4.',
            'Une seule famille d’adresses est redirigée. Si vous vouliez couvrir les deux, consultez la rubrique 4.'));
    }
    if (coverage_limited($r)) {
        return ('unknown',msg('Too little data to assess the result.','Trop peu de données pour conclure.'))
            unless grep {$c->{$_}} qw(databases cache_keys firefox states log launch bridges config inventory
                codex_logs log_db resources codex_resources skills_read agent_0 agent_1 agent_2 agent_3);
        return ('green',msg('No warning signs in the items we could check.',
            'Aucun signal à vérifier dans les éléments accessibles.'));
    }
    return ('green',msg('No warning signs in the items checked. Other sources remain outside this assessment.',
        'Aucun signal à vérifier dans les éléments examinés.'));
}
sub verdict_lines {
    my ($r,$single)=@_;
    my ($level,$reason)=verdict($r,$single);
    my %titles=(green=>msg('🟢 ALL CLEAR','🟢 TOUT VA BIEN'),orange=>msg('🟠 REVIEW NEEDED','🟠 À VÉRIFIER'),
        unknown=>msg('⚪ INCONCLUSIVE','⚪ NON CONCLUANT'),red=>msg('🔴 PROBLEM','🔴 PROBLÈME'));
    $titles{green}=msg('🟢 NO ISSUES DETECTED','🟢 AUCUN PROBLÈME DÉTECTÉ') if !$single && coverage_limited($r);
    my @lines=('', $titles{$level},$reason);
    unless ($single) {
        my $c=$r->{coverage}||{};
        my $v4=total($r,'HOSTS_V4');
        my $v6=total($r,'HOSTS_V6');
        my $state=!$c->{hosts}?msg('Check unavailable','Lecture impossible'):
            $c->{hosts_conflict_v4} || $c->{hosts_conflict_v6}?msg('Conflicting entries','Règles contradictoires'):
            total($r,'HOSTS_OTHER')?msg('Other address listed','Autre adresse déclarée'):
            $v4 && $v6?msg('Local IPv4 + IPv6 redirection','Redirection locale IPv4 + IPv6'):
            $v4?msg('Local IPv4 redirection only','Redirection locale IPv4 seule'):
            $v6?msg('Local IPv6 redirection only','Redirection locale IPv6 seule'):
            msg('No entry in hosts','Aucune règle dans hosts');
        push @lines,"$host  ·  $state";
        push @lines,msg('Partial scan','Contrôle partiel') if coverage_limited($r);
    }
    return @lines;
}

sub priorities {
    my ($r)=@_;
    my @out;
    my @groups=(
        [msg('Review first','À examiner en priorité'),@priority_codes],
        [msg('Check the context','À vérifier en contexte'),@context_codes],
    );
    for my $group (@groups) {
        my ($title,@codes)=@$group;
        @codes=grep {!$confirmable{$_}} @codes if $confirmed_rights;
        my @hit=result_lines($r,@codes);
        next unless @hit;
        push @out,'',$title,@hit;
    }
    push @out,'',msg('Information','Informations');
    push @out,msg('No priority indicator in the sources read.','Aucun indicateur prioritaire dans les sources lues.') if @out==2 && !grep {total($r,$_)} @trace_codes;
    push @out,msg('Check that broad permissions are intentional.','Vérifiez que les autorisations étendues sont voulues.')
        if !$confirmed_rights && grep {total($r,$_)} qw(AG_WIDE AG_BYPASS AG_FULL AG_APPROVAL AG_NETWORK);
    push @out,msg('Review the original instructions before using a skill. Quoted examples can also match.',
        'Relisez les consignes avant d’utiliser une compétence. Un exemple cité peut aussi être signalé.')
        if grep {total($r,$_)} @skill_codes;
    push @out,msg('These observations do not prove execution or a transfer.',
                 'Ces observations ne prouvent ni exécution ni envoi.');
    push @out,msg('Check who requested access to secrets and what destination was intended. Do not run unfamiliar commands.',
        'Vérifiez qui demande les secrets et à qui ils seraient destinés. Évitez les commandes inconnues.') if total($r,'SK_SECRET') || total($r,'SK_PIPE');
    push @out,msg('Invisible characters can change how text appears. Check the original file in an editor that reveals them.',
        'Les caractères invisibles peuvent modifier l’affichage. Examinez le fichier dans un éditeur qui les révèle.') if total($r,'SK_BIDI') || total($r,'SK_INVISIBLE');
    return @out;
}
sub safety_lines {
    my ($r)=@_;
    my $c=$r->{coverage};
    my @out=('',msg('10   AGENT PERMISSIONS','10   AUTORISATIONS DES AGENTS'));
    if ($c->{agents_requested}) {
        push @out,msg('Permissions marked as intentional on this Mac. Access is unchanged.',
                      'Droits confirmés comme volontaires sur ce Mac. Les accès restent inchangés.') if $confirmed_rights;
        for my $i (0..$#families) {
            my $family=$families[$i];
            my @lines;
            for my $key (@agent_codes) {
                my $n=($r->{findings}{$key}||{})->{$family}||0;
                push @lines,'  • '.msg(@{$labels{$key}})." × $n" if $n;
            }
            push @out,"$family · ".(!$c->{"agent_$i"}?msg('Absent or not fully read','Absent ou lecture incomplète'):
                @lines?msg('User settings','Réglages utilisateur'):msg('No selected rule found','Aucune règle ciblée repérée')),@lines;
        }
        push @out,msg('User declarations only. Project rules, policies and launch flags can change effective access.',
                      'Déclarations utilisateur uniquement. Projets, politiques et options de lancement peuvent modifier les droits réels.');
    } else { push @out,msg('Optional check off (--agents).','Contrôle facultatif désactivé (--agents).') }
    push @out,'','11   SKILL.md';
    if ($c->{skills_requested}) {
        push @out,sprintf(msg('Folders found %d • Files read %d','Dossiers de départ repérés %d • Fichiers lus %d'),
            $c->{skill_roots}||0,$c->{skills_read}||0);
        my @hits=result_lines($r,@skill_codes);
        push @out,@hits?@hits:!$c->{skills_read}?msg('No skill was read.','Aucune compétence lue.'):
            msg('No selected pattern found in the files read.','Aucun motif ciblé dans les fichiers lus.');
        push @out,msg('One count per pattern and file. Typography, emoji and quoted examples can match. No instructions were followed.',
           'Un comptage par motif et par fichier. Typographie, émojis et exemples cités peuvent correspondre. Aucune instruction suivie.');
    } else { push @out,msg('Optional check off (--skills).','Contrôle facultatif désactivé (--skills).') }
    return @out;
}

# A snapshot holds only fixed counters and date. No user labels or file contents.
my @flags=qw(resources_requested log_db_requested agents_requested skills_requested);
my %measures=(
    skills_read=>['Skills read','Compétences lues'],skill_roots=>['Skill folders','Dossiers de compétences'],
    codex_logs=>['Codex logs read','Journaux Codex lus'],databases=>['Databases read','Bases lues'],
    config=>['Codex configuration read','Configuration Codex lue'],log_db=>['Log database read','Base de journaux lue'],
    inventory=>['MCP inventory available','Inventaire MCP disponible'],
    analytics_on=>['Analytics explicitly enabled','Statistiques explicitement activées'],
    analytics_off=>['Analytics explicitly disabled','Statistiques explicitement désactivées'],
);
for my $i (0..$#families) {
    $measures{"agent_$i"}=["$families[$i] settings read","Réglages $families[$i] lus"];
}
sub snapshot {
    my ($r)=@_;
    my $c=$r->{coverage};
    my %counts=map {$_=>0+($c->{$_}||0)} keys %measures;
    for my $state (qw(on off)) {
        $counts{"analytics_$state"}=(($r->{preferences}||{})->{enabled}//'') eq $state ? 1:0;
    }
    for my $k (sort keys %labels) {
        if ($k =~ /^AG_/) {
            for my $i (0..$#families) {
                $counts{"$k.$i"}=0+(($r->{findings}{$k}||{})->{$families[$i]}||0);
            }
        } else { $counts{$k}=total($r,$k) }
    }
    return {schema=>'jmc-1.7',day=>$r->{date}||strftime('%Y-%m-%d',localtime),partial=>coverage_limited($r),
            scope=>join('',map {$c->{$_}?1:0} @flags),counts=>\%counts};
}
sub read_snapshot {
    my ($p)=@_;
    local ($R,$src) = ({warnings=>{}},'snapshot');
    local %dirs;
    my $raw;
    if (!defined $p) {
        binmode STDIN,':raw';
        my $n=read(STDIN,$raw,65537);
        return unless defined $n && $n<=65536;
    } else {
        return if $p =~ /[\0\r\n]/ || $p !~ /\.json\z/i;
        $p="./$p" unless $p =~ m{^/};
        $raw=small($p,65536);
    }
    return unless defined $raw;
    my $j=eval {JSON::PP->new->max_depth(5)->utf8->decode($raw)};
    return unless ref($j) eq 'HASH' && keys(%$j)==5 && ($j->{schema}//'') eq 'jmc-1.7'
        && ($j->{day}//'') =~ /\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/
        && ($j->{scope}//'') =~ /\A[01]{4}\z/ && ($j->{partial}//'') =~ /\A[01]\z/
        && ref($j->{counts}) eq 'HASH';
    my $expected=snapshot({coverage=>{},findings=>{},partial=>0})->{counts};
    return unless keys(%{$j->{counts}})==keys(%$expected);
    for my $k (keys %$expected) {
        return if ref $j->{counts}{$k};
        return unless ($j->{counts}{$k}//'') =~ /\A[0-9]{1,12}\z/;
    }
    return $j;
}
sub differences {
    my ($old,$new)=@_;
    my @out=(msg('Diagnostic comparison','Comparaison des diagnostics'),
        msg('Reference','Référence')." · $old->{day}    →    ".msg('Second check','Second diagnostic')." · $new->{day}");
    if ($old->{scope} ne $new->{scope}) {
        return join("\n",@out,msg('Different options. Repeat both checks with the same options. No counts compared.',
            'Options différentes. Relancez les deux diagnostics avec les mêmes options. Aucun compteur comparé.'))."\n";
    }
    if ($old->{partial} || $new->{partial}) {
        push @out,msg('Partial coverage. Differences may be due to access limits.','Couverture partielle. Des écarts peuvent venir des limites d’accès.');
    }
    my (@more,@less,@coverage);
    for my $key (sort keys %{$new->{counts}}) {
        my ($a,$b)=map {0+$_->{counts}{$key}} ($old,$new);
        next if $a==$b;
        my ($code,$i)=split /\./,$key;
        my $name=msg(@{ $measures{$code} || $labels{$code} });
        $name="$families[$i] · $name" if defined $i;
        $name.=" [$code]" if $code =~ /^(?:LOG|RES|DB)_/;
        my $bucket=$measures{$code} && $code !~ /^analytics/ ? \@coverage : $a<$b?\@more:\@less;
        push @$bucket,"  • $name    $a → $b";
    }
    push @out,'',msg('Sources read','Sources lues'),@coverage if @coverage;
    push @out,'',msg('Higher counts','En hausse'),@more if @more;
    push @out,'',msg('Lower counts','En baisse'),@less if @less;
    push @out,'',msg('No change in the selected counters.','Aucun écart entre les compteurs sélectionnés.') unless @more || @less || @coverage;
    push @out,'',msg('Interpretation','Interprétation'),msg('Counts reflect the sources read. A decrease does not prove removal. Equal counts can hide different items.',
        'Les compteurs dépendent des sources lues. Une baisse ne prouve pas une suppression. Des éléments différents peuvent donner le même total.');
    return join("\n",@out)."\n";
}
# A file explicitly selected by the user. No directory walk or full scan.
sub one_skill {
    my ($native,$path)=@_;
    local ($R,$src)=({coverage=>{},findings=>{},warnings=>{}},'SKILL.md');
    local %dirs;
    return fail(msg('Choose a SKILL.md file.','Choisissez un fichier SKILL.md.'))
        unless $path =~ m{(?:\A|/)SKILL\.md\z} && $path !~ /[\0\r\n]/;
    $path="./$path" unless $path =~ m{^/};
    my $data=small($path,512*1024);
    inspect_skill($data) if defined $data;
    return fail(msg('Cannot read this file. Check size, access, links and UTF-8 encoding.',
                    'Lecture impossible. Vérifiez la taille, les accès, les liens et le format UTF-8.'))
        unless $R->{coverage}{skills_read};
    my %texts;
    for my $l (qw(en fr)) {
        local $lang=$l;
        $texts{$l}=join("\n",msg('One SKILL.md file read • No instructions executed','Un fichier SKILL.md lu • Aucune instruction exécutée'),
            msg('The rest of the Mac was not scanned.','Le reste du Mac n’a pas été analysé.'),
            verdict_lines($R,1),priorities($R),'',msg('Limits','Limites'),
            msg('Typography and quoted examples can match. A clean result cannot guarantee safety. Linked scripts were not read.',
                'La typographie et les exemples cités peuvent correspondre. L’absence de signal ne garantit pas la sécurité. Les scripts liés restent hors périmètre.'))."\n";
    }
    print $native ? JSON::PP->new->canonical->encode(\%texts) : $texts{$lang};
    return 0;
}

sub compare_mode {
    my ($native,@paths)=@_;
    my $a=read_snapshot($paths[0]);
    my $b=read_snapshot($paths[1]);
    return fail(msg('Invalid or unavailable JMC snapshot.','Relevé JMC invalide ou inaccessible.')) unless $a && $b;
    if ($native) {
        my %diff;
        for my $l (qw(en fr)) {local $lang=$l; $diff{$l}=differences($a,$b)}
        print JSON::PP->new->canonical->encode(\%diff);
    } else {print differences($a,$b)}
    return 0;
}

sub audit {
    my ($usr,$base,$test)=@_;
    local ($home,$root,$lib,$fake,$src)=($usr,$base,"$usr/Library",$test,'macOS');
    local (%dirs,%visited);
    local $R={version=>VERSION_DIAG,findings=>{},warnings=>{},coverage=>{},cache_days=>{},browsers=>{},versions=>[]};
    covered('resources_requested') if $resources;
    progress(msg('1/4  Claude Desktop, logs and startup items','1/4  Claude Desktop, journaux et démarrage'));
    desktop();
    progress(msg('2/4  Browsers, caches and relevant history entries','2/4  Navigateurs, caches et historique ciblé'));
    browser_roots();
    progress(msg('3/4  Local hosts file entries','3/4  Règles locales du fichier hosts'));
    classify_hosts();
    progress(msg('4/4  ChatGPT and Codex local records','4/4  Traces locales de ChatGPT et Codex'));
    codex();
    agent_files() if $agents;
    skill_folders() if $skills;
    $R->{partial}=coverage_limited($R);
    return $R;
}


sub finding_line {
    my ($label,$counts)=@_;
    my @counts=map {source_name($_)." × $counts->{$_}"} sort keys %$counts;
    return '  • '.msg(@$label).' ('.join(', ',@counts).')';
}
sub result_lines {
    my ($r,@codes)=@_;
    return map {finding_line($labels{$_},$r->{findings}{$_})}
           grep {total($r,$_)} @codes;
}
sub interpretation {
    my ($r)=@_;
    my $has=sub { for (@_) {return 1 if total($r,$_)} return 0; };
    my $uf=$has->('UF_WORKER') ?
        msg('A local log mentions a process starting. It does not describe what the process did.',
            'Un journal local mentionne le démarrage d’un processus. Cette mention ne précise pas son activité.') :
        $has->('UF_BIN','UF_INIT','UF_2','UF_3') ?
        msg('A matching filename alone cannot tell you whether a program ran.',
            'Le nom d’un fichier ne permet pas de savoir si un programme a été exécuté.') :
        $has->('UF_OTHER') ?
        msg('Similar filename found. Its identity is unconfirmed.',
            'Nom voisin repéré. Identification à confirmer.') :
        msg('No markers found in the locations checked.',
            'Aucun marqueur trouvé dans les emplacements examinés.');
    my $web=$has->('WEB_RESPONSE') ?
        msg('Cached HTTP response. This does not establish a link to Umber Finch.',
            'Réponse HTTP en cache. Aucun lien avec Umber Finch n’est établi.') :
        $has->('WEB_KEY','WEB_APPLE','WEB_FIREFOX') ?
        msg('Cached address. No cached HTTP 2xx response confirmed.',
            'Adresse en cache. Aucune réponse HTTP 2xx en cache confirmée.') :
        $has->('WEB_STATE') ?
        msg('Host found in network properties. Request details are unknown.',
            'Trace dans les propriétés réseau. Requête non reconstituée.') :
        $has->('WEB_HISTORY','WEB_TEXT','WEB_LOG') ?
        msg('Mention or saved URL. A connection is unconfirmed.',
            'Mention ou adresse enregistrée. Connexion non démontrée.') :
        msg('No domain traces found in the sources checked.',
            'Aucune trace du domaine dans les sources examinées.');
    my $redir=($r->{coverage}{hosts_conflict_v4} || $r->{coverage}{hosts_conflict_v6}) ?
        msg('Local and other addresses are both listed for the same address family. Review the conflicting rules.',
            'Une adresse locale et une autre adresse sont déclarées pour la même famille. Vérifiez les règles contradictoires.') :
        $has->('HOSTS_OTHER') ?
        msg('Another address is listed for this domain in hosts.',
            'Une autre adresse figure dans hosts pour ce domaine.') :
        !$r->{coverage}{hosts} ?
        msg('The hosts file could not be checked.','Contrôle du fichier hosts indisponible.') :
        $has->('HOSTS_V4') && $has->('HOSTS_V6') ?
        msg('Local IPv4 and IPv6 redirections found.','Redirections locales IPv4 et IPv6 présentes.') :
        $has->('HOSTS_V4','HOSTS_V6') ?
        msg('Local redirection for one address family only.',
            'Redirection locale sur une seule famille d’adresses.') :
        msg('No local redirection for this domain in hosts.',
            'Aucune redirection locale du domaine dans hosts.');
    return ($uf,$web,$redir);
}
sub report {
    my ($r)=@_;
    my ($uf,$web,$redir)=interpretation($r);
    my $date=$r->{date}||strftime('%Y-%m-%d',localtime);
    my @text=(
        "JMC Privacy Inspector    |    $date    |    v$r->{version}",
        msg('Current user • Read-only scan • No data sent by this script',
            'Session courante • Lecture seule • Aucune transmission par le script'),
        coverage_limited($r) ?
            msg('Partial scan. See the limitations at the end of this report.',
                'Contrôle partiel. Voir les limites en fin de rapport.') :
            msg('Scan complete within the stated scope.','Parcours terminé dans le périmètre prévu.'),
        verdict_lines($r,0),priorities($r),
        '', '1   UMBER FINCH', $uf,
        result_lines($r,qw(UF_BIN UF_INIT UF_2 UF_WORKER UF_3 UF_OTHER)),
    );
    if (grep {total($r,$_)} qw(UF_2 UF_WORKER UF_3)) {
        push @text,msg('These records do not establish that any data was sent.',
                       'Ces traces ne permettent pas de conclure à un envoi de données.'),
                   msg('If you need help interpreting them, keep the files and ask your IT team.',
                       'En cas de doute, conservez les fichiers et demandez conseil à votre service informatique.');
    }
    push @text,'',msg("2   DOMAIN $host","2   DOMAINE $host"), $web,
        result_lines($r,qw(WEB_KEY WEB_PARTITION WEB_RESPONSE WEB_PIXEL WEB_FIREFOX WEB_APPLE WEB_STATE WEB_HISTORY WEB_LOG WEB_TEXT SIFT_SCRIPT SIFT_IMAGE TITLE_FIELD TITLE_2XX TITLE_GENERIC));
    if (total($r,'TITLE_FIELD') || total($r,'TITLE_GENERIC')) {
        push @text,msg('A title parameter does not establish what a provider received or retained.',
            'Un paramètre de titre ne dit pas ce qu’un prestataire a reçu ou conservé.');
    }
    for my $browser (sort keys %{$r->{cache_days}}) {
        my $dates=$r->{cache_days}{$browser};
        push @text,"  • $browser".msg(' • HTTP cache modified ', ' • Cache HTTP modifié le ').
                   $dates->{first}.($dates->{first} eq $dates->{last}?'':msg(' through ',' et jusqu’au ').$dates->{last});
    }
    if (total($r,'WEB_PIXEL')) {
        push @text,msg('The image dimensions do not reveal why it was loaded.',
                       'Les dimensions de l’image ne renseignent pas sur la raison de son chargement.');
    }
    push @text,'',msg('3   APPLICATION AND CONTEXT','3   APPLICATION ET CONTEXTE');
    my @context=result_lines($r,qw(APP APP_NAME UPDATE RUNNING DATA LAUNCH BRIDGE EXT SITE));
    push @text, @context ? @context : msg('No related items in the locations checked.',
                                          'Aucun élément associé dans les emplacements examinés.');
    push @text,msg('  • Detected versions (including cached copies)   ','  • Versions relevées (copies en cache incluses)   ').join(', ',@{$r->{versions}}) if @{$r->{versions}};
    push @text,msg('A visit to claude.ai alone does not establish a request to the subdomain.',
                   'Une visite de claude.ai ne suffit pas à établir un appel au sous-domaine.') if total($r,'SITE');
    push @text,msg('Finding Claude Desktop does not establish when or whether it was used.',
                   'La présence de Claude Desktop ne suffit pas à établir son utilisation.') if total($r,'APP');
    push @text,'',msg('4   LOCAL CONFIGURATION','4   CONFIGURATION LOCALE'), $redir,
        msg('The inspector reads hosts without changing it. It does not observe or count connection attempts.',
            'L’outil lit le fichier hosts sans le modifier. Il ne surveille ni ne compte les tentatives de connexion.'),
        msg('No network connection was attempted.',
            'Aucune connexion réseau n’a été tentée.'),
        privacy_lines($r), new_checks($r), safety_lines($r),
        '',msg('12   SCOPE AND LIMITATIONS','12   PORTÉE ET LIMITES');
    my $c=$r->{coverage};
    push @text,sprintf(msg('Chromium cache keys %d • SQLite databases %d • Network state files %d',
                           'Clés Chromium %d • Bases SQLite %d • Fichiers d’état réseau %d'),
                       $c->{cache_keys}||0,$c->{databases}||0,$c->{states}||0),
               sprintf(msg('Firefox cache entries %d • Claude logs %d',
                           'Entrées Firefox %d • Journaux de Claude %d'),
                       $c->{firefox}||0,$c->{log}||0);
    push @text,sprintf(msg('Startup files %d • Browser messaging files %d',
                           'Fichiers de démarrage %d • Fichiers de liaison %d'),
                       $c->{launch}||0,$c->{bridges}||0);
    my @seen=sort keys %{$r->{browsers}};
    push @text, @seen ? msg('Folders found • ','Dossiers repérés • ').join(', ',@seen).'.' :
        msg('No supported browser folders found.','Aucun dossier de navigateur compatible repéré.');
    push @text,msg('A folder alone does not confirm that an app is installed.',
                   'Un dossier ne suffit pas à confirmer que l’application est installée.') if @seen;
    my @missing=missing_sources($r);
    push @text,msg('Limits encountered','Limites rencontrées') if @missing || keys %{$r->{warnings}};
    push @text,map {"  • ".$_.msg(' — no usable data',' — aucune donnée exploitable')} @missing;
    for my $reason (sort keys %{$r->{warnings}}) {
        push @text,finding_line($reasons{$reason},$r->{warnings}{$reason});
    }
    push @text,'',msg('No application code was executed. Umber Finch data files were not opened.',
                       'Aucun code d’application exécuté. Fichiers de données Umber Finch non ouverts.'),
               msg('A negative result cannot rule out past activity.',
                   'Un résultat négatif ne permet pas d’exclure une activité ancienne.'),
               msg('Other accounts, cleared caches and custom locations can leave gaps.',
                   'D’autres sessions, caches purgés ou emplacements non couverts restent possibles.'),
               msg('This check cannot determine whether any documents were transmitted.',
                   'Ce diagnostic ne détermine pas si des documents ont été transmis.');
    return join("\n",@text)."\n";
}
sub save_report {
    my ($dir,$text)=@_;
    my $name=strftime('JMC-Privacy-Inspector-%Y%m%d-%H%M%S.txt',localtime);
    return unless "$dir/$name" =~ /\A(\/[^\0\r\n]+)\z/;
    my $dest=$1;
    sysopen(my $out,$dest,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600) or return;
    binmode $out,':encoding(UTF-8)';
    return unless print {$out} $text;
    return unless close $out;
    return $name;
}
sub write_report {
    my ($dir,$text)=@_;
    my $name=save_report($dir,$text);
    return fail(msg('Could not write the report. Check your home folder or try again later.',
                    'Écriture impossible. Vérifiez le dossier personnel ou réessayez plus tard.')) unless $name;
    print STDERR msg("\nReport saved to ~/$name\nFinder > Go > Home  (⇧⌘H)\n",
                     "\nRapport enregistré dans ~/$name\nFinder > Aller > Départ  (⇧⌘H)\n");
    return 0;
}

# Text only, with no callbacks or external files.
sub guide_en {
    return split /^---\n/m, <<'END_GUIDE';

OPTIONAL GUIDE • Read only
Selecting a topic only displays information. If you suspect an incident,
leave everything in place and consult a trusted specialist or your IT team.

  [1] Keep Claude Desktop and check the version
  [2] Browser data
  [3] Permissions, login items, extensions and Codex settings
  [4] Understanding web records
  [5] If you have already decided to stop using Claude Desktop

  [Return] Back to the main menu
---
1   KEEP CLAUDE DESKTOP
You can keep the app. Detected versions may include cached updates.
An update may close the app and change how some features work.
If you plan to update, save your work and check connector compatibility.
On a managed Mac, check with your IT team first.
---
2   BROWSER DATA • THREE SEPARATE DECISIONS
• Cookies and site data. You may be signed out or lose preferences and
  local drafts. Check the site and profile. Safari may affect other apps.
• History. Entries can also disappear from other synced devices.
  This may be irreversible.
• Cache. Clearing it can affect all sites in the profile and trigger new
  downloads. Cancel if the scope is wider than you intended.
These changes do not erase data already received by a service.
---
3   PERMISSIONS, LOGIN ITEMS AND EXTENSIONS
You can review settings without changing them. Restricting permissions
may prevent screen sharing or file access. Disabling an extension or a
login item can interrupt an integration. Record the original setting so
you can restore it. Leave managed settings and VS Code extensions alone.
Codex settings reflect local declarations only. Unspecified means the
script found no explicit setting. A checkpoint folder or log entry cannot
tell you what data left your Mac. Do not share real logs or configuration.
MCP counts describe the main configuration only. A local process may
contact other services. An import check need not copy any data.
---
4   UNDERSTANDING WEB RECORDS
A history entry records an address. A browser cache can also contain a
response. A cache file’s modification date can differ from the request date.
The dimensions of a 1 × 1 pixel GIF do not reveal why it was loaded.
These records alone do not identify which app initiated the request
or establish any link to Umber Finch.
A title field may hold a generic label. The report omits its value.
The optional --resources check looks for known text without following it.
---
5   ONLY IF YOU HAVE ALREADY DECIDED TO STOP USING CLAUDE DESKTOP
The app’s presence alone does not justify removing it. You can keep it
and read topic 1. This tool will not uninstall anything.

Uninstalling this copy affects everyone using it. Local connectors may
stop working. Unsaved work could be lost. The online account remains.
Deleting local data is a separate decision. Without a verified backup,
projects and settings could be permanently lost.
If unsure, leave everything in place and consult a trusted specialist.
END_GUIDE
}
sub guide_fr {
    return split /^---\n/m, <<'END_GUIDE';

GUIDE FACULTATIF • Lecture seule
Choisir un sujet affiche uniquement ses conséquences. En cas d’incident
suspecté, gardez les éléments en place et demandez un avis spécialisé.

  [1] Conserver Claude Desktop et vérifier sa version
  [2] Données du navigateur
  [3] Autorisations, démarrage, extensions et réglages Codex
  [4] Comprendre les traces web
  [5] Fin d’utilisation de Claude Desktop déjà décidée

  [Entrée] Retour au menu principal
---
1   CONSERVER CLAUDE DESKTOP
Vous pouvez conserver l’application. Les versions relevées peuvent inclure
des copies en cache. Une mise à jour peut fermer l’application et modifier
certaines fonctions. Avant de la lancer, enregistrez votre travail et
vérifiez vos connecteurs. Sur un Mac géré, consultez votre service
informatique au préalable.
---
2   DONNÉES DU NAVIGATEUR • TROIS DÉCISIONS INDÉPENDANTES
• Cookies et données du site. Risque de déconnexion et de perte de
  préférences ou de brouillons locaux. Vérifiez le site et le profil.
  Avec Safari, d’autres applications peuvent aussi être touchées.
• Historique. Les visites effacées peuvent disparaître aussi des autres
  appareils synchronisés, sans possibilité de récupération.
• Cache. Le vider peut toucher tous les sites du profil et entraîner de
  nouveaux téléchargements. Si le périmètre est trop large, abstenez-vous.
Aucune de ces actions ne supprime les données déjà reçues par un service.
---
3   AUTORISATIONS, DÉMARRAGE ET EXTENSIONS
Vous pouvez consulter les réglages sans les modifier. Restreindre un droit
peut empêcher le partage d’écran ou l’accès aux fichiers. Désactiver une
extension ou un démarrage automatique peut interrompre une intégration.
Notez le réglage initial pour pouvoir le rétablir. Laissez les éléments
gérés et les extensions de VS Code inchangés.
Pour Codex, une valeur non précisée indique une déclaration non trouvée.
Un dossier ou une mention dans un journal ne suffit pas à démontrer
un envoi. Gardez les journaux et la configuration pour vous.
Seul le fichier principal est examiné pour MCP. Un programme local peut
joindre un service distant. Une détection peut se faire sans copie.
---
4   COMPRENDRE LES TRACES WEB
L’historique conserve une adresse. Le cache du navigateur peut aussi
contenir une réponse. La date de modification du fichier de cache peut
différer de celle de la requête. Les dimensions d’un GIF de 1 × 1 pixel
ne précisent pas la raison de son chargement. Ces traces seules ne permettent
ni d’identifier l’application à l’origine de la requête ni d’établir
un lien avec Umber Finch.
Un champ de titre peut contenir un libellé générique. Sa valeur reste masquée.
L’option --ressources repère des textes connus sans suivre leurs instructions.
---
5   SI LA FIN D’UTILISATION DE CLAUDE DESKTOP EST DÉJÀ DÉCIDÉE
La présence de l’application ne justifie pas à elle seule son retrait.
Vous pouvez la conserver et consulter la fiche 1. Rien ne sera désinstallé.

Une désinstallation rend cette copie indisponible pour toutes les personnes
qui l’utilisent. Des connecteurs locaux peuvent cesser de fonctionner.
Un travail non enregistré risque d’être perdu. Le compte en ligne est conservé.
Supprimer les données locales est une décision distincte. Sans sauvegarde
vérifiée, projets et réglages peuvent être perdus définitivement.
En cas de doute, laissez tout en place et demandez un avis spécialisé.
END_GUIDE
}
sub unknown_choice {
    print STDERR msg("\nUnknown choice. No action taken.\n",
                     "\nChoix non reconnu. Aucune action lancée.\n");
}
sub guide_menu {
    my @cards=$lang eq 'fr' ? guide_fr() : guide_en();
    print STDERR $cards[0];
    while (1) {
        print STDERR msg('Read a topic [1–5], or press Return to go back > ',
                         'Fiche à lire [1–5], ou Entrée pour revenir > ');
        my $choice=<STDIN>;
        return if !defined $choice || $choice =~ /\A\s*\z/;
        if ($choice =~ /\A\s*([1-5])\s*\z/) {
            my $n=$1;
            print STDERR "\n$cards[$n]\n",
                         msg("Optional details in docs/guide.en.md, section $n.\n",
                             "Détails facultatifs dans docs/guide.fr.md, rubrique $n.\n");
        } else { unknown_choice(); }
    }
}
sub interactive_menu {
    my ($dir,$text)=@_;
    my $saved=0;
    while (1) {
        print STDERR msg("\nSCAN COMPLETE • This tool deletes nothing\n",
                         "\nDIAGNOSTIC TERMINÉ • Cet outil ne supprime rien\n");
        if ($saved) {
            print STDERR msg("  [Return] Quit. Your saved report stays in your home folder.\n",
                             "  [Entrée] Quitter. Le rapport reste dans votre dossier personnel.\n");
        } else {
            print STDERR msg("  [Return] Quit without making changes (default)\n".
                             "  [R] Save a local report in your home folder. Nothing is sent.\n".
                             "      The report may include dates, versions and browser names.\n",
                             "  [Entrée] Quitter sans rien changer (choix par défaut)\n".
                             "  [R] Créer uniquement un rapport dans votre dossier personnel, sans envoi\n".
                             "      Il contient notamment des dates, versions et noms de navigateurs.\n");
        }
        print STDERR msg("  [G] Read the optional guide to the results and your choices\nYour choice, then Return > ",
                         "  [G] Consulter le guide facultatif pour comprendre les résultats et vos options\nVotre choix, puis Entrée > ");
        my $answer=<STDIN>;
        return 0 if !defined $answer || $answer=~/\A\s*\z/;
        if ($answer=~/\A\s*[gG]\s*\z/) {
            guide_menu();
        } elsif (!$saved && $answer=~/\A\s*[rR]\s*\z/) {
            my $status=write_report($dir,$text);
            return $status if $status;
            $saved=1;
        } else { unknown_choice(); }
    }
}

# A single pass produces both localized reports. The native viewer never
# has to scan twice or persist diagnostic data to switch languages.
sub app_output {
    my ($r)=@_;
    my %texts;
    my @hits=grep {total($r,$_)} @confirmable;
    if (@hits && $r->{coverage}{agents_requested} && $permission_inputs && keys %$permission_inputs
        && eval {require Digest::SHA; 1}) {
        my $payload=JSON::PP->new->canonical->utf8->encode(["rights-v1",$permission_inputs,
            {map {$_=>$r->{findings}{$_}} @hits}]);
        $texts{permissions}={id=>Digest::SHA::sha256_hex($payload)};
    }
    for my $l (qw(en fr)) {
        local $lang=$l;
        $texts{$l}=report($r);
        if (my $p=$texts{permissions}) {
            local $confirmed_rights=1;
            $p->{$l}=report($r);
            $p->{"items_$l"}=join("\n",result_lines($r,@hits));
        }
    }
    return JSON::PP->new->canonical->encode({%texts,snapshot=>snapshot($r),partial=>coverage_limited($r),version=>VERSION_DIAG});
}
sub usage {
    my $header='JMC-Privacy-Inspector.command   |   macOS   |   '.VERSION_DIAG."\n\n";
    if ($lang eq 'fr') {
        return $header.<<'HELP';
Utilisation   ./JMC-Privacy-Inspector.command [--lang fr|en|auto] [--ressources] [--base-journaux] [mode]

  Double-clic              Diagnostic local avec menu facultatif
  --texte    --text        Rapport à l’écran, sans pause
  --rapport  --report      Rapport à l’écran et fichier privé dans ~/
  --json                   Résultats agrégés sur la sortie standard
  --ressources             Rechercher des termes dans Claude, ChatGPT et Codex
  --base-journaux          Compter des lignes ciblées de la base locale de journaux Codex
  --skills                 Lire les SKILL.md de la session sans les exécuter
  --skill-file CHEMIN      Lire uniquement le fichier SKILL.md indiqué
  --agents                 Vérifier les autorisations déclarées de quatre agents
  --releve   --snapshot    Compteurs JSON pour comparaison, sur la sortie standard
  --comparer A.json B.json Comparer deux relevés sans lancer de diagnostic
  --aide     --help        Afficher cette aide sans diagnostic

Lancez le diagnostic depuis votre session, sans sudo. En mode interactif,
Entrée quitte sans rien changer. R enregistre le rapport. G affiche un
guide facultatif en lecture seule. Aucun choix ne lance de nettoyage.
HELP
    }
    return $header.<<'HELP';
Usage   ./JMC-Privacy-Inspector.command [--lang en|fr|auto] [--resources] [--log-db] [mode]

  Double-click             Local scan with optional menu
  --text    --texte        Show the report without pausing
  --report  --rapport      Show the report and save a private copy in ~/
  --json                   Write aggregate results to standard output
  --resources              Look for terms in Claude, ChatGPT and Codex files
  --log-db                 Count selected rows in the local Codex log database
  --skills                 Review user SKILL.md files without running them
  --skill-file PATH        Read only the specified SKILL.md file
  --agents                 Check four agents’ declared user permissions
  --snapshot               Print comparison counters as JSON to standard output
  --compare A.json B.json  Compare two snapshots without running a check
  --help    --aide         Show this help without running a scan

Run from your own account, without sudo. In interactive mode, Return quits
without changes. R saves the report. G displays an optional read-only guide.
No option runs a cleanup.
HELP
}
sub main {
    binmode STDOUT,':encoding(UTF-8)';
    binmode STDERR,':encoding(UTF-8)';
    my (@compare,$selected);
    local ($skills,$agents)=(0,0);
    my %modes=('--snapshot'=>'snapshot','--releve'=>'snapshot','--app-output'=>'app','--text'=>'text','--texte'=>'text','--report'=>'report','--rapport'=>'report',
               '--json'=>'json','--help'=>'help','--aide'=>'help','-h'=>'help');
    local $resources=0;
    local $logdb=0;
    my ($mode,$requested,$bad)=('',undef,0);
    my @args=@ARGV;
    while (@args) {
        my $a=shift @args;
        if ($a eq '--lang' || $a=~/\A--lang=(.*)\z/) {
            my $value=$a eq '--lang' ? shift @args : $1;
            if (defined $requested || !defined $value || $value!~/\A(?:en|fr|auto)\z/) {
                $bad=1;
                last;
            }
            $requested=$value;
        } elsif (!$resources && ($a eq '--resources' || $a eq '--ressources')) {
            $resources=1;
        } elsif (!$logdb && ($a eq '--log-db' || $a eq '--base-journaux')) {
            $logdb=1;
        } elsif (!$skills && $a eq '--skills') {
            $skills=1;
        } elsif (!$agents && $a eq '--agents') {
            $agents=1;
        } elsif (!$mode && ($a eq '--skill-file' || $a eq '--app-skill')) {
            $selected=shift @args;
            $mode=$a eq '--app-skill'?'appskill':'single';
            $bad=1 unless defined $selected && $selected !~ /^--/;
        } elsif (!$mode && ($a eq '--compare' || $a eq '--comparer' || $a eq '--app-compare')) {
            $mode=$a eq '--app-compare'?'appcompare':'compare';
            @compare=splice(@args,0,2);
            $bad=1 unless @compare==2 && !grep {/^--/} @compare;
            pop @compare if $mode eq 'appcompare' && ($compare[1]//'') eq '-';
        } elsif (!$mode && exists $modes{$a}) {
            $mode=$modes{$a};
        } else { $bad=1; }
    }
    $lang=language($requested//'auto');
    $bad=1 if (@compare || defined $selected) && ($skills || $agents || $logdb || $resources);
    if ($bad) { print STDERR usage(); return 64; }
    if ($mode eq 'help') { print usage(); return 0; }
    return fail(msg('This tool requires macOS.','Cet outil est destiné à macOS.')) unless $^O eq 'darwin';
    return fail(msg('Run from your own account, without sudo.',
                    'Exécutez le diagnostic depuis votre session, sans sudo.')) if $>==0 || $< != $>;
    return one_skill($mode eq 'appskill',$selected) if defined $selected;
    return compare_mode($mode eq 'appcompare',@compare) if @compare;
    my $dir=(getpwuid($<))[7];
    return fail(msg('Could not verify the current home folder.',
                    'Impossible de vérifier le dossier de la session.'))
        unless defined $dir && $dir=~m{\A/[^\r\n\0]+\z} && -d $dir && -d "$dir/Library" && (stat($dir))[4]==$<;
    local $interactive=($mode eq '' && -t STDIN && -t STDOUT);
    if ($interactive) {
        print STDERR msg("\nJMC Privacy Inspector\nRead-only scan. Nothing is sent. This may take a few minutes.\n\n",
                         "\nJMC Privacy Inspector\nLecture seule. Aucun envoi. Comptez quelques instants.\n\n");
    }
    local $permission_inputs=($mode eq 'app' && $agents)?{}:undef;
    my $r=audit($dir,'',0);
    $r->{date}=strftime('%Y-%m-%d',localtime);
    if ($mode eq 'snapshot') { print JSON::PP->new->canonical->encode(snapshot($r)),"\n";return 0; }
    if ($mode eq 'app') { print app_output($r); return 0; }
    if ($mode eq 'json') {
        ($r->{verdict})=verdict($r,0);
        print JSON::PP->new->canonical->pretty->encode($r);
        return 0;
    }
    my $txt=report($r);
    print $txt;
    return interactive_menu($dir,$txt) if $interactive;
    return write_report($dir,$txt) if $mode eq 'report';
    return 0;
}
sub fail {print STDERR "$_[0]\n";return 1;}
# Offline Unicode Emoji 18.0 data, derived from the RGI_Emoji_ZWJ_Sequence
# rows of https://www.unicode.org/Public/emoji/latest/emoji-zwj-sequences.txt
# SHA-256 f61b5213bdf85a57741a9f903cb38d0f39a3d13be6ff4aca3b39857e859a9191
# Each token lists the hexadecimal code points of one complete sequence.
# UNICODE LICENSE V3
#
# COPYRIGHT AND PERMISSION NOTICE
#
# Copyright © 1991-2027 Unicode, Inc.
#
# NOTICE TO USER: Carefully read the following legal agreement. BY
# DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
# SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
# TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
# DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.
#
# Permission is hereby granted, free of charge, to any person obtaining a
# copy of data files and any associated documentation (the "Data Files") or
# software and any associated documentation (the "Software") to deal in the
# Data Files or Software without restriction, including without limitation
# the rights to use, copy, modify, merge, publish, distribute, and/or sell
# copies of the Data Files or Software, and to permit persons to whom the
# Data Files or Software are furnished to do so, provided that either (a)
# this copyright and permission notice appear with all copies of the Data
# Files or Software, or (b) this copyright and permission notice appear in
# associated Documentation.
#
# THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
# KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
# THIRD PARTY RIGHTS.
#
# IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
# BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
# OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
# WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
# ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
# FILES OR SOFTWARE.
#
# Except as contained in this notice, the name of a copyright holder shall
# not be used in advertising or otherwise to promote the sale, use or other
# dealings in these Data Files or Software without prior written
# authorization of the copyright holder.
sub emoji_zwj_table { return qw(
    1F344-200D-1F7EB 1F34B-200D-1F7E9 1F3C3-1F3FB-200D-2640-FE0F 1F3C3-1F3FB-200D-2640-FE0F-200D-27A1-FE0F
    1F3C3-1F3FB-200D-2642-FE0F 1F3C3-1F3FB-200D-2642-FE0F-200D-27A1-FE0F 1F3C3-1F3FB-200D-27A1-FE0F
    1F3C3-1F3FC-200D-2640-FE0F 1F3C3-1F3FC-200D-2640-FE0F-200D-27A1-FE0F 1F3C3-1F3FC-200D-2642-FE0F
    1F3C3-1F3FC-200D-2642-FE0F-200D-27A1-FE0F 1F3C3-1F3FC-200D-27A1-FE0F 1F3C3-1F3FD-200D-2640-FE0F
    1F3C3-1F3FD-200D-2640-FE0F-200D-27A1-FE0F 1F3C3-1F3FD-200D-2642-FE0F
    1F3C3-1F3FD-200D-2642-FE0F-200D-27A1-FE0F 1F3C3-1F3FD-200D-27A1-FE0F 1F3C3-1F3FE-200D-2640-FE0F
    1F3C3-1F3FE-200D-2640-FE0F-200D-27A1-FE0F 1F3C3-1F3FE-200D-2642-FE0F
    1F3C3-1F3FE-200D-2642-FE0F-200D-27A1-FE0F 1F3C3-1F3FE-200D-27A1-FE0F 1F3C3-1F3FF-200D-2640-FE0F
    1F3C3-1F3FF-200D-2640-FE0F-200D-27A1-FE0F 1F3C3-1F3FF-200D-2642-FE0F
    1F3C3-1F3FF-200D-2642-FE0F-200D-27A1-FE0F 1F3C3-1F3FF-200D-27A1-FE0F 1F3C3-200D-2640-FE0F
    1F3C3-200D-2640-FE0F-200D-27A1-FE0F 1F3C3-200D-2642-FE0F 1F3C3-200D-2642-FE0F-200D-27A1-FE0F
    1F3C3-200D-27A1-FE0F 1F3C4-1F3FB-200D-2640-FE0F 1F3C4-1F3FB-200D-2642-FE0F 1F3C4-1F3FC-200D-2640-FE0F
    1F3C4-1F3FC-200D-2642-FE0F 1F3C4-1F3FD-200D-2640-FE0F 1F3C4-1F3FD-200D-2642-FE0F
    1F3C4-1F3FE-200D-2640-FE0F 1F3C4-1F3FE-200D-2642-FE0F 1F3C4-1F3FF-200D-2640-FE0F
    1F3C4-1F3FF-200D-2642-FE0F 1F3C4-200D-2640-FE0F 1F3C4-200D-2642-FE0F 1F3CA-1F3FB-200D-2640-FE0F
    1F3CA-1F3FB-200D-2642-FE0F 1F3CA-1F3FC-200D-2640-FE0F 1F3CA-1F3FC-200D-2642-FE0F
    1F3CA-1F3FD-200D-2640-FE0F 1F3CA-1F3FD-200D-2642-FE0F 1F3CA-1F3FE-200D-2640-FE0F
    1F3CA-1F3FE-200D-2642-FE0F 1F3CA-1F3FF-200D-2640-FE0F 1F3CA-1F3FF-200D-2642-FE0F 1F3CA-200D-2640-FE0F
    1F3CA-200D-2642-FE0F 1F3CB-1F3FB-200D-2640-FE0F 1F3CB-1F3FB-200D-2642-FE0F 1F3CB-1F3FC-200D-2640-FE0F
    1F3CB-1F3FC-200D-2642-FE0F 1F3CB-1F3FD-200D-2640-FE0F 1F3CB-1F3FD-200D-2642-FE0F
    1F3CB-1F3FE-200D-2640-FE0F 1F3CB-1F3FE-200D-2642-FE0F 1F3CB-1F3FF-200D-2640-FE0F
    1F3CB-1F3FF-200D-2642-FE0F 1F3CB-FE0F-200D-2640-FE0F 1F3CB-FE0F-200D-2642-FE0F 1F3CC-1F3FB-200D-2640-FE0F
    1F3CC-1F3FB-200D-2642-FE0F 1F3CC-1F3FC-200D-2640-FE0F 1F3CC-1F3FC-200D-2642-FE0F
    1F3CC-1F3FD-200D-2640-FE0F 1F3CC-1F3FD-200D-2642-FE0F 1F3CC-1F3FE-200D-2640-FE0F
    1F3CC-1F3FE-200D-2642-FE0F 1F3CC-1F3FF-200D-2640-FE0F 1F3CC-1F3FF-200D-2642-FE0F 1F3CC-FE0F-200D-2640-FE0F
    1F3CC-FE0F-200D-2642-FE0F 1F3F3-FE0F-200D-1F308 1F3F3-FE0F-200D-26A7-FE0F 1F3F4-200D-2620-FE0F
    1F408-200D-2B1B 1F415-200D-1F9BA 1F426-200D-1F525 1F426-200D-2B1B 1F43B-200D-2744-FE0F
    1F441-FE0F-200D-1F5E8-FE0F 1F468-1F3FB-200D-1F33E 1F468-1F3FB-200D-1F373 1F468-1F3FB-200D-1F37C
    1F468-1F3FB-200D-1F393 1F468-1F3FB-200D-1F3A4 1F468-1F3FB-200D-1F3A8 1F468-1F3FB-200D-1F3EB
    1F468-1F3FB-200D-1F3ED 1F468-1F3FB-200D-1F430-200D-1F468-1F3FC 1F468-1F3FB-200D-1F430-200D-1F468-1F3FD
    1F468-1F3FB-200D-1F430-200D-1F468-1F3FE 1F468-1F3FB-200D-1F430-200D-1F468-1F3FF 1F468-1F3FB-200D-1F4BB
    1F468-1F3FB-200D-1F4BC 1F468-1F3FB-200D-1F527 1F468-1F3FB-200D-1F52C 1F468-1F3FB-200D-1F680
    1F468-1F3FB-200D-1F692 1F468-1F3FB-200D-1F91D-200D-1F468-1F3FC 1F468-1F3FB-200D-1F91D-200D-1F468-1F3FD
    1F468-1F3FB-200D-1F91D-200D-1F468-1F3FE 1F468-1F3FB-200D-1F91D-200D-1F468-1F3FF 1F468-1F3FB-200D-1F9AF
    1F468-1F3FB-200D-1F9AF-200D-27A1-FE0F 1F468-1F3FB-200D-1F9B0 1F468-1F3FB-200D-1F9B1 1F468-1F3FB-200D-1F9B2
    1F468-1F3FB-200D-1F9B3 1F468-1F3FB-200D-1F9BC 1F468-1F3FB-200D-1F9BC-200D-27A1-FE0F 1F468-1F3FB-200D-1F9BD
    1F468-1F3FB-200D-1F9BD-200D-27A1-FE0F 1F468-1F3FB-200D-1FAEF-200D-1F468-1F3FC
    1F468-1F3FB-200D-1FAEF-200D-1F468-1F3FD 1F468-1F3FB-200D-1FAEF-200D-1F468-1F3FE
    1F468-1F3FB-200D-1FAEF-200D-1F468-1F3FF 1F468-1F3FB-200D-2695-FE0F 1F468-1F3FB-200D-2696-FE0F
    1F468-1F3FB-200D-2708-FE0F 1F468-1F3FB-200D-2764-FE0F-200D-1F468-1F3FB
    1F468-1F3FB-200D-2764-FE0F-200D-1F468-1F3FC 1F468-1F3FB-200D-2764-FE0F-200D-1F468-1F3FD
    1F468-1F3FB-200D-2764-FE0F-200D-1F468-1F3FE 1F468-1F3FB-200D-2764-FE0F-200D-1F468-1F3FF
    1F468-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F468-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F468-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F468-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F468-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF 1F468-1F3FC-200D-1F33E 1F468-1F3FC-200D-1F373
    1F468-1F3FC-200D-1F37C 1F468-1F3FC-200D-1F393 1F468-1F3FC-200D-1F3A4 1F468-1F3FC-200D-1F3A8
    1F468-1F3FC-200D-1F3EB 1F468-1F3FC-200D-1F3ED 1F468-1F3FC-200D-1F430-200D-1F468-1F3FB
    1F468-1F3FC-200D-1F430-200D-1F468-1F3FD 1F468-1F3FC-200D-1F430-200D-1F468-1F3FE
    1F468-1F3FC-200D-1F430-200D-1F468-1F3FF 1F468-1F3FC-200D-1F4BB 1F468-1F3FC-200D-1F4BC
    1F468-1F3FC-200D-1F527 1F468-1F3FC-200D-1F52C 1F468-1F3FC-200D-1F680 1F468-1F3FC-200D-1F692
    1F468-1F3FC-200D-1F91D-200D-1F468-1F3FB 1F468-1F3FC-200D-1F91D-200D-1F468-1F3FD
    1F468-1F3FC-200D-1F91D-200D-1F468-1F3FE 1F468-1F3FC-200D-1F91D-200D-1F468-1F3FF 1F468-1F3FC-200D-1F9AF
    1F468-1F3FC-200D-1F9AF-200D-27A1-FE0F 1F468-1F3FC-200D-1F9B0 1F468-1F3FC-200D-1F9B1 1F468-1F3FC-200D-1F9B2
    1F468-1F3FC-200D-1F9B3 1F468-1F3FC-200D-1F9BC 1F468-1F3FC-200D-1F9BC-200D-27A1-FE0F 1F468-1F3FC-200D-1F9BD
    1F468-1F3FC-200D-1F9BD-200D-27A1-FE0F 1F468-1F3FC-200D-1FAEF-200D-1F468-1F3FB
    1F468-1F3FC-200D-1FAEF-200D-1F468-1F3FD 1F468-1F3FC-200D-1FAEF-200D-1F468-1F3FE
    1F468-1F3FC-200D-1FAEF-200D-1F468-1F3FF 1F468-1F3FC-200D-2695-FE0F 1F468-1F3FC-200D-2696-FE0F
    1F468-1F3FC-200D-2708-FE0F 1F468-1F3FC-200D-2764-FE0F-200D-1F468-1F3FB
    1F468-1F3FC-200D-2764-FE0F-200D-1F468-1F3FC 1F468-1F3FC-200D-2764-FE0F-200D-1F468-1F3FD
    1F468-1F3FC-200D-2764-FE0F-200D-1F468-1F3FE 1F468-1F3FC-200D-2764-FE0F-200D-1F468-1F3FF
    1F468-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F468-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F468-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F468-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F468-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF 1F468-1F3FD-200D-1F33E 1F468-1F3FD-200D-1F373
    1F468-1F3FD-200D-1F37C 1F468-1F3FD-200D-1F393 1F468-1F3FD-200D-1F3A4 1F468-1F3FD-200D-1F3A8
    1F468-1F3FD-200D-1F3EB 1F468-1F3FD-200D-1F3ED 1F468-1F3FD-200D-1F430-200D-1F468-1F3FB
    1F468-1F3FD-200D-1F430-200D-1F468-1F3FC 1F468-1F3FD-200D-1F430-200D-1F468-1F3FE
    1F468-1F3FD-200D-1F430-200D-1F468-1F3FF 1F468-1F3FD-200D-1F4BB 1F468-1F3FD-200D-1F4BC
    1F468-1F3FD-200D-1F527 1F468-1F3FD-200D-1F52C 1F468-1F3FD-200D-1F680 1F468-1F3FD-200D-1F692
    1F468-1F3FD-200D-1F91D-200D-1F468-1F3FB 1F468-1F3FD-200D-1F91D-200D-1F468-1F3FC
    1F468-1F3FD-200D-1F91D-200D-1F468-1F3FE 1F468-1F3FD-200D-1F91D-200D-1F468-1F3FF 1F468-1F3FD-200D-1F9AF
    1F468-1F3FD-200D-1F9AF-200D-27A1-FE0F 1F468-1F3FD-200D-1F9B0 1F468-1F3FD-200D-1F9B1 1F468-1F3FD-200D-1F9B2
    1F468-1F3FD-200D-1F9B3 1F468-1F3FD-200D-1F9BC 1F468-1F3FD-200D-1F9BC-200D-27A1-FE0F 1F468-1F3FD-200D-1F9BD
    1F468-1F3FD-200D-1F9BD-200D-27A1-FE0F 1F468-1F3FD-200D-1FAEF-200D-1F468-1F3FB
    1F468-1F3FD-200D-1FAEF-200D-1F468-1F3FC 1F468-1F3FD-200D-1FAEF-200D-1F468-1F3FE
    1F468-1F3FD-200D-1FAEF-200D-1F468-1F3FF 1F468-1F3FD-200D-2695-FE0F 1F468-1F3FD-200D-2696-FE0F
    1F468-1F3FD-200D-2708-FE0F 1F468-1F3FD-200D-2764-FE0F-200D-1F468-1F3FB
    1F468-1F3FD-200D-2764-FE0F-200D-1F468-1F3FC 1F468-1F3FD-200D-2764-FE0F-200D-1F468-1F3FD
    1F468-1F3FD-200D-2764-FE0F-200D-1F468-1F3FE 1F468-1F3FD-200D-2764-FE0F-200D-1F468-1F3FF
    1F468-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F468-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F468-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F468-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F468-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF 1F468-1F3FE-200D-1F33E 1F468-1F3FE-200D-1F373
    1F468-1F3FE-200D-1F37C 1F468-1F3FE-200D-1F393 1F468-1F3FE-200D-1F3A4 1F468-1F3FE-200D-1F3A8
    1F468-1F3FE-200D-1F3EB 1F468-1F3FE-200D-1F3ED 1F468-1F3FE-200D-1F430-200D-1F468-1F3FB
    1F468-1F3FE-200D-1F430-200D-1F468-1F3FC 1F468-1F3FE-200D-1F430-200D-1F468-1F3FD
    1F468-1F3FE-200D-1F430-200D-1F468-1F3FF 1F468-1F3FE-200D-1F4BB 1F468-1F3FE-200D-1F4BC
    1F468-1F3FE-200D-1F527 1F468-1F3FE-200D-1F52C 1F468-1F3FE-200D-1F680 1F468-1F3FE-200D-1F692
    1F468-1F3FE-200D-1F91D-200D-1F468-1F3FB 1F468-1F3FE-200D-1F91D-200D-1F468-1F3FC
    1F468-1F3FE-200D-1F91D-200D-1F468-1F3FD 1F468-1F3FE-200D-1F91D-200D-1F468-1F3FF 1F468-1F3FE-200D-1F9AF
    1F468-1F3FE-200D-1F9AF-200D-27A1-FE0F 1F468-1F3FE-200D-1F9B0 1F468-1F3FE-200D-1F9B1 1F468-1F3FE-200D-1F9B2
    1F468-1F3FE-200D-1F9B3 1F468-1F3FE-200D-1F9BC 1F468-1F3FE-200D-1F9BC-200D-27A1-FE0F 1F468-1F3FE-200D-1F9BD
    1F468-1F3FE-200D-1F9BD-200D-27A1-FE0F 1F468-1F3FE-200D-1FAEF-200D-1F468-1F3FB
    1F468-1F3FE-200D-1FAEF-200D-1F468-1F3FC 1F468-1F3FE-200D-1FAEF-200D-1F468-1F3FD
    1F468-1F3FE-200D-1FAEF-200D-1F468-1F3FF 1F468-1F3FE-200D-2695-FE0F 1F468-1F3FE-200D-2696-FE0F
    1F468-1F3FE-200D-2708-FE0F 1F468-1F3FE-200D-2764-FE0F-200D-1F468-1F3FB
    1F468-1F3FE-200D-2764-FE0F-200D-1F468-1F3FC 1F468-1F3FE-200D-2764-FE0F-200D-1F468-1F3FD
    1F468-1F3FE-200D-2764-FE0F-200D-1F468-1F3FE 1F468-1F3FE-200D-2764-FE0F-200D-1F468-1F3FF
    1F468-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F468-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F468-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F468-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F468-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF 1F468-1F3FF-200D-1F33E 1F468-1F3FF-200D-1F373
    1F468-1F3FF-200D-1F37C 1F468-1F3FF-200D-1F393 1F468-1F3FF-200D-1F3A4 1F468-1F3FF-200D-1F3A8
    1F468-1F3FF-200D-1F3EB 1F468-1F3FF-200D-1F3ED 1F468-1F3FF-200D-1F430-200D-1F468-1F3FB
    1F468-1F3FF-200D-1F430-200D-1F468-1F3FC 1F468-1F3FF-200D-1F430-200D-1F468-1F3FD
    1F468-1F3FF-200D-1F430-200D-1F468-1F3FE 1F468-1F3FF-200D-1F4BB 1F468-1F3FF-200D-1F4BC
    1F468-1F3FF-200D-1F527 1F468-1F3FF-200D-1F52C 1F468-1F3FF-200D-1F680 1F468-1F3FF-200D-1F692
    1F468-1F3FF-200D-1F91D-200D-1F468-1F3FB 1F468-1F3FF-200D-1F91D-200D-1F468-1F3FC
    1F468-1F3FF-200D-1F91D-200D-1F468-1F3FD 1F468-1F3FF-200D-1F91D-200D-1F468-1F3FE 1F468-1F3FF-200D-1F9AF
    1F468-1F3FF-200D-1F9AF-200D-27A1-FE0F 1F468-1F3FF-200D-1F9B0 1F468-1F3FF-200D-1F9B1 1F468-1F3FF-200D-1F9B2
    1F468-1F3FF-200D-1F9B3 1F468-1F3FF-200D-1F9BC 1F468-1F3FF-200D-1F9BC-200D-27A1-FE0F 1F468-1F3FF-200D-1F9BD
    1F468-1F3FF-200D-1F9BD-200D-27A1-FE0F 1F468-1F3FF-200D-1FAEF-200D-1F468-1F3FB
    1F468-1F3FF-200D-1FAEF-200D-1F468-1F3FC 1F468-1F3FF-200D-1FAEF-200D-1F468-1F3FD
    1F468-1F3FF-200D-1FAEF-200D-1F468-1F3FE 1F468-1F3FF-200D-2695-FE0F 1F468-1F3FF-200D-2696-FE0F
    1F468-1F3FF-200D-2708-FE0F 1F468-1F3FF-200D-2764-FE0F-200D-1F468-1F3FB
    1F468-1F3FF-200D-2764-FE0F-200D-1F468-1F3FC 1F468-1F3FF-200D-2764-FE0F-200D-1F468-1F3FD
    1F468-1F3FF-200D-2764-FE0F-200D-1F468-1F3FE 1F468-1F3FF-200D-2764-FE0F-200D-1F468-1F3FF
    1F468-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F468-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F468-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F468-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F468-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF 1F468-200D-1F33E 1F468-200D-1F373 1F468-200D-1F37C
    1F468-200D-1F393 1F468-200D-1F3A4 1F468-200D-1F3A8 1F468-200D-1F3EB 1F468-200D-1F3ED 1F468-200D-1F466
    1F468-200D-1F466-200D-1F466 1F468-200D-1F467 1F468-200D-1F467-200D-1F466 1F468-200D-1F467-200D-1F467
    1F468-200D-1F468-200D-1F466 1F468-200D-1F468-200D-1F466-200D-1F466 1F468-200D-1F468-200D-1F467
    1F468-200D-1F468-200D-1F467-200D-1F466 1F468-200D-1F468-200D-1F467-200D-1F467 1F468-200D-1F469-200D-1F466
    1F468-200D-1F469-200D-1F466-200D-1F466 1F468-200D-1F469-200D-1F467 1F468-200D-1F469-200D-1F467-200D-1F466
    1F468-200D-1F469-200D-1F467-200D-1F467 1F468-200D-1F4BB 1F468-200D-1F4BC 1F468-200D-1F527 1F468-200D-1F52C
    1F468-200D-1F680 1F468-200D-1F692 1F468-200D-1F9AF 1F468-200D-1F9AF-200D-27A1-FE0F 1F468-200D-1F9B0
    1F468-200D-1F9B1 1F468-200D-1F9B2 1F468-200D-1F9B3 1F468-200D-1F9BC 1F468-200D-1F9BC-200D-27A1-FE0F
    1F468-200D-1F9BD 1F468-200D-1F9BD-200D-27A1-FE0F 1F468-200D-2695-FE0F 1F468-200D-2696-FE0F
    1F468-200D-2708-FE0F 1F468-200D-2764-FE0F-200D-1F468 1F468-200D-2764-FE0F-200D-1F48B-200D-1F468
    1F469-1F3FB-200D-1F33E 1F469-1F3FB-200D-1F373 1F469-1F3FB-200D-1F37C 1F469-1F3FB-200D-1F393
    1F469-1F3FB-200D-1F3A4 1F469-1F3FB-200D-1F3A8 1F469-1F3FB-200D-1F3EB 1F469-1F3FB-200D-1F3ED
    1F469-1F3FB-200D-1F430-200D-1F469-1F3FC 1F469-1F3FB-200D-1F430-200D-1F469-1F3FD
    1F469-1F3FB-200D-1F430-200D-1F469-1F3FE 1F469-1F3FB-200D-1F430-200D-1F469-1F3FF 1F469-1F3FB-200D-1F4BB
    1F469-1F3FB-200D-1F4BC 1F469-1F3FB-200D-1F527 1F469-1F3FB-200D-1F52C 1F469-1F3FB-200D-1F680
    1F469-1F3FB-200D-1F692 1F469-1F3FB-200D-1F91D-200D-1F468-1F3FC 1F469-1F3FB-200D-1F91D-200D-1F468-1F3FD
    1F469-1F3FB-200D-1F91D-200D-1F468-1F3FE 1F469-1F3FB-200D-1F91D-200D-1F468-1F3FF
    1F469-1F3FB-200D-1F91D-200D-1F469-1F3FC 1F469-1F3FB-200D-1F91D-200D-1F469-1F3FD
    1F469-1F3FB-200D-1F91D-200D-1F469-1F3FE 1F469-1F3FB-200D-1F91D-200D-1F469-1F3FF 1F469-1F3FB-200D-1F9AF
    1F469-1F3FB-200D-1F9AF-200D-27A1-FE0F 1F469-1F3FB-200D-1F9B0 1F469-1F3FB-200D-1F9B1 1F469-1F3FB-200D-1F9B2
    1F469-1F3FB-200D-1F9B3 1F469-1F3FB-200D-1F9BC 1F469-1F3FB-200D-1F9BC-200D-27A1-FE0F 1F469-1F3FB-200D-1F9BD
    1F469-1F3FB-200D-1F9BD-200D-27A1-FE0F 1F469-1F3FB-200D-1FAEF-200D-1F469-1F3FC
    1F469-1F3FB-200D-1FAEF-200D-1F469-1F3FD 1F469-1F3FB-200D-1FAEF-200D-1F469-1F3FE
    1F469-1F3FB-200D-1FAEF-200D-1F469-1F3FF 1F469-1F3FB-200D-2695-FE0F 1F469-1F3FB-200D-2696-FE0F
    1F469-1F3FB-200D-2708-FE0F 1F469-1F3FB-200D-2764-FE0F-200D-1F468-1F3FB
    1F469-1F3FB-200D-2764-FE0F-200D-1F468-1F3FC 1F469-1F3FB-200D-2764-FE0F-200D-1F468-1F3FD
    1F469-1F3FB-200D-2764-FE0F-200D-1F468-1F3FE 1F469-1F3FB-200D-2764-FE0F-200D-1F468-1F3FF
    1F469-1F3FB-200D-2764-FE0F-200D-1F469-1F3FB 1F469-1F3FB-200D-2764-FE0F-200D-1F469-1F3FC
    1F469-1F3FB-200D-2764-FE0F-200D-1F469-1F3FD 1F469-1F3FB-200D-2764-FE0F-200D-1F469-1F3FE
    1F469-1F3FB-200D-2764-FE0F-200D-1F469-1F3FF 1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FB
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FC
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FD
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FE
    1F469-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FF 1F469-1F3FC-200D-1F33E 1F469-1F3FC-200D-1F373
    1F469-1F3FC-200D-1F37C 1F469-1F3FC-200D-1F393 1F469-1F3FC-200D-1F3A4 1F469-1F3FC-200D-1F3A8
    1F469-1F3FC-200D-1F3EB 1F469-1F3FC-200D-1F3ED 1F469-1F3FC-200D-1F430-200D-1F469-1F3FB
    1F469-1F3FC-200D-1F430-200D-1F469-1F3FD 1F469-1F3FC-200D-1F430-200D-1F469-1F3FE
    1F469-1F3FC-200D-1F430-200D-1F469-1F3FF 1F469-1F3FC-200D-1F4BB 1F469-1F3FC-200D-1F4BC
    1F469-1F3FC-200D-1F527 1F469-1F3FC-200D-1F52C 1F469-1F3FC-200D-1F680 1F469-1F3FC-200D-1F692
    1F469-1F3FC-200D-1F91D-200D-1F468-1F3FB 1F469-1F3FC-200D-1F91D-200D-1F468-1F3FD
    1F469-1F3FC-200D-1F91D-200D-1F468-1F3FE 1F469-1F3FC-200D-1F91D-200D-1F468-1F3FF
    1F469-1F3FC-200D-1F91D-200D-1F469-1F3FB 1F469-1F3FC-200D-1F91D-200D-1F469-1F3FD
    1F469-1F3FC-200D-1F91D-200D-1F469-1F3FE 1F469-1F3FC-200D-1F91D-200D-1F469-1F3FF 1F469-1F3FC-200D-1F9AF
    1F469-1F3FC-200D-1F9AF-200D-27A1-FE0F 1F469-1F3FC-200D-1F9B0 1F469-1F3FC-200D-1F9B1 1F469-1F3FC-200D-1F9B2
    1F469-1F3FC-200D-1F9B3 1F469-1F3FC-200D-1F9BC 1F469-1F3FC-200D-1F9BC-200D-27A1-FE0F 1F469-1F3FC-200D-1F9BD
    1F469-1F3FC-200D-1F9BD-200D-27A1-FE0F 1F469-1F3FC-200D-1FAEF-200D-1F469-1F3FB
    1F469-1F3FC-200D-1FAEF-200D-1F469-1F3FD 1F469-1F3FC-200D-1FAEF-200D-1F469-1F3FE
    1F469-1F3FC-200D-1FAEF-200D-1F469-1F3FF 1F469-1F3FC-200D-2695-FE0F 1F469-1F3FC-200D-2696-FE0F
    1F469-1F3FC-200D-2708-FE0F 1F469-1F3FC-200D-2764-FE0F-200D-1F468-1F3FB
    1F469-1F3FC-200D-2764-FE0F-200D-1F468-1F3FC 1F469-1F3FC-200D-2764-FE0F-200D-1F468-1F3FD
    1F469-1F3FC-200D-2764-FE0F-200D-1F468-1F3FE 1F469-1F3FC-200D-2764-FE0F-200D-1F468-1F3FF
    1F469-1F3FC-200D-2764-FE0F-200D-1F469-1F3FB 1F469-1F3FC-200D-2764-FE0F-200D-1F469-1F3FC
    1F469-1F3FC-200D-2764-FE0F-200D-1F469-1F3FD 1F469-1F3FC-200D-2764-FE0F-200D-1F469-1F3FE
    1F469-1F3FC-200D-2764-FE0F-200D-1F469-1F3FF 1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FB
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FC
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FD
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FE
    1F469-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FF 1F469-1F3FD-200D-1F33E 1F469-1F3FD-200D-1F373
    1F469-1F3FD-200D-1F37C 1F469-1F3FD-200D-1F393 1F469-1F3FD-200D-1F3A4 1F469-1F3FD-200D-1F3A8
    1F469-1F3FD-200D-1F3EB 1F469-1F3FD-200D-1F3ED 1F469-1F3FD-200D-1F430-200D-1F469-1F3FB
    1F469-1F3FD-200D-1F430-200D-1F469-1F3FC 1F469-1F3FD-200D-1F430-200D-1F469-1F3FE
    1F469-1F3FD-200D-1F430-200D-1F469-1F3FF 1F469-1F3FD-200D-1F4BB 1F469-1F3FD-200D-1F4BC
    1F469-1F3FD-200D-1F527 1F469-1F3FD-200D-1F52C 1F469-1F3FD-200D-1F680 1F469-1F3FD-200D-1F692
    1F469-1F3FD-200D-1F91D-200D-1F468-1F3FB 1F469-1F3FD-200D-1F91D-200D-1F468-1F3FC
    1F469-1F3FD-200D-1F91D-200D-1F468-1F3FE 1F469-1F3FD-200D-1F91D-200D-1F468-1F3FF
    1F469-1F3FD-200D-1F91D-200D-1F469-1F3FB 1F469-1F3FD-200D-1F91D-200D-1F469-1F3FC
    1F469-1F3FD-200D-1F91D-200D-1F469-1F3FE 1F469-1F3FD-200D-1F91D-200D-1F469-1F3FF 1F469-1F3FD-200D-1F9AF
    1F469-1F3FD-200D-1F9AF-200D-27A1-FE0F 1F469-1F3FD-200D-1F9B0 1F469-1F3FD-200D-1F9B1 1F469-1F3FD-200D-1F9B2
    1F469-1F3FD-200D-1F9B3 1F469-1F3FD-200D-1F9BC 1F469-1F3FD-200D-1F9BC-200D-27A1-FE0F 1F469-1F3FD-200D-1F9BD
    1F469-1F3FD-200D-1F9BD-200D-27A1-FE0F 1F469-1F3FD-200D-1FAEF-200D-1F469-1F3FB
    1F469-1F3FD-200D-1FAEF-200D-1F469-1F3FC 1F469-1F3FD-200D-1FAEF-200D-1F469-1F3FE
    1F469-1F3FD-200D-1FAEF-200D-1F469-1F3FF 1F469-1F3FD-200D-2695-FE0F 1F469-1F3FD-200D-2696-FE0F
    1F469-1F3FD-200D-2708-FE0F 1F469-1F3FD-200D-2764-FE0F-200D-1F468-1F3FB
    1F469-1F3FD-200D-2764-FE0F-200D-1F468-1F3FC 1F469-1F3FD-200D-2764-FE0F-200D-1F468-1F3FD
    1F469-1F3FD-200D-2764-FE0F-200D-1F468-1F3FE 1F469-1F3FD-200D-2764-FE0F-200D-1F468-1F3FF
    1F469-1F3FD-200D-2764-FE0F-200D-1F469-1F3FB 1F469-1F3FD-200D-2764-FE0F-200D-1F469-1F3FC
    1F469-1F3FD-200D-2764-FE0F-200D-1F469-1F3FD 1F469-1F3FD-200D-2764-FE0F-200D-1F469-1F3FE
    1F469-1F3FD-200D-2764-FE0F-200D-1F469-1F3FF 1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FB
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FC
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FD
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FE
    1F469-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FF 1F469-1F3FE-200D-1F33E 1F469-1F3FE-200D-1F373
    1F469-1F3FE-200D-1F37C 1F469-1F3FE-200D-1F393 1F469-1F3FE-200D-1F3A4 1F469-1F3FE-200D-1F3A8
    1F469-1F3FE-200D-1F3EB 1F469-1F3FE-200D-1F3ED 1F469-1F3FE-200D-1F430-200D-1F469-1F3FB
    1F469-1F3FE-200D-1F430-200D-1F469-1F3FC 1F469-1F3FE-200D-1F430-200D-1F469-1F3FD
    1F469-1F3FE-200D-1F430-200D-1F469-1F3FF 1F469-1F3FE-200D-1F4BB 1F469-1F3FE-200D-1F4BC
    1F469-1F3FE-200D-1F527 1F469-1F3FE-200D-1F52C 1F469-1F3FE-200D-1F680 1F469-1F3FE-200D-1F692
    1F469-1F3FE-200D-1F91D-200D-1F468-1F3FB 1F469-1F3FE-200D-1F91D-200D-1F468-1F3FC
    1F469-1F3FE-200D-1F91D-200D-1F468-1F3FD 1F469-1F3FE-200D-1F91D-200D-1F468-1F3FF
    1F469-1F3FE-200D-1F91D-200D-1F469-1F3FB 1F469-1F3FE-200D-1F91D-200D-1F469-1F3FC
    1F469-1F3FE-200D-1F91D-200D-1F469-1F3FD 1F469-1F3FE-200D-1F91D-200D-1F469-1F3FF 1F469-1F3FE-200D-1F9AF
    1F469-1F3FE-200D-1F9AF-200D-27A1-FE0F 1F469-1F3FE-200D-1F9B0 1F469-1F3FE-200D-1F9B1 1F469-1F3FE-200D-1F9B2
    1F469-1F3FE-200D-1F9B3 1F469-1F3FE-200D-1F9BC 1F469-1F3FE-200D-1F9BC-200D-27A1-FE0F 1F469-1F3FE-200D-1F9BD
    1F469-1F3FE-200D-1F9BD-200D-27A1-FE0F 1F469-1F3FE-200D-1FAEF-200D-1F469-1F3FB
    1F469-1F3FE-200D-1FAEF-200D-1F469-1F3FC 1F469-1F3FE-200D-1FAEF-200D-1F469-1F3FD
    1F469-1F3FE-200D-1FAEF-200D-1F469-1F3FF 1F469-1F3FE-200D-2695-FE0F 1F469-1F3FE-200D-2696-FE0F
    1F469-1F3FE-200D-2708-FE0F 1F469-1F3FE-200D-2764-FE0F-200D-1F468-1F3FB
    1F469-1F3FE-200D-2764-FE0F-200D-1F468-1F3FC 1F469-1F3FE-200D-2764-FE0F-200D-1F468-1F3FD
    1F469-1F3FE-200D-2764-FE0F-200D-1F468-1F3FE 1F469-1F3FE-200D-2764-FE0F-200D-1F468-1F3FF
    1F469-1F3FE-200D-2764-FE0F-200D-1F469-1F3FB 1F469-1F3FE-200D-2764-FE0F-200D-1F469-1F3FC
    1F469-1F3FE-200D-2764-FE0F-200D-1F469-1F3FD 1F469-1F3FE-200D-2764-FE0F-200D-1F469-1F3FE
    1F469-1F3FE-200D-2764-FE0F-200D-1F469-1F3FF 1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FB
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FC
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FD
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FE
    1F469-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FF 1F469-1F3FF-200D-1F33E 1F469-1F3FF-200D-1F373
    1F469-1F3FF-200D-1F37C 1F469-1F3FF-200D-1F393 1F469-1F3FF-200D-1F3A4 1F469-1F3FF-200D-1F3A8
    1F469-1F3FF-200D-1F3EB 1F469-1F3FF-200D-1F3ED 1F469-1F3FF-200D-1F430-200D-1F469-1F3FB
    1F469-1F3FF-200D-1F430-200D-1F469-1F3FC 1F469-1F3FF-200D-1F430-200D-1F469-1F3FD
    1F469-1F3FF-200D-1F430-200D-1F469-1F3FE 1F469-1F3FF-200D-1F4BB 1F469-1F3FF-200D-1F4BC
    1F469-1F3FF-200D-1F527 1F469-1F3FF-200D-1F52C 1F469-1F3FF-200D-1F680 1F469-1F3FF-200D-1F692
    1F469-1F3FF-200D-1F91D-200D-1F468-1F3FB 1F469-1F3FF-200D-1F91D-200D-1F468-1F3FC
    1F469-1F3FF-200D-1F91D-200D-1F468-1F3FD 1F469-1F3FF-200D-1F91D-200D-1F468-1F3FE
    1F469-1F3FF-200D-1F91D-200D-1F469-1F3FB 1F469-1F3FF-200D-1F91D-200D-1F469-1F3FC
    1F469-1F3FF-200D-1F91D-200D-1F469-1F3FD 1F469-1F3FF-200D-1F91D-200D-1F469-1F3FE 1F469-1F3FF-200D-1F9AF
    1F469-1F3FF-200D-1F9AF-200D-27A1-FE0F 1F469-1F3FF-200D-1F9B0 1F469-1F3FF-200D-1F9B1 1F469-1F3FF-200D-1F9B2
    1F469-1F3FF-200D-1F9B3 1F469-1F3FF-200D-1F9BC 1F469-1F3FF-200D-1F9BC-200D-27A1-FE0F 1F469-1F3FF-200D-1F9BD
    1F469-1F3FF-200D-1F9BD-200D-27A1-FE0F 1F469-1F3FF-200D-1FAEF-200D-1F469-1F3FB
    1F469-1F3FF-200D-1FAEF-200D-1F469-1F3FC 1F469-1F3FF-200D-1FAEF-200D-1F469-1F3FD
    1F469-1F3FF-200D-1FAEF-200D-1F469-1F3FE 1F469-1F3FF-200D-2695-FE0F 1F469-1F3FF-200D-2696-FE0F
    1F469-1F3FF-200D-2708-FE0F 1F469-1F3FF-200D-2764-FE0F-200D-1F468-1F3FB
    1F469-1F3FF-200D-2764-FE0F-200D-1F468-1F3FC 1F469-1F3FF-200D-2764-FE0F-200D-1F468-1F3FD
    1F469-1F3FF-200D-2764-FE0F-200D-1F468-1F3FE 1F469-1F3FF-200D-2764-FE0F-200D-1F468-1F3FF
    1F469-1F3FF-200D-2764-FE0F-200D-1F469-1F3FB 1F469-1F3FF-200D-2764-FE0F-200D-1F469-1F3FC
    1F469-1F3FF-200D-2764-FE0F-200D-1F469-1F3FD 1F469-1F3FF-200D-2764-FE0F-200D-1F469-1F3FE
    1F469-1F3FF-200D-2764-FE0F-200D-1F469-1F3FF 1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FB
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FC
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FD
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FE
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F468-1F3FF
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FB
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FC
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FD
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FE
    1F469-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F469-1F3FF 1F469-200D-1F33E 1F469-200D-1F373 1F469-200D-1F37C
    1F469-200D-1F393 1F469-200D-1F3A4 1F469-200D-1F3A8 1F469-200D-1F3EB 1F469-200D-1F3ED 1F469-200D-1F466
    1F469-200D-1F466-200D-1F466 1F469-200D-1F467 1F469-200D-1F467-200D-1F466 1F469-200D-1F467-200D-1F467
    1F469-200D-1F469-200D-1F466 1F469-200D-1F469-200D-1F466-200D-1F466 1F469-200D-1F469-200D-1F467
    1F469-200D-1F469-200D-1F467-200D-1F466 1F469-200D-1F469-200D-1F467-200D-1F467 1F469-200D-1F4BB
    1F469-200D-1F4BC 1F469-200D-1F527 1F469-200D-1F52C 1F469-200D-1F680 1F469-200D-1F692 1F469-200D-1F9AF
    1F469-200D-1F9AF-200D-27A1-FE0F 1F469-200D-1F9B0 1F469-200D-1F9B1 1F469-200D-1F9B2 1F469-200D-1F9B3
    1F469-200D-1F9BC 1F469-200D-1F9BC-200D-27A1-FE0F 1F469-200D-1F9BD 1F469-200D-1F9BD-200D-27A1-FE0F
    1F469-200D-2695-FE0F 1F469-200D-2696-FE0F 1F469-200D-2708-FE0F 1F469-200D-2764-FE0F-200D-1F468
    1F469-200D-2764-FE0F-200D-1F469 1F469-200D-2764-FE0F-200D-1F48B-200D-1F468
    1F469-200D-2764-FE0F-200D-1F48B-200D-1F469 1F46E-1F3FB-200D-2640-FE0F 1F46E-1F3FB-200D-2642-FE0F
    1F46E-1F3FC-200D-2640-FE0F 1F46E-1F3FC-200D-2642-FE0F 1F46E-1F3FD-200D-2640-FE0F
    1F46E-1F3FD-200D-2642-FE0F 1F46E-1F3FE-200D-2640-FE0F 1F46E-1F3FE-200D-2642-FE0F
    1F46E-1F3FF-200D-2640-FE0F 1F46E-1F3FF-200D-2642-FE0F 1F46E-200D-2640-FE0F 1F46E-200D-2642-FE0F
    1F46F-1F3FB-200D-2640-FE0F 1F46F-1F3FB-200D-2642-FE0F 1F46F-1F3FC-200D-2640-FE0F
    1F46F-1F3FC-200D-2642-FE0F 1F46F-1F3FD-200D-2640-FE0F 1F46F-1F3FD-200D-2642-FE0F
    1F46F-1F3FE-200D-2640-FE0F 1F46F-1F3FE-200D-2642-FE0F 1F46F-1F3FF-200D-2640-FE0F
    1F46F-1F3FF-200D-2642-FE0F 1F46F-200D-2640-FE0F 1F46F-200D-2642-FE0F 1F470-1F3FB-200D-2640-FE0F
    1F470-1F3FB-200D-2642-FE0F 1F470-1F3FC-200D-2640-FE0F 1F470-1F3FC-200D-2642-FE0F
    1F470-1F3FD-200D-2640-FE0F 1F470-1F3FD-200D-2642-FE0F 1F470-1F3FE-200D-2640-FE0F
    1F470-1F3FE-200D-2642-FE0F 1F470-1F3FF-200D-2640-FE0F 1F470-1F3FF-200D-2642-FE0F 1F470-200D-2640-FE0F
    1F470-200D-2642-FE0F 1F471-1F3FB-200D-2640-FE0F 1F471-1F3FB-200D-2642-FE0F 1F471-1F3FC-200D-2640-FE0F
    1F471-1F3FC-200D-2642-FE0F 1F471-1F3FD-200D-2640-FE0F 1F471-1F3FD-200D-2642-FE0F
    1F471-1F3FE-200D-2640-FE0F 1F471-1F3FE-200D-2642-FE0F 1F471-1F3FF-200D-2640-FE0F
    1F471-1F3FF-200D-2642-FE0F 1F471-200D-2640-FE0F 1F471-200D-2642-FE0F 1F473-1F3FB-200D-2640-FE0F
    1F473-1F3FB-200D-2642-FE0F 1F473-1F3FC-200D-2640-FE0F 1F473-1F3FC-200D-2642-FE0F
    1F473-1F3FD-200D-2640-FE0F 1F473-1F3FD-200D-2642-FE0F 1F473-1F3FE-200D-2640-FE0F
    1F473-1F3FE-200D-2642-FE0F 1F473-1F3FF-200D-2640-FE0F 1F473-1F3FF-200D-2642-FE0F 1F473-200D-2640-FE0F
    1F473-200D-2642-FE0F 1F477-1F3FB-200D-2640-FE0F 1F477-1F3FB-200D-2642-FE0F 1F477-1F3FC-200D-2640-FE0F
    1F477-1F3FC-200D-2642-FE0F 1F477-1F3FD-200D-2640-FE0F 1F477-1F3FD-200D-2642-FE0F
    1F477-1F3FE-200D-2640-FE0F 1F477-1F3FE-200D-2642-FE0F 1F477-1F3FF-200D-2640-FE0F
    1F477-1F3FF-200D-2642-FE0F 1F477-200D-2640-FE0F 1F477-200D-2642-FE0F 1F481-1F3FB-200D-2640-FE0F
    1F481-1F3FB-200D-2642-FE0F 1F481-1F3FC-200D-2640-FE0F 1F481-1F3FC-200D-2642-FE0F
    1F481-1F3FD-200D-2640-FE0F 1F481-1F3FD-200D-2642-FE0F 1F481-1F3FE-200D-2640-FE0F
    1F481-1F3FE-200D-2642-FE0F 1F481-1F3FF-200D-2640-FE0F 1F481-1F3FF-200D-2642-FE0F 1F481-200D-2640-FE0F
    1F481-200D-2642-FE0F 1F482-1F3FB-200D-2640-FE0F 1F482-1F3FB-200D-2642-FE0F 1F482-1F3FC-200D-2640-FE0F
    1F482-1F3FC-200D-2642-FE0F 1F482-1F3FD-200D-2640-FE0F 1F482-1F3FD-200D-2642-FE0F
    1F482-1F3FE-200D-2640-FE0F 1F482-1F3FE-200D-2642-FE0F 1F482-1F3FF-200D-2640-FE0F
    1F482-1F3FF-200D-2642-FE0F 1F482-200D-2640-FE0F 1F482-200D-2642-FE0F 1F486-1F3FB-200D-2640-FE0F
    1F486-1F3FB-200D-2642-FE0F 1F486-1F3FC-200D-2640-FE0F 1F486-1F3FC-200D-2642-FE0F
    1F486-1F3FD-200D-2640-FE0F 1F486-1F3FD-200D-2642-FE0F 1F486-1F3FE-200D-2640-FE0F
    1F486-1F3FE-200D-2642-FE0F 1F486-1F3FF-200D-2640-FE0F 1F486-1F3FF-200D-2642-FE0F 1F486-200D-2640-FE0F
    1F486-200D-2642-FE0F 1F487-1F3FB-200D-2640-FE0F 1F487-1F3FB-200D-2642-FE0F 1F487-1F3FC-200D-2640-FE0F
    1F487-1F3FC-200D-2642-FE0F 1F487-1F3FD-200D-2640-FE0F 1F487-1F3FD-200D-2642-FE0F
    1F487-1F3FE-200D-2640-FE0F 1F487-1F3FE-200D-2642-FE0F 1F487-1F3FF-200D-2640-FE0F
    1F487-1F3FF-200D-2642-FE0F 1F487-200D-2640-FE0F 1F487-200D-2642-FE0F 1F575-1F3FB-200D-2640-FE0F
    1F575-1F3FB-200D-2642-FE0F 1F575-1F3FC-200D-2640-FE0F 1F575-1F3FC-200D-2642-FE0F
    1F575-1F3FD-200D-2640-FE0F 1F575-1F3FD-200D-2642-FE0F 1F575-1F3FE-200D-2640-FE0F
    1F575-1F3FE-200D-2642-FE0F 1F575-1F3FF-200D-2640-FE0F 1F575-1F3FF-200D-2642-FE0F 1F575-FE0F-200D-2640-FE0F
    1F575-FE0F-200D-2642-FE0F 1F62E-200D-1F4A8 1F635-200D-1F4AB 1F636-200D-1F32B-FE0F 1F642-200D-2194-FE0F
    1F642-200D-2195-FE0F 1F645-1F3FB-200D-2640-FE0F 1F645-1F3FB-200D-2642-FE0F 1F645-1F3FC-200D-2640-FE0F
    1F645-1F3FC-200D-2642-FE0F 1F645-1F3FD-200D-2640-FE0F 1F645-1F3FD-200D-2642-FE0F
    1F645-1F3FE-200D-2640-FE0F 1F645-1F3FE-200D-2642-FE0F 1F645-1F3FF-200D-2640-FE0F
    1F645-1F3FF-200D-2642-FE0F 1F645-200D-2640-FE0F 1F645-200D-2642-FE0F 1F646-1F3FB-200D-2640-FE0F
    1F646-1F3FB-200D-2642-FE0F 1F646-1F3FC-200D-2640-FE0F 1F646-1F3FC-200D-2642-FE0F
    1F646-1F3FD-200D-2640-FE0F 1F646-1F3FD-200D-2642-FE0F 1F646-1F3FE-200D-2640-FE0F
    1F646-1F3FE-200D-2642-FE0F 1F646-1F3FF-200D-2640-FE0F 1F646-1F3FF-200D-2642-FE0F 1F646-200D-2640-FE0F
    1F646-200D-2642-FE0F 1F647-1F3FB-200D-2640-FE0F 1F647-1F3FB-200D-2642-FE0F 1F647-1F3FC-200D-2640-FE0F
    1F647-1F3FC-200D-2642-FE0F 1F647-1F3FD-200D-2640-FE0F 1F647-1F3FD-200D-2642-FE0F
    1F647-1F3FE-200D-2640-FE0F 1F647-1F3FE-200D-2642-FE0F 1F647-1F3FF-200D-2640-FE0F
    1F647-1F3FF-200D-2642-FE0F 1F647-200D-2640-FE0F 1F647-200D-2642-FE0F 1F64B-1F3FB-200D-2640-FE0F
    1F64B-1F3FB-200D-2642-FE0F 1F64B-1F3FC-200D-2640-FE0F 1F64B-1F3FC-200D-2642-FE0F
    1F64B-1F3FD-200D-2640-FE0F 1F64B-1F3FD-200D-2642-FE0F 1F64B-1F3FE-200D-2640-FE0F
    1F64B-1F3FE-200D-2642-FE0F 1F64B-1F3FF-200D-2640-FE0F 1F64B-1F3FF-200D-2642-FE0F 1F64B-200D-2640-FE0F
    1F64B-200D-2642-FE0F 1F64D-1F3FB-200D-2640-FE0F 1F64D-1F3FB-200D-2642-FE0F 1F64D-1F3FC-200D-2640-FE0F
    1F64D-1F3FC-200D-2642-FE0F 1F64D-1F3FD-200D-2640-FE0F 1F64D-1F3FD-200D-2642-FE0F
    1F64D-1F3FE-200D-2640-FE0F 1F64D-1F3FE-200D-2642-FE0F 1F64D-1F3FF-200D-2640-FE0F
    1F64D-1F3FF-200D-2642-FE0F 1F64D-200D-2640-FE0F 1F64D-200D-2642-FE0F 1F64E-1F3FB-200D-2640-FE0F
    1F64E-1F3FB-200D-2642-FE0F 1F64E-1F3FC-200D-2640-FE0F 1F64E-1F3FC-200D-2642-FE0F
    1F64E-1F3FD-200D-2640-FE0F 1F64E-1F3FD-200D-2642-FE0F 1F64E-1F3FE-200D-2640-FE0F
    1F64E-1F3FE-200D-2642-FE0F 1F64E-1F3FF-200D-2640-FE0F 1F64E-1F3FF-200D-2642-FE0F 1F64E-200D-2640-FE0F
    1F64E-200D-2642-FE0F 1F6A3-1F3FB-200D-2640-FE0F 1F6A3-1F3FB-200D-2642-FE0F 1F6A3-1F3FC-200D-2640-FE0F
    1F6A3-1F3FC-200D-2642-FE0F 1F6A3-1F3FD-200D-2640-FE0F 1F6A3-1F3FD-200D-2642-FE0F
    1F6A3-1F3FE-200D-2640-FE0F 1F6A3-1F3FE-200D-2642-FE0F 1F6A3-1F3FF-200D-2640-FE0F
    1F6A3-1F3FF-200D-2642-FE0F 1F6A3-200D-2640-FE0F 1F6A3-200D-2642-FE0F 1F6B4-1F3FB-200D-2640-FE0F
    1F6B4-1F3FB-200D-2642-FE0F 1F6B4-1F3FC-200D-2640-FE0F 1F6B4-1F3FC-200D-2642-FE0F
    1F6B4-1F3FD-200D-2640-FE0F 1F6B4-1F3FD-200D-2642-FE0F 1F6B4-1F3FE-200D-2640-FE0F
    1F6B4-1F3FE-200D-2642-FE0F 1F6B4-1F3FF-200D-2640-FE0F 1F6B4-1F3FF-200D-2642-FE0F 1F6B4-200D-2640-FE0F
    1F6B4-200D-2642-FE0F 1F6B5-1F3FB-200D-2640-FE0F 1F6B5-1F3FB-200D-2642-FE0F 1F6B5-1F3FC-200D-2640-FE0F
    1F6B5-1F3FC-200D-2642-FE0F 1F6B5-1F3FD-200D-2640-FE0F 1F6B5-1F3FD-200D-2642-FE0F
    1F6B5-1F3FE-200D-2640-FE0F 1F6B5-1F3FE-200D-2642-FE0F 1F6B5-1F3FF-200D-2640-FE0F
    1F6B5-1F3FF-200D-2642-FE0F 1F6B5-200D-2640-FE0F 1F6B5-200D-2642-FE0F 1F6B6-1F3FB-200D-2640-FE0F
    1F6B6-1F3FB-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-1F3FB-200D-2642-FE0F
    1F6B6-1F3FB-200D-2642-FE0F-200D-27A1-FE0F 1F6B6-1F3FB-200D-27A1-FE0F 1F6B6-1F3FC-200D-2640-FE0F
    1F6B6-1F3FC-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-1F3FC-200D-2642-FE0F
    1F6B6-1F3FC-200D-2642-FE0F-200D-27A1-FE0F 1F6B6-1F3FC-200D-27A1-FE0F 1F6B6-1F3FD-200D-2640-FE0F
    1F6B6-1F3FD-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-1F3FD-200D-2642-FE0F
    1F6B6-1F3FD-200D-2642-FE0F-200D-27A1-FE0F 1F6B6-1F3FD-200D-27A1-FE0F 1F6B6-1F3FE-200D-2640-FE0F
    1F6B6-1F3FE-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-1F3FE-200D-2642-FE0F
    1F6B6-1F3FE-200D-2642-FE0F-200D-27A1-FE0F 1F6B6-1F3FE-200D-27A1-FE0F 1F6B6-1F3FF-200D-2640-FE0F
    1F6B6-1F3FF-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-1F3FF-200D-2642-FE0F
    1F6B6-1F3FF-200D-2642-FE0F-200D-27A1-FE0F 1F6B6-1F3FF-200D-27A1-FE0F 1F6B6-200D-2640-FE0F
    1F6B6-200D-2640-FE0F-200D-27A1-FE0F 1F6B6-200D-2642-FE0F 1F6B6-200D-2642-FE0F-200D-27A1-FE0F
    1F6B6-200D-27A1-FE0F 1F926-1F3FB-200D-2640-FE0F 1F926-1F3FB-200D-2642-FE0F 1F926-1F3FC-200D-2640-FE0F
    1F926-1F3FC-200D-2642-FE0F 1F926-1F3FD-200D-2640-FE0F 1F926-1F3FD-200D-2642-FE0F
    1F926-1F3FE-200D-2640-FE0F 1F926-1F3FE-200D-2642-FE0F 1F926-1F3FF-200D-2640-FE0F
    1F926-1F3FF-200D-2642-FE0F 1F926-200D-2640-FE0F 1F926-200D-2642-FE0F 1F935-1F3FB-200D-2640-FE0F
    1F935-1F3FB-200D-2642-FE0F 1F935-1F3FC-200D-2640-FE0F 1F935-1F3FC-200D-2642-FE0F
    1F935-1F3FD-200D-2640-FE0F 1F935-1F3FD-200D-2642-FE0F 1F935-1F3FE-200D-2640-FE0F
    1F935-1F3FE-200D-2642-FE0F 1F935-1F3FF-200D-2640-FE0F 1F935-1F3FF-200D-2642-FE0F 1F935-200D-2640-FE0F
    1F935-200D-2642-FE0F 1F937-1F3FB-200D-2640-FE0F 1F937-1F3FB-200D-2642-FE0F 1F937-1F3FC-200D-2640-FE0F
    1F937-1F3FC-200D-2642-FE0F 1F937-1F3FD-200D-2640-FE0F 1F937-1F3FD-200D-2642-FE0F
    1F937-1F3FE-200D-2640-FE0F 1F937-1F3FE-200D-2642-FE0F 1F937-1F3FF-200D-2640-FE0F
    1F937-1F3FF-200D-2642-FE0F 1F937-200D-2640-FE0F 1F937-200D-2642-FE0F 1F938-1F3FB-200D-2640-FE0F
    1F938-1F3FB-200D-2642-FE0F 1F938-1F3FC-200D-2640-FE0F 1F938-1F3FC-200D-2642-FE0F
    1F938-1F3FD-200D-2640-FE0F 1F938-1F3FD-200D-2642-FE0F 1F938-1F3FE-200D-2640-FE0F
    1F938-1F3FE-200D-2642-FE0F 1F938-1F3FF-200D-2640-FE0F 1F938-1F3FF-200D-2642-FE0F 1F938-200D-2640-FE0F
    1F938-200D-2642-FE0F 1F939-1F3FB-200D-2640-FE0F 1F939-1F3FB-200D-2642-FE0F 1F939-1F3FC-200D-2640-FE0F
    1F939-1F3FC-200D-2642-FE0F 1F939-1F3FD-200D-2640-FE0F 1F939-1F3FD-200D-2642-FE0F
    1F939-1F3FE-200D-2640-FE0F 1F939-1F3FE-200D-2642-FE0F 1F939-1F3FF-200D-2640-FE0F
    1F939-1F3FF-200D-2642-FE0F 1F939-200D-2640-FE0F 1F939-200D-2642-FE0F 1F93C-1F3FB-200D-2640-FE0F
    1F93C-1F3FB-200D-2642-FE0F 1F93C-1F3FC-200D-2640-FE0F 1F93C-1F3FC-200D-2642-FE0F
    1F93C-1F3FD-200D-2640-FE0F 1F93C-1F3FD-200D-2642-FE0F 1F93C-1F3FE-200D-2640-FE0F
    1F93C-1F3FE-200D-2642-FE0F 1F93C-1F3FF-200D-2640-FE0F 1F93C-1F3FF-200D-2642-FE0F 1F93C-200D-2640-FE0F
    1F93C-200D-2642-FE0F 1F93D-1F3FB-200D-2640-FE0F 1F93D-1F3FB-200D-2642-FE0F 1F93D-1F3FC-200D-2640-FE0F
    1F93D-1F3FC-200D-2642-FE0F 1F93D-1F3FD-200D-2640-FE0F 1F93D-1F3FD-200D-2642-FE0F
    1F93D-1F3FE-200D-2640-FE0F 1F93D-1F3FE-200D-2642-FE0F 1F93D-1F3FF-200D-2640-FE0F
    1F93D-1F3FF-200D-2642-FE0F 1F93D-200D-2640-FE0F 1F93D-200D-2642-FE0F 1F93E-1F3FB-200D-2640-FE0F
    1F93E-1F3FB-200D-2642-FE0F 1F93E-1F3FC-200D-2640-FE0F 1F93E-1F3FC-200D-2642-FE0F
    1F93E-1F3FD-200D-2640-FE0F 1F93E-1F3FD-200D-2642-FE0F 1F93E-1F3FE-200D-2640-FE0F
    1F93E-1F3FE-200D-2642-FE0F 1F93E-1F3FF-200D-2640-FE0F 1F93E-1F3FF-200D-2642-FE0F 1F93E-200D-2640-FE0F
    1F93E-200D-2642-FE0F 1F9B8-1F3FB-200D-2640-FE0F 1F9B8-1F3FB-200D-2642-FE0F 1F9B8-1F3FC-200D-2640-FE0F
    1F9B8-1F3FC-200D-2642-FE0F 1F9B8-1F3FD-200D-2640-FE0F 1F9B8-1F3FD-200D-2642-FE0F
    1F9B8-1F3FE-200D-2640-FE0F 1F9B8-1F3FE-200D-2642-FE0F 1F9B8-1F3FF-200D-2640-FE0F
    1F9B8-1F3FF-200D-2642-FE0F 1F9B8-200D-2640-FE0F 1F9B8-200D-2642-FE0F 1F9B9-1F3FB-200D-2640-FE0F
    1F9B9-1F3FB-200D-2642-FE0F 1F9B9-1F3FC-200D-2640-FE0F 1F9B9-1F3FC-200D-2642-FE0F
    1F9B9-1F3FD-200D-2640-FE0F 1F9B9-1F3FD-200D-2642-FE0F 1F9B9-1F3FE-200D-2640-FE0F
    1F9B9-1F3FE-200D-2642-FE0F 1F9B9-1F3FF-200D-2640-FE0F 1F9B9-1F3FF-200D-2642-FE0F 1F9B9-200D-2640-FE0F
    1F9B9-200D-2642-FE0F 1F9CD-1F3FB-200D-2640-FE0F 1F9CD-1F3FB-200D-2642-FE0F 1F9CD-1F3FC-200D-2640-FE0F
    1F9CD-1F3FC-200D-2642-FE0F 1F9CD-1F3FD-200D-2640-FE0F 1F9CD-1F3FD-200D-2642-FE0F
    1F9CD-1F3FE-200D-2640-FE0F 1F9CD-1F3FE-200D-2642-FE0F 1F9CD-1F3FF-200D-2640-FE0F
    1F9CD-1F3FF-200D-2642-FE0F 1F9CD-200D-2640-FE0F 1F9CD-200D-2642-FE0F 1F9CE-1F3FB-200D-2640-FE0F
    1F9CE-1F3FB-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-1F3FB-200D-2642-FE0F
    1F9CE-1F3FB-200D-2642-FE0F-200D-27A1-FE0F 1F9CE-1F3FB-200D-27A1-FE0F 1F9CE-1F3FC-200D-2640-FE0F
    1F9CE-1F3FC-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-1F3FC-200D-2642-FE0F
    1F9CE-1F3FC-200D-2642-FE0F-200D-27A1-FE0F 1F9CE-1F3FC-200D-27A1-FE0F 1F9CE-1F3FD-200D-2640-FE0F
    1F9CE-1F3FD-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-1F3FD-200D-2642-FE0F
    1F9CE-1F3FD-200D-2642-FE0F-200D-27A1-FE0F 1F9CE-1F3FD-200D-27A1-FE0F 1F9CE-1F3FE-200D-2640-FE0F
    1F9CE-1F3FE-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-1F3FE-200D-2642-FE0F
    1F9CE-1F3FE-200D-2642-FE0F-200D-27A1-FE0F 1F9CE-1F3FE-200D-27A1-FE0F 1F9CE-1F3FF-200D-2640-FE0F
    1F9CE-1F3FF-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-1F3FF-200D-2642-FE0F
    1F9CE-1F3FF-200D-2642-FE0F-200D-27A1-FE0F 1F9CE-1F3FF-200D-27A1-FE0F 1F9CE-200D-2640-FE0F
    1F9CE-200D-2640-FE0F-200D-27A1-FE0F 1F9CE-200D-2642-FE0F 1F9CE-200D-2642-FE0F-200D-27A1-FE0F
    1F9CE-200D-27A1-FE0F 1F9CF-1F3FB-200D-2640-FE0F 1F9CF-1F3FB-200D-2642-FE0F 1F9CF-1F3FC-200D-2640-FE0F
    1F9CF-1F3FC-200D-2642-FE0F 1F9CF-1F3FD-200D-2640-FE0F 1F9CF-1F3FD-200D-2642-FE0F
    1F9CF-1F3FE-200D-2640-FE0F 1F9CF-1F3FE-200D-2642-FE0F 1F9CF-1F3FF-200D-2640-FE0F
    1F9CF-1F3FF-200D-2642-FE0F 1F9CF-200D-2640-FE0F 1F9CF-200D-2642-FE0F 1F9D1-1F3FB-200D-1F33E
    1F9D1-1F3FB-200D-1F373 1F9D1-1F3FB-200D-1F37C 1F9D1-1F3FB-200D-1F384 1F9D1-1F3FB-200D-1F393
    1F9D1-1F3FB-200D-1F3A4 1F9D1-1F3FB-200D-1F3A8 1F9D1-1F3FB-200D-1F3EB 1F9D1-1F3FB-200D-1F3ED
    1F9D1-1F3FB-200D-1F430-200D-1F9D1-1F3FC 1F9D1-1F3FB-200D-1F430-200D-1F9D1-1F3FD
    1F9D1-1F3FB-200D-1F430-200D-1F9D1-1F3FE 1F9D1-1F3FB-200D-1F430-200D-1F9D1-1F3FF 1F9D1-1F3FB-200D-1F4BB
    1F9D1-1F3FB-200D-1F4BC 1F9D1-1F3FB-200D-1F527 1F9D1-1F3FB-200D-1F52C 1F9D1-1F3FB-200D-1F680
    1F9D1-1F3FB-200D-1F692 1F9D1-1F3FB-200D-1F91D-200D-1F9D1-1F3FB 1F9D1-1F3FB-200D-1F91D-200D-1F9D1-1F3FC
    1F9D1-1F3FB-200D-1F91D-200D-1F9D1-1F3FD 1F9D1-1F3FB-200D-1F91D-200D-1F9D1-1F3FE
    1F9D1-1F3FB-200D-1F91D-200D-1F9D1-1F3FF 1F9D1-1F3FB-200D-1F9AF 1F9D1-1F3FB-200D-1F9AF-200D-27A1-FE0F
    1F9D1-1F3FB-200D-1F9B0 1F9D1-1F3FB-200D-1F9B1 1F9D1-1F3FB-200D-1F9B2 1F9D1-1F3FB-200D-1F9B3
    1F9D1-1F3FB-200D-1F9BC 1F9D1-1F3FB-200D-1F9BC-200D-27A1-FE0F 1F9D1-1F3FB-200D-1F9BD
    1F9D1-1F3FB-200D-1F9BD-200D-27A1-FE0F 1F9D1-1F3FB-200D-1FA70 1F9D1-1F3FB-200D-1FAEF-200D-1F9D1-1F3FC
    1F9D1-1F3FB-200D-1FAEF-200D-1F9D1-1F3FD 1F9D1-1F3FB-200D-1FAEF-200D-1F9D1-1F3FE
    1F9D1-1F3FB-200D-1FAEF-200D-1F9D1-1F3FF 1F9D1-1F3FB-200D-2695-FE0F 1F9D1-1F3FB-200D-2696-FE0F
    1F9D1-1F3FB-200D-2708-FE0F 1F9D1-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FC
    1F9D1-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FD
    1F9D1-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FE
    1F9D1-1F3FB-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FF 1F9D1-1F3FB-200D-2764-FE0F-200D-1F9D1-1F3FC
    1F9D1-1F3FB-200D-2764-FE0F-200D-1F9D1-1F3FD 1F9D1-1F3FB-200D-2764-FE0F-200D-1F9D1-1F3FE
    1F9D1-1F3FB-200D-2764-FE0F-200D-1F9D1-1F3FF 1F9D1-1F3FC-200D-1F33E 1F9D1-1F3FC-200D-1F373
    1F9D1-1F3FC-200D-1F37C 1F9D1-1F3FC-200D-1F384 1F9D1-1F3FC-200D-1F393 1F9D1-1F3FC-200D-1F3A4
    1F9D1-1F3FC-200D-1F3A8 1F9D1-1F3FC-200D-1F3EB 1F9D1-1F3FC-200D-1F3ED
    1F9D1-1F3FC-200D-1F430-200D-1F9D1-1F3FB 1F9D1-1F3FC-200D-1F430-200D-1F9D1-1F3FD
    1F9D1-1F3FC-200D-1F430-200D-1F9D1-1F3FE 1F9D1-1F3FC-200D-1F430-200D-1F9D1-1F3FF 1F9D1-1F3FC-200D-1F4BB
    1F9D1-1F3FC-200D-1F4BC 1F9D1-1F3FC-200D-1F527 1F9D1-1F3FC-200D-1F52C 1F9D1-1F3FC-200D-1F680
    1F9D1-1F3FC-200D-1F692 1F9D1-1F3FC-200D-1F91D-200D-1F9D1-1F3FB 1F9D1-1F3FC-200D-1F91D-200D-1F9D1-1F3FC
    1F9D1-1F3FC-200D-1F91D-200D-1F9D1-1F3FD 1F9D1-1F3FC-200D-1F91D-200D-1F9D1-1F3FE
    1F9D1-1F3FC-200D-1F91D-200D-1F9D1-1F3FF 1F9D1-1F3FC-200D-1F9AF 1F9D1-1F3FC-200D-1F9AF-200D-27A1-FE0F
    1F9D1-1F3FC-200D-1F9B0 1F9D1-1F3FC-200D-1F9B1 1F9D1-1F3FC-200D-1F9B2 1F9D1-1F3FC-200D-1F9B3
    1F9D1-1F3FC-200D-1F9BC 1F9D1-1F3FC-200D-1F9BC-200D-27A1-FE0F 1F9D1-1F3FC-200D-1F9BD
    1F9D1-1F3FC-200D-1F9BD-200D-27A1-FE0F 1F9D1-1F3FC-200D-1FA70 1F9D1-1F3FC-200D-1FAEF-200D-1F9D1-1F3FB
    1F9D1-1F3FC-200D-1FAEF-200D-1F9D1-1F3FD 1F9D1-1F3FC-200D-1FAEF-200D-1F9D1-1F3FE
    1F9D1-1F3FC-200D-1FAEF-200D-1F9D1-1F3FF 1F9D1-1F3FC-200D-2695-FE0F 1F9D1-1F3FC-200D-2696-FE0F
    1F9D1-1F3FC-200D-2708-FE0F 1F9D1-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FB
    1F9D1-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FD
    1F9D1-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FE
    1F9D1-1F3FC-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FF 1F9D1-1F3FC-200D-2764-FE0F-200D-1F9D1-1F3FB
    1F9D1-1F3FC-200D-2764-FE0F-200D-1F9D1-1F3FD 1F9D1-1F3FC-200D-2764-FE0F-200D-1F9D1-1F3FE
    1F9D1-1F3FC-200D-2764-FE0F-200D-1F9D1-1F3FF 1F9D1-1F3FD-200D-1F33E 1F9D1-1F3FD-200D-1F373
    1F9D1-1F3FD-200D-1F37C 1F9D1-1F3FD-200D-1F384 1F9D1-1F3FD-200D-1F393 1F9D1-1F3FD-200D-1F3A4
    1F9D1-1F3FD-200D-1F3A8 1F9D1-1F3FD-200D-1F3EB 1F9D1-1F3FD-200D-1F3ED
    1F9D1-1F3FD-200D-1F430-200D-1F9D1-1F3FB 1F9D1-1F3FD-200D-1F430-200D-1F9D1-1F3FC
    1F9D1-1F3FD-200D-1F430-200D-1F9D1-1F3FE 1F9D1-1F3FD-200D-1F430-200D-1F9D1-1F3FF 1F9D1-1F3FD-200D-1F4BB
    1F9D1-1F3FD-200D-1F4BC 1F9D1-1F3FD-200D-1F527 1F9D1-1F3FD-200D-1F52C 1F9D1-1F3FD-200D-1F680
    1F9D1-1F3FD-200D-1F692 1F9D1-1F3FD-200D-1F91D-200D-1F9D1-1F3FB 1F9D1-1F3FD-200D-1F91D-200D-1F9D1-1F3FC
    1F9D1-1F3FD-200D-1F91D-200D-1F9D1-1F3FD 1F9D1-1F3FD-200D-1F91D-200D-1F9D1-1F3FE
    1F9D1-1F3FD-200D-1F91D-200D-1F9D1-1F3FF 1F9D1-1F3FD-200D-1F9AF 1F9D1-1F3FD-200D-1F9AF-200D-27A1-FE0F
    1F9D1-1F3FD-200D-1F9B0 1F9D1-1F3FD-200D-1F9B1 1F9D1-1F3FD-200D-1F9B2 1F9D1-1F3FD-200D-1F9B3
    1F9D1-1F3FD-200D-1F9BC 1F9D1-1F3FD-200D-1F9BC-200D-27A1-FE0F 1F9D1-1F3FD-200D-1F9BD
    1F9D1-1F3FD-200D-1F9BD-200D-27A1-FE0F 1F9D1-1F3FD-200D-1FA70 1F9D1-1F3FD-200D-1FAEF-200D-1F9D1-1F3FB
    1F9D1-1F3FD-200D-1FAEF-200D-1F9D1-1F3FC 1F9D1-1F3FD-200D-1FAEF-200D-1F9D1-1F3FE
    1F9D1-1F3FD-200D-1FAEF-200D-1F9D1-1F3FF 1F9D1-1F3FD-200D-2695-FE0F 1F9D1-1F3FD-200D-2696-FE0F
    1F9D1-1F3FD-200D-2708-FE0F 1F9D1-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FB
    1F9D1-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FC
    1F9D1-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FE
    1F9D1-1F3FD-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FF 1F9D1-1F3FD-200D-2764-FE0F-200D-1F9D1-1F3FB
    1F9D1-1F3FD-200D-2764-FE0F-200D-1F9D1-1F3FC 1F9D1-1F3FD-200D-2764-FE0F-200D-1F9D1-1F3FE
    1F9D1-1F3FD-200D-2764-FE0F-200D-1F9D1-1F3FF 1F9D1-1F3FE-200D-1F33E 1F9D1-1F3FE-200D-1F373
    1F9D1-1F3FE-200D-1F37C 1F9D1-1F3FE-200D-1F384 1F9D1-1F3FE-200D-1F393 1F9D1-1F3FE-200D-1F3A4
    1F9D1-1F3FE-200D-1F3A8 1F9D1-1F3FE-200D-1F3EB 1F9D1-1F3FE-200D-1F3ED
    1F9D1-1F3FE-200D-1F430-200D-1F9D1-1F3FB 1F9D1-1F3FE-200D-1F430-200D-1F9D1-1F3FC
    1F9D1-1F3FE-200D-1F430-200D-1F9D1-1F3FD 1F9D1-1F3FE-200D-1F430-200D-1F9D1-1F3FF 1F9D1-1F3FE-200D-1F4BB
    1F9D1-1F3FE-200D-1F4BC 1F9D1-1F3FE-200D-1F527 1F9D1-1F3FE-200D-1F52C 1F9D1-1F3FE-200D-1F680
    1F9D1-1F3FE-200D-1F692 1F9D1-1F3FE-200D-1F91D-200D-1F9D1-1F3FB 1F9D1-1F3FE-200D-1F91D-200D-1F9D1-1F3FC
    1F9D1-1F3FE-200D-1F91D-200D-1F9D1-1F3FD 1F9D1-1F3FE-200D-1F91D-200D-1F9D1-1F3FE
    1F9D1-1F3FE-200D-1F91D-200D-1F9D1-1F3FF 1F9D1-1F3FE-200D-1F9AF 1F9D1-1F3FE-200D-1F9AF-200D-27A1-FE0F
    1F9D1-1F3FE-200D-1F9B0 1F9D1-1F3FE-200D-1F9B1 1F9D1-1F3FE-200D-1F9B2 1F9D1-1F3FE-200D-1F9B3
    1F9D1-1F3FE-200D-1F9BC 1F9D1-1F3FE-200D-1F9BC-200D-27A1-FE0F 1F9D1-1F3FE-200D-1F9BD
    1F9D1-1F3FE-200D-1F9BD-200D-27A1-FE0F 1F9D1-1F3FE-200D-1FA70 1F9D1-1F3FE-200D-1FAEF-200D-1F9D1-1F3FB
    1F9D1-1F3FE-200D-1FAEF-200D-1F9D1-1F3FC 1F9D1-1F3FE-200D-1FAEF-200D-1F9D1-1F3FD
    1F9D1-1F3FE-200D-1FAEF-200D-1F9D1-1F3FF 1F9D1-1F3FE-200D-2695-FE0F 1F9D1-1F3FE-200D-2696-FE0F
    1F9D1-1F3FE-200D-2708-FE0F 1F9D1-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FB
    1F9D1-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FC
    1F9D1-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FD
    1F9D1-1F3FE-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FF 1F9D1-1F3FE-200D-2764-FE0F-200D-1F9D1-1F3FB
    1F9D1-1F3FE-200D-2764-FE0F-200D-1F9D1-1F3FC 1F9D1-1F3FE-200D-2764-FE0F-200D-1F9D1-1F3FD
    1F9D1-1F3FE-200D-2764-FE0F-200D-1F9D1-1F3FF 1F9D1-1F3FF-200D-1F33E 1F9D1-1F3FF-200D-1F373
    1F9D1-1F3FF-200D-1F37C 1F9D1-1F3FF-200D-1F384 1F9D1-1F3FF-200D-1F393 1F9D1-1F3FF-200D-1F3A4
    1F9D1-1F3FF-200D-1F3A8 1F9D1-1F3FF-200D-1F3EB 1F9D1-1F3FF-200D-1F3ED
    1F9D1-1F3FF-200D-1F430-200D-1F9D1-1F3FB 1F9D1-1F3FF-200D-1F430-200D-1F9D1-1F3FC
    1F9D1-1F3FF-200D-1F430-200D-1F9D1-1F3FD 1F9D1-1F3FF-200D-1F430-200D-1F9D1-1F3FE 1F9D1-1F3FF-200D-1F4BB
    1F9D1-1F3FF-200D-1F4BC 1F9D1-1F3FF-200D-1F527 1F9D1-1F3FF-200D-1F52C 1F9D1-1F3FF-200D-1F680
    1F9D1-1F3FF-200D-1F692 1F9D1-1F3FF-200D-1F91D-200D-1F9D1-1F3FB 1F9D1-1F3FF-200D-1F91D-200D-1F9D1-1F3FC
    1F9D1-1F3FF-200D-1F91D-200D-1F9D1-1F3FD 1F9D1-1F3FF-200D-1F91D-200D-1F9D1-1F3FE
    1F9D1-1F3FF-200D-1F91D-200D-1F9D1-1F3FF 1F9D1-1F3FF-200D-1F9AF 1F9D1-1F3FF-200D-1F9AF-200D-27A1-FE0F
    1F9D1-1F3FF-200D-1F9B0 1F9D1-1F3FF-200D-1F9B1 1F9D1-1F3FF-200D-1F9B2 1F9D1-1F3FF-200D-1F9B3
    1F9D1-1F3FF-200D-1F9BC 1F9D1-1F3FF-200D-1F9BC-200D-27A1-FE0F 1F9D1-1F3FF-200D-1F9BD
    1F9D1-1F3FF-200D-1F9BD-200D-27A1-FE0F 1F9D1-1F3FF-200D-1FA70 1F9D1-1F3FF-200D-1FAEF-200D-1F9D1-1F3FB
    1F9D1-1F3FF-200D-1FAEF-200D-1F9D1-1F3FC 1F9D1-1F3FF-200D-1FAEF-200D-1F9D1-1F3FD
    1F9D1-1F3FF-200D-1FAEF-200D-1F9D1-1F3FE 1F9D1-1F3FF-200D-2695-FE0F 1F9D1-1F3FF-200D-2696-FE0F
    1F9D1-1F3FF-200D-2708-FE0F 1F9D1-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FB
    1F9D1-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FC
    1F9D1-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FD
    1F9D1-1F3FF-200D-2764-FE0F-200D-1F48B-200D-1F9D1-1F3FE 1F9D1-1F3FF-200D-2764-FE0F-200D-1F9D1-1F3FB
    1F9D1-1F3FF-200D-2764-FE0F-200D-1F9D1-1F3FC 1F9D1-1F3FF-200D-2764-FE0F-200D-1F9D1-1F3FD
    1F9D1-1F3FF-200D-2764-FE0F-200D-1F9D1-1F3FE 1F9D1-200D-1F33E 1F9D1-200D-1F373 1F9D1-200D-1F37C
    1F9D1-200D-1F384 1F9D1-200D-1F393 1F9D1-200D-1F3A4 1F9D1-200D-1F3A8 1F9D1-200D-1F3EB 1F9D1-200D-1F3ED
    1F9D1-200D-1F4BB 1F9D1-200D-1F4BC 1F9D1-200D-1F527 1F9D1-200D-1F52C 1F9D1-200D-1F680 1F9D1-200D-1F692
    1F9D1-200D-1F91D-200D-1F9D1 1F9D1-200D-1F9AF 1F9D1-200D-1F9AF-200D-27A1-FE0F 1F9D1-200D-1F9B0
    1F9D1-200D-1F9B1 1F9D1-200D-1F9B2 1F9D1-200D-1F9B3 1F9D1-200D-1F9BC 1F9D1-200D-1F9BC-200D-27A1-FE0F
    1F9D1-200D-1F9BD 1F9D1-200D-1F9BD-200D-27A1-FE0F 1F9D1-200D-1F9D1-200D-1F9D2
    1F9D1-200D-1F9D1-200D-1F9D2-200D-1F9D2 1F9D1-200D-1F9D2 1F9D1-200D-1F9D2-200D-1F9D2 1F9D1-200D-1FA70
    1F9D1-200D-2695-FE0F 1F9D1-200D-2696-FE0F 1F9D1-200D-2708-FE0F 1F9D4-1F3FB-200D-2640-FE0F
    1F9D4-1F3FB-200D-2642-FE0F 1F9D4-1F3FC-200D-2640-FE0F 1F9D4-1F3FC-200D-2642-FE0F
    1F9D4-1F3FD-200D-2640-FE0F 1F9D4-1F3FD-200D-2642-FE0F 1F9D4-1F3FE-200D-2640-FE0F
    1F9D4-1F3FE-200D-2642-FE0F 1F9D4-1F3FF-200D-2640-FE0F 1F9D4-1F3FF-200D-2642-FE0F 1F9D4-200D-2640-FE0F
    1F9D4-200D-2642-FE0F 1F9D6-1F3FB-200D-2640-FE0F 1F9D6-1F3FB-200D-2642-FE0F 1F9D6-1F3FC-200D-2640-FE0F
    1F9D6-1F3FC-200D-2642-FE0F 1F9D6-1F3FD-200D-2640-FE0F 1F9D6-1F3FD-200D-2642-FE0F
    1F9D6-1F3FE-200D-2640-FE0F 1F9D6-1F3FE-200D-2642-FE0F 1F9D6-1F3FF-200D-2640-FE0F
    1F9D6-1F3FF-200D-2642-FE0F 1F9D6-200D-2640-FE0F 1F9D6-200D-2642-FE0F 1F9D7-1F3FB-200D-2640-FE0F
    1F9D7-1F3FB-200D-2642-FE0F 1F9D7-1F3FC-200D-2640-FE0F 1F9D7-1F3FC-200D-2642-FE0F
    1F9D7-1F3FD-200D-2640-FE0F 1F9D7-1F3FD-200D-2642-FE0F 1F9D7-1F3FE-200D-2640-FE0F
    1F9D7-1F3FE-200D-2642-FE0F 1F9D7-1F3FF-200D-2640-FE0F 1F9D7-1F3FF-200D-2642-FE0F 1F9D7-200D-2640-FE0F
    1F9D7-200D-2642-FE0F 1F9D8-1F3FB-200D-2640-FE0F 1F9D8-1F3FB-200D-2642-FE0F 1F9D8-1F3FC-200D-2640-FE0F
    1F9D8-1F3FC-200D-2642-FE0F 1F9D8-1F3FD-200D-2640-FE0F 1F9D8-1F3FD-200D-2642-FE0F
    1F9D8-1F3FE-200D-2640-FE0F 1F9D8-1F3FE-200D-2642-FE0F 1F9D8-1F3FF-200D-2640-FE0F
    1F9D8-1F3FF-200D-2642-FE0F 1F9D8-200D-2640-FE0F 1F9D8-200D-2642-FE0F 1F9D9-1F3FB-200D-2640-FE0F
    1F9D9-1F3FB-200D-2642-FE0F 1F9D9-1F3FC-200D-2640-FE0F 1F9D9-1F3FC-200D-2642-FE0F
    1F9D9-1F3FD-200D-2640-FE0F 1F9D9-1F3FD-200D-2642-FE0F 1F9D9-1F3FE-200D-2640-FE0F
    1F9D9-1F3FE-200D-2642-FE0F 1F9D9-1F3FF-200D-2640-FE0F 1F9D9-1F3FF-200D-2642-FE0F 1F9D9-200D-2640-FE0F
    1F9D9-200D-2642-FE0F 1F9DA-1F3FB-200D-2640-FE0F 1F9DA-1F3FB-200D-2642-FE0F 1F9DA-1F3FC-200D-2640-FE0F
    1F9DA-1F3FC-200D-2642-FE0F 1F9DA-1F3FD-200D-2640-FE0F 1F9DA-1F3FD-200D-2642-FE0F
    1F9DA-1F3FE-200D-2640-FE0F 1F9DA-1F3FE-200D-2642-FE0F 1F9DA-1F3FF-200D-2640-FE0F
    1F9DA-1F3FF-200D-2642-FE0F 1F9DA-200D-2640-FE0F 1F9DA-200D-2642-FE0F 1F9DB-1F3FB-200D-2640-FE0F
    1F9DB-1F3FB-200D-2642-FE0F 1F9DB-1F3FC-200D-2640-FE0F 1F9DB-1F3FC-200D-2642-FE0F
    1F9DB-1F3FD-200D-2640-FE0F 1F9DB-1F3FD-200D-2642-FE0F 1F9DB-1F3FE-200D-2640-FE0F
    1F9DB-1F3FE-200D-2642-FE0F 1F9DB-1F3FF-200D-2640-FE0F 1F9DB-1F3FF-200D-2642-FE0F 1F9DB-200D-2640-FE0F
    1F9DB-200D-2642-FE0F 1F9DC-1F3FB-200D-2640-FE0F 1F9DC-1F3FB-200D-2642-FE0F 1F9DC-1F3FC-200D-2640-FE0F
    1F9DC-1F3FC-200D-2642-FE0F 1F9DC-1F3FD-200D-2640-FE0F 1F9DC-1F3FD-200D-2642-FE0F
    1F9DC-1F3FE-200D-2640-FE0F 1F9DC-1F3FE-200D-2642-FE0F 1F9DC-1F3FF-200D-2640-FE0F
    1F9DC-1F3FF-200D-2642-FE0F 1F9DC-200D-2640-FE0F 1F9DC-200D-2642-FE0F 1F9DD-1F3FB-200D-2640-FE0F
    1F9DD-1F3FB-200D-2642-FE0F 1F9DD-1F3FC-200D-2640-FE0F 1F9DD-1F3FC-200D-2642-FE0F
    1F9DD-1F3FD-200D-2640-FE0F 1F9DD-1F3FD-200D-2642-FE0F 1F9DD-1F3FE-200D-2640-FE0F
    1F9DD-1F3FE-200D-2642-FE0F 1F9DD-1F3FF-200D-2640-FE0F 1F9DD-1F3FF-200D-2642-FE0F 1F9DD-200D-2640-FE0F
    1F9DD-200D-2642-FE0F 1F9DE-200D-2640-FE0F 1F9DE-200D-2642-FE0F 1F9DF-200D-2640-FE0F 1F9DF-200D-2642-FE0F
    1FAF1-1F3FB-200D-1FAF2-1F3FC 1FAF1-1F3FB-200D-1FAF2-1F3FD 1FAF1-1F3FB-200D-1FAF2-1F3FE
    1FAF1-1F3FB-200D-1FAF2-1F3FF 1FAF1-1F3FC-200D-1FAF2-1F3FB 1FAF1-1F3FC-200D-1FAF2-1F3FD
    1FAF1-1F3FC-200D-1FAF2-1F3FE 1FAF1-1F3FC-200D-1FAF2-1F3FF 1FAF1-1F3FD-200D-1FAF2-1F3FB
    1FAF1-1F3FD-200D-1FAF2-1F3FC 1FAF1-1F3FD-200D-1FAF2-1F3FE 1FAF1-1F3FD-200D-1FAF2-1F3FF
    1FAF1-1F3FE-200D-1FAF2-1F3FB 1FAF1-1F3FE-200D-1FAF2-1F3FC 1FAF1-1F3FE-200D-1FAF2-1F3FD
    1FAF1-1F3FE-200D-1FAF2-1F3FF 1FAF1-1F3FF-200D-1FAF2-1F3FB 1FAF1-1F3FF-200D-1FAF2-1F3FC
    1FAF1-1F3FF-200D-1FAF2-1F3FD 1FAF1-1F3FF-200D-1FAF2-1F3FE 26D3-FE0F-200D-1F4A5 26F9-1F3FB-200D-2640-FE0F
    26F9-1F3FB-200D-2642-FE0F 26F9-1F3FC-200D-2640-FE0F 26F9-1F3FC-200D-2642-FE0F 26F9-1F3FD-200D-2640-FE0F
    26F9-1F3FD-200D-2642-FE0F 26F9-1F3FE-200D-2640-FE0F 26F9-1F3FE-200D-2642-FE0F 26F9-1F3FF-200D-2640-FE0F
    26F9-1F3FF-200D-2642-FE0F 26F9-FE0F-200D-2640-FE0F 26F9-FE0F-200D-2642-FE0F 2764-FE0F-200D-1F525
    2764-FE0F-200D-1FA79
) }

unless (caller) {
    $|=1;
    my $status=eval {main()};
    if ($@) {
        print STDERR msg("Scan interrupted. Do not rely on partial output.\n",
                         "Analyse interrompue. Résultat inexploitable.\n");
        exit 1;
    }
    exit $status;
}
1;

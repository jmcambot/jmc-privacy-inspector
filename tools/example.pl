#!/usr/bin/perl -T
# Render the bundled fictional data only. No account or network access.
use strict;
use warnings;
use utf8;
use Cwd qw(abs_path);
# Resolve both trusted inputs next to this helper, regardless of the working directory.
my $self = abs_path(__FILE__) // die "Cannot locate example tool\n";
die "Unexpected example location\n" unless $self =~ m{\A(/[^\0\r\n]+)/tools/example\.pl\z};
my $root = $1;
require "$root/JMC-Privacy-Inspector.command";
die "Usage: /usr/bin/perl -T tools/example.pl en|fr\n"
    unless @ARGV == 1 && $ARGV[0] =~ /\A(en|fr)\z/;
our $lang=$1;
binmode STDOUT, ':encoding(UTF-8)';
open my $in, '<:raw', "$root/examples/synthetic.json" or die "Example unavailable\n";
my $r=JSON::PP->new->utf8->decode(do { local $/; <$in> });
print msg("SYNTHETIC EXAMPLE • No Mac was scanned\n\n",
          "EXEMPLE FICTIF • Aucun Mac analysé\n\n");
print report($r);

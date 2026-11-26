#!/usr/bin/perl
#
# check_iftraffic64_zerotraffic.pl
# Обёртка над check_iftraffic64.pl: выдаёт аларм (WARNING/CRITICAL),
# когда трафик на интерфейсе нулевой, хотя сам плагин вернул OK.
#
# Все параметры, не относящиеся к обёртке, передаются в check_iftraffic64.pl
# без изменений, поэтому в Nagios/Icinga замена команды сводится к замене
# имени скрипта:
#
#   $USER1$/check_iftraffic64_zerotraffic.pl -H $HOSTADDRESS$ -C $ARG1$ -i $ARG2$ -r -b 1000 -u m -B -f
#
# Примеры запуска вручную:
#   ./check_iftraffic64_zerotraffic.pl -H host1 -C public -i 5 -b 100 -u m -B
#   ./check_iftraffic64_zerotraffic.pl -H host1 -C public -i eth0 -z warning
#   ./check_iftraffic64_zerotraffic.pl -H host1 -C public -i eth0 -S 3 --sample-interval 10
#
use strict;
use warnings;
use Getopt::Long;
use File::Basename;
use File::Spec;
use POSIX qw(WNOHANG);

$SIG{ALRM} = sub { die "timeout\n" };

my $ME           = 'check_iftraffic64_zerotraffic.pl';
my %STATE_NAMES  = (0 => 'OK', 1 => 'WARNING', 2 => 'CRITICAL', 3 => 'UNKNOWN');

my $opt_plugin   = '';
my $opt_timeout  = 90;
my $opt_zero_st  = 'critical';
my $opt_min_rate = 0;
my $opt_dir      = 'both';
my $opt_samples  = 1;
my $opt_interval = 5;
my $show_help    = 0;

usage() if ! @ARGV;
Getopt::Long::Configure('pass_through', 'no_ignore_case');
my $parsed = GetOptions(
    'P|plugin=s'          => \$opt_plugin,
    't|timeout=i'         => \$opt_timeout,
    'z|zero-status=s'     => \$opt_zero_st,
    'm|min-rate=f'        => \$opt_min_rate,
    'd|direction=s'       => \$opt_dir,
    'S|samples=i'         => \$opt_samples,
    'sample-interval=i'   => \$opt_interval,
    'h|help'              => \$show_help,
);
if ($show_help) {
    usage();
}
if (! $parsed) {
    usage('wrong options');
}
my @plugin_args = @ARGV;

usage('wrong direction, use: both, in, out')   unless $opt_dir =~ /^(both|in|out)$/i;
my $zero_status = status_code($opt_zero_st);
usage('wrong zero-status, use: ok, warning, critical') unless defined $zero_status;
usage('samples must be >= 1')  if $opt_samples < 1;
usage('min-rate must be >= 0') if $opt_min_rate < 0;
usage('no options for check_iftraffic64.pl, need at least -H <host>') unless grep { $_ eq '-H' || $_ eq '--host' } @plugin_args;

my $plugin = find_plugin($opt_plugin);

my $last_rc      = 3;
my $last_output  = '';
my $zero_count   = 0;
my $parsed_count = 0;
my $total_count  = 0;

for my $sample (1 .. $opt_samples) {
    my ($rc, $output) = run_plugin($plugin, @plugin_args);
    $last_rc     = $rc;
    $last_output = $output;
    $total_count++;

    last if $rc != 0;

    my ($in, $out) = parse_rates($output);
    if (defined $in && defined $out) {
        $parsed_count++;
        $zero_count++ if is_zero($in, $out);
    }

    last if $sample == $opt_samples;
    sleep $opt_interval;
}

if ($last_rc != 0) {
    print $last_output;
    exit $last_rc;
}
if ($parsed_count == 0) {
    print "UNKNOWN - could not parse traffic rates from plugin output; $last_output";
    exit 3;
}
if ($zero_count == $total_count) {
    my ($plain, $perf) = split_perf($last_output);
    my ($in, $out) = parse_rates($last_output);
    my $perf_str = defined $perf ? " |$perf" : '';
    printf "%s - Zero traffic on interface (IN: %s, OUT: %s, direction: %s, samples: %d of %d) - %s%s\n",
        $STATE_NAMES{$zero_status}, fmt_rate($in), fmt_rate($out), lc($opt_dir),
        $zero_count, $total_count, $plain, $perf_str;
    exit $zero_status;
}

print $last_output;
exit $last_rc;

sub run_plugin {
    my ($cmd, @args) = @_;
    my $tmp = File::Spec->catfile(File::Spec->tmpdir(), ".zt_out.$$");

    my $pid = fork();
    if (! defined $pid) {
        return (3, "UNKNOWN - cannot fork: $!");
    }
    if ($pid == 0) {
        open STDOUT, '>', $tmp or exit 3;
        exec $cmd, @args or exit 3;
    }

    alarm $opt_timeout;
    my $child = eval { waitpid($pid, 0) };
    my $timed_out = $@ ? 1 : 0;
    alarm 0;

    if ($timed_out || ! defined $child || $child != $pid) {
        kill 'KILL', $pid;
        waitpid($pid, WNOHANG);
        unlink $tmp;
        return (3, 'UNKNOWN - plugin timed out or died');
    }

    my $rc = $? >> 8;
    my $out = '';
    if (open my $fh, '<', $tmp) {
        $out = do { local $/; <$fh> };
        close $fh;
    }
    unlink $tmp;
    $out = '' if ! defined $out;
    $out =~ s/\s+$//;
    if ($out eq '') {
        return (3, "UNKNOWN - plugin produced no output (exit code $rc)");
    }
    $out .= "\n";
    $rc = 3 if $rc > 3;
    return ($rc, $out);
}

sub parse_rates {
    my ($output) = @_;
    my (%rate, %usage);

    while ($output =~ /\b(inBandwidth)=([0-9]*\.?[0-9]+)/gio)  { $rate{'in'}  = $2; }
    while ($output =~ /\b(outBandwidth)=([0-9]*\.?[0-9]+)/gio) { $rate{'out'} = $2; }
    while ($output =~ /\b(inUsage)=([0-9]*\.?[0-9]+)/gio)      { $usage{'in'}  = $2; }
    while ($output =~ /\b(outUsage)=([0-9]*\.?[0-9]+)/gio)     { $usage{'out'} = $2; }

    if (! exists $rate{'in'} && ! exists $usage{'in'} && $output =~ /Average\s+IN:\s*([0-9]*\.?[0-9]+)/i) {
        $rate{'in'} = $1;
    }
    if (! exists $rate{'out'} && ! exists $usage{'out'} && $output =~ /Average\s+OUT:\s*([0-9]*\.?[0-9]+)/i) {
        $rate{'out'} = $1;
    }

    my $in;
    my $out;
    $in  = (exists $rate{'in'})  ? $rate{'in'}  + 0 : (exists $usage{'in'}  ? $usage{'in'}  + 0 : undef);
    $out = (exists $rate{'out'}) ? $rate{'out'} + 0 : (exists $usage{'out'} ? $usage{'out'} + 0 : undef);
    return ($in, $out);
}

sub is_zero {
    my ($in, $out) = @_;
    return $in  <= $opt_min_rate if lc($opt_dir) eq 'in';
    return $out <= $opt_min_rate if lc($opt_dir) eq 'out';
    return $in <= $opt_min_rate && $out <= $opt_min_rate;
}

sub split_perf {
    my ($output) = @_;
    chomp $output;
    if ($output =~ /^([^\|]+)\|(.*)$/s) {
        return ($1, $2);
    }
    return ($output, undef);
}

sub fmt_rate {
    my ($v) = @_;
    return 'n/a' unless defined $v;
    return sprintf '%g', $v;
}

sub status_code {
    my ($name) = @_;
    $name = lc $name;
    return 0 if $name =~ /^(ok|0)$/i;
    return 1 if $name =~ /^(warn|warning|1)$/i;
    return 2 if $name =~ /^(crit|critical|2)$/i;
    return undef;
}

sub find_plugin {
    my ($explicit) = @_;
    if (defined $explicit && length $explicit) {
        return $explicit if -f $explicit && -x $explicit;
        my $p = File::Spec->catfile($explicit, 'check_iftraffic64.pl');
        return $p if -f $p && -x $p;
    }
    my @candidates = (
        File::Spec->catdir((File::Spec->splitpath(File::Spec->rel2abs($0)))[0, 1]),
        '/usr/local/nagios/libexec',
        '/usr/lib/nagios/plugins',
        '/usr/lib64/nagios/plugins',
        '/opt/nagios/plugins',
    );
    for my $dir (@candidates) {
        next unless defined $dir && length $dir;
        my $path = File::Spec->catfile($dir, 'check_iftraffic64.pl');
        return $path if -f $path && -x $path;
    }
    print "UNKNOWN - cannot find executable check_iftraffic64.pl, use -P/--plugin <path>\n";
    exit 3;
}

sub usage {
    my ($err) = @_;
    if (defined $err) {
        print "UNKNOWN - $err\n\n";
    }
    print <<"EOT";
$ME - обёртка над check_iftraffic64.pl с проверкой нулевого трафика.

Использование:
  $ME [опции обёртки] <все опции check_iftraffic64.pl>

Опции check_iftraffic64.pl (-H, -C, -i, -b, -I, -O, -u, -B, -r, -f, --32bit, -w, -c,
SNMPv3 и т.д.) передаются плагину как есть.

Опции обёртки:
  -P, --plugin PATH         путь к check_iftraffic64.pl
                            (по умолчанию ищется рядом со скриптом и в стандартных каталогах)
  -z, --zero-status LEVEL   статус при нулевом трафике: ok|warning|critical (по умолчанию critical)
  -m, --min-rate NUM        считать трафик нулевым, если значение <= NUM (в единицах
                            perfdata плагина: B/s или %; по умолчанию 0, т.е. строго ноль)
  -d, --direction DIR       что проверять на ноль: both|in|out (по умолчанию both)
  -S, --samples N           число замеров; аларм только если трафик нулевой во всех
                            (по умолчанию 1)
      --sample-interval SEC пауза между замерами (по умолчанию 5)
  -t, --timeout SEC         таймаут плагина (по умолчанию 90)
  -h, --help                эта справка

Коды возврата: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN.
EOT
    exit(defined($err) ? 3 : 0);
}

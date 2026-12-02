#!/bin/sh
# The official measurement of the host-based honeypot (AoI), in one procedure.
#
# usage: run-all-aoi.sh OUTDIR [stage]
#
#   stage   what it does                                             writes into OUTDIR
#   env     reads the environment of the prober and of both test     environment/
#           machines; copies the scripts it will run (unchanged)     test/
#   freebsd the three FreeBSD parts, ten repetitions                 test/rep/freebsd/NN/
#   conceal the checks of the thesis and the jail check, once each   test/conceal/
#   linux   the Linux scenes, ten repetitions                        test/rep/linux/NN/, linux-guest/
#   analysis-freebsd, analysis-linux
#           every analysis script of ../rep on the new records, and  results-*.txt
#           gaps.py (counts the paper states that none of them printed)
#   summary the numbers in the order of the paper's tables           summary.txt
#   all     (default) env, freebsd, conceal, linux, analysis-freebsd, analysis-linux, summary
#
#   prepare-freebsd   not part of "all".  Removes the two jails, the bridge and
#           the epair interfaces that the scan of jails (aod, rescan-jails.sh)
#           leaves on the FreeBSD test machine, and the two addresses it
#           leaves on the prober's interface aodtap0 (10.99.0.13/30 and
#           10.99.0.17/30); that script makes all of them again when it is run.  The stage "freebsd" refuses to start while they
#           exist.  What was there is stored in prepare-freebsd/.
#
# Every stage can be run alone, refuses to run twice into the same OUTDIR, and
# stores its own command line and log.  The conditions are fixed here and are
# those of the paper and of the scripts in ../rep and ../conceal:
#   repetitions of every scene: 10 (FIRST=1, LAST=10)
#   conceal: part1-conceal.sh once, part2-jail.sh once
# All other waits, counts, classes, rules and addresses are inside the scripts
# that are run: freebsd-run-official.sh (= ../rep/freebsd-run.sh plus a reading
# of the settings; see its header), ../rep/freebsd-lib.sh, ../rep/linux-one.sh,
# linux-run-official.sh (= ../rep/linux-run.sh plus the container address as
# an argument and a reading of the settings), ../vuln/*, ../lxc/*,
# ../compare/honey.d, ../conceal/part1-conceal.sh, ../conceal/part2-jail.sh.
#
# Machines: the FreeBSD test machine through $VMDIR/ssh-target.sh (127.0.0.1:2222),
# the second Linux test machine through $VMDIR/ssh-linux2.sh (127.0.0.1:2224;
# decision of the author, 1 December 2026; prepared by setup-linux2.sh).  The
# first Linux machine (2223) is not contacted.
# The fingerprinting module aod.ko on the FreeBSD machine is never loaded,
# unloaded or set by this script (part2-jail.sh sets the personality of its
# own jail, as it always did; the host's setting is read before and after).
# On the Linux machine nothing of AoI starts at boot.  The stage "linux"
# starts auditd, lxcfs, lxc-net, the container hp and its service, runs the
# scenes, and stops all of them again (see linux_restore).  lxc-net loads
# nf_conntrack, which stays loaded until the machine is rebooted: reboot it
# before the overhead measurement of AoD (run-all-linux.sh refuses otherwise).
# If the AoD module is loaded, its setting must be 0; the stage refuses
# otherwise and never loads, unloads or sets it.

FIRST=1; LAST=10

set -u
HERE=$(cd "$(dirname "$0")" && pwd); T=$(cd "$HERE/.." && pwd); REPO=$(cd "$T/.." && pwd)
VMDIR=${VMDIR:?set VMDIR to the directory that holds the ssh helper scripts and the key}; export VMDIR
SF=$VMDIR/ssh-target.sh; SL=$VMDIR/ssh-linux2.sh; LPORT=2224
KO="-i $VMDIR/id_vm -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
[ $# -ge 1 ] || { sed -n '2,20p' "$0"; exit 2; }
mkdir -p "$1" || exit 1
OUT=$(cd "$1" && pwd); STAGE=${2:-all}
CMDLINE="$0 $*"

say(){ echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }
die(){ echo "run-all-aoi: $*" >&2; exit 1; }
begin(){ # stage name: refuse to overwrite, store the command
	[ -e "$OUT/stage-$1.started" ] && die "stage $1 was already started in $OUT (stage-$1.started exists); use a new OUTDIR"
	{ echo "command: $CMDLINE"; echo "stage: $1"; echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "user@host: $(id -un)@$(hostname)"; } > "$OUT/stage-$1.started"
	say "stage $1: start"
}
finish(){ echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT/stage-$1.done"; say "stage $1: finished"; }
need(){ [ -e "$OUT/stage-$1.done" ] || die "stage $1 has not finished in $OUT; run it first"; }

# The scripts that are run or read, relative to test/.  They are copied
# unchanged into OUTDIR/test/ and run there, because they write and read
# relative to their own place.
FILES="rep/freebsd-lib.sh rep/linux-one.sh rep/freebsd-rep.py rep/linux-rep.py rep/agg.py rep/marks.py rep/tree.py rep/tree-ssh-root.py rep/match-ssh-tree.py rep/extra.py rep/extra2.py rep/peer-in-audit.py rep/unlabelled.py vuln/vuln.sh vuln/attack.py vuln/multi.py vuln/join-freebsd.py compare/honey.d lxc/honey.bt lxc/session.sh lxc/attack.py lxc/multi.py lxc/vuln.sh lxc/match.py lxc/summary.py lxc/join.py lxc/tally-marks.py lxc/tree-ssh.py conceal/part1-conceal.sh conceal/part2-jail.sh"
OFFICIAL="freebsd-run-official.sh linux-run-official.sh gaps.py summary.py setup-linux2.sh run-all-aoi.sh"
same_scripts(){ # the copies in OUTDIR must still equal the repository
	for f in $FILES; do cmp -s "$T/$f" "$OUT/test/$f" || die "$OUT/test/$f differs from $T/$f"; done
	for f in freebsd-run-official.sh linux-run-official.sh; do cmp -s "$HERE/$f" "$OUT/test/rep/$f" || die "$OUT/test/rep/$f differs from $HERE/$f"; done
}

# ---------------------------------------------------------------- env
stage_env(){
	begin env; E=$OUT/environment; mkdir -p "$E" "$OUT/test/rep" "$OUT/test/vuln" "$OUT/test/compare" "$OUT/test/lxc" "$OUT/test/conceal"
	for f in $FILES; do cp -p "$T/$f" "$OUT/test/$f" || die "cannot copy $f"; done
	cp -p "$HERE/freebsd-run-official.sh" "$HERE/linux-run-official.sh" "$OUT/test/rep/" || die "cannot copy the run scripts"
	{
	echo "# command: $CMDLINE (stage env)"
	echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ; date
	echo "== prober"; uname -a; python3 --version; ssh -V 2>&1
	echo "== repository $REPO"; git -C "$REPO" rev-parse HEAD 2>&1; git -C "$REPO" status --short 2>&1
	echo "== diff -u rep/freebsd-run.sh official/freebsd-run-official.sh"; diff -u "$T/rep/freebsd-run.sh" "$HERE/freebsd-run-official.sh"
	echo "== diff -u rep/linux-run.sh official/linux-run-official.sh"; diff -u "$T/rep/linux-run.sh" "$HERE/linux-run-official.sh"
	echo "== lines of the recorder sources (wc -l)"; ( cd "$REPO" && wc -l freebsd/honey.c test/lxc/honey.bt test/compare/honey.d )
	echo "== addresses of the test links"; ip -br addr show aodtap0; ip -br addr show aodtap3
	} > "$E/prober.txt" 2>&1
	{
	echo "# command: $SF '...' (stage env; read only)"
	$SF 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ
	echo "== uname -a"; uname -a; echo "== freebsd-version -kru"; freebsd-version -kru
	echo "== hw.ncpu hw.physmem"; sysctl hw.ncpu hw.physmem; echo "== uptime"; uptime
	echo "== kldstat"; kldstat
	echo "== /root/honey (the harness loads /root/honey/honey.ko)"; ls -lT /root/honey/honey.c /root/honey/honey.ko /root/honey/Makefile /root/honey/honeydump.sh /root/honey/honey.d /root/honey/vuln.sh /root/honey/freebsd-lib.sh 2>&1
	echo "== /root/aod (read only)"; ls -l /root/aod/aod.c /root/aod/aod.h /root/aod/aod.ko; echo "net.inet.tcp.emu_kind on the host: $(sysctl -n net.inet.tcp.emu_kind)"
	echo "== /etc/security"; wc -l /etc/security/audit_control /etc/security/audit_user /etc/security/audit_class /etc/security/audit_event
	echo "== /etc/security/audit_control"; cat /etc/security/audit_control; echo "== /etc/security/audit_user"; cat /etc/security/audit_user
	echo "== auditd"; service auditd onestatus; ls -l /var/audit
	echo "== jails"; jls -n; echo "== interfaces"; ifconfig
	echo "== kern.securelevel kern.disks"; sysctl kern.securelevel kern.disks; echo "== kenv (honey)"; kenv | grep honey
	echo "== sshd"; sshd -V 2>&1; echo "== dtrace"; dtrace -V; echo "== /etc/rc.conf"; cat /etc/rc.conf'
	} > "$E/freebsd-guest.txt" 2>&1
	{
	echo "# command: $SL '...' (stage env; read only, nothing is started, stopped or changed)"
	$SL 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ
	echo "== uname -a"; uname -a; echo "== /etc/os-release"; cat /etc/os-release; echo "== nproc, memory"; nproc; free -m; echo "== uptime, who"; uptime; who
	echo "== versions"; bpftrace --version; lxc-start --version; dpkg -l auditd bpftrace lxc lxcfs dnsmasq-base 2>&1 | grep "^ii"
	echo "== AoD module (must be absent or set to 0)"; lsmod | grep "^aod_linux " || echo "aod_linux is not loaded"; sysctl net.ipv4.tcp_emu_kind 2>&1
	echo "== nf_conntrack lines of lsmod"; lsmod | grep -c nf_conntrack
	echo "== services: enabled at boot, running now"; for u in auditd lxcfs lxc-net lxc; do echo "$u: $(systemctl is-enabled $u 2>&1), $(systemctl is-active $u 2>&1)"; done
	echo "== /etc/audit/auditd.conf"; sudo cat /etc/audit/auditd.conf
	echo "== /etc/audit/rules.d"; sudo sh -c "ls -la /etc/audit/rules.d; cat /etc/audit/rules.d/*"
	echo "== /etc/audit/audit.rules"; sudo cat /etc/audit/audit.rules
	echo "== auditctl -s"; sudo auditctl -s; echo "== auditctl -l"; sudo auditctl -l; echo "== /var/log/audit"; sudo ls -la /var/log/audit
	echo "== containers (lxc-ls -f)"; sudo lxc-ls -f
	echo "== /var/lib/lxc/hp/config"; sudo cat /var/lib/lxc/hp/config
	for f in /usr/share/lxc/config/common.conf /usr/share/lxc/config/userns.conf /etc/lxc/default.conf /etc/default/lxc-net /root/unpriv.conf /etc/subuid /etc/subgid; do echo "== $f"; sudo cat $f 2>&1; done
	echo "== system inside the container hp (its root file system, read from the host)"; sudo cat /var/lib/lxc/hp/rootfs/etc/os-release; sudo grep "^foo:" /var/lib/lxc/hp/rootfs/etc/passwd
	echo "== scripts in /tmp"; ls -l --time-style=full-iso /tmp/linux-one.sh /tmp/honey.bt /tmp/session.sh /tmp/attack.py /tmp/multi.py 2>&1
	echo "== addresses"; ip -br addr
	echo "== how the container hp was created (sudo lines of the system journal)"; sudo journalctl --no-pager -t sudo 2>/dev/null | grep COMMAND | grep -e "lxc-create -n hp" -e "apt-get install" | cut -c1-400'
	} > "$E/linux-guest.txt" 2>&1
	# the recorder that will be loaded must be the released source
	$SF 'cat /root/honey/honey.c' | cmp -s - "$REPO/freebsd/honey.c" || die "the module source on the FreeBSD test machine (/root/honey/honey.c) is not the repository's (freebsd/honey.c)"
	echo "/root/honey/honey.c on the test machine is the same file as freebsd/honey.c in the repository" > "$E/recorder-source-check.txt"
	finish env
}

# ---------------------------------------------------------------- freebsd
fb_clean(){ # nothing of an earlier run or of another test may be left
	$SF 'r=0; jls -j j1 >/dev/null 2>&1 && { echo "jail j1 exists"; r=1; }; [ "$(jls | wc -l)" -gt 1 ] && { echo "a jail exists:"; jls; r=1; }
	ifconfig bridge0 >/dev/null 2>&1 && { echo "bridge0 exists"; r=1; }; ifconfig epair1a >/dev/null 2>&1 && { echo "epair1a exists"; r=1; }
	kldstat -q -m mac_honey 2>/dev/null && { echo "honey is loaded"; r=1; }; kldstat | grep -q honey.ko && { echo "honey.ko is loaded"; r=1; }
	[ -f /etc/security/audit_control.before-rep ] && { echo "audit_control.before-rep exists"; r=1; }
	service auditd onestatus >/dev/null 2>&1 && { echo "auditd is running"; r=1; }; pgrep -q dtrace && { echo "dtrace is running"; r=1; }
	mount | grep -q " /jroot" && { echo "/jroot is mounted"; r=1; }
	n=$(ps ax -o command | grep -c "^sshd-session: root@"); [ "$n" -le 1 ] || { echo "another session of root is open ($n sessions; a command left running there would be in the records)"; r=1; }; exit $r'
}
stage_prepare_freebsd(){
	begin prepare-freebsd; P=$OUT/prepare-freebsd; mkdir -p "$P"
	$SF 'date -u; jls -n; ifconfig; ps -ax -o jid,pid,lstart,command | awk "NR==1 || \$1!=0"; for j in $(jls name); do echo "$j emu_kind=$(jexec $j sysctl -n net.inet.tcp.emu_kind 2>&1)"; done; echo "host emu_kind=$(sysctl -n net.inet.tcp.emu_kind)"; kldstat' > "$P/before.txt" 2>&1
	$SF 'for j in j1 j2; do if jls -j $j >/dev/null 2>&1; then [ -f /var/run/sshd-$j.pid ] && kill $(cat /var/run/sshd-$j.pid); sleep 1; jail -r $j; rm -f /var/run/sshd-$j.pid; fi; done
	for e in epair1a epair2a; do ifconfig $e >/dev/null 2>&1 && ifconfig $e destroy; done
	ifconfig bridge0 >/dev/null 2>&1 && ifconfig bridge0 destroy; ifconfig vtnet1 inet 10.99.0.2/30 up' > "$P/commands-output.txt" 2>&1
	# the two addresses that the scan of jails puts on the prober's side of the link: with 10.99.0.17/30
	# there, 10.99.0.19 is a broadcast address and the third client leaves with 10.99.0.17 (seen on 1 December 2026)
	{ echo "# before"; ip addr show aodtap0; ip route show table local dev aodtap0; for a in 10.99.0.13/30 10.99.0.17/30; do ip -o addr show aodtap0 | grep -q " $a " && { echo "# sudo ip addr del $a dev aodtap0"; sudo -n ip addr del $a dev aodtap0; }; done; echo "# after"; ip addr show aodtap0; ip route show table local dev aodtap0; } > "$P/prober-addresses.txt" 2>&1
	$SF 'date -u; jls -n; ifconfig; echo "host emu_kind=$(sysctl -n net.inet.tcp.emu_kind)"; kldstat' > "$P/after.txt" 2>&1
	finish prepare-freebsd
}
fb_restore(){ # after an interrupted run: what freebsd-run.sh and freebsd-lib.sh do at the end of a part and of the run
	$SF '. /root/honey/freebsd-lib.sh; jls -j j1 >/dev/null 2>&1 && jail_down; kldstat | grep -q honey.ko && honey_off; [ -f /etc/security/audit_control.before-rep ] && audit_off; ifconfig bridge0 >/dev/null 2>&1 && net_down; jls; kldstat | grep -e honey -e aod; cat /etc/security/audit_control'
	sudo -n ip route del 10.99.0.20/32 dev aodtap0 2>/dev/null; for a in 17 18 19; do sudo -n ip addr del 10.99.0.$a/29 dev aodtap0 2>/dev/null; done; ip addr show aodtap0
}
fb_check(){ # every repetition must have run its three scenes; multi.py exits 0 also when its clients failed
	bad=0
	for d in "$OUT"/test/rep/freebsd/[0-9][0-9]; do
		r=$d/run.txt
		[ "$(grep -c '^ssh exit=0' $r)" = 2 ] && grep -q '^attack exit=0' $r && grep -q '^multi exit=0' $r && ! grep -q -e Traceback -e 'No route' $r $d/a/session.txt $d/b/session.txt $d/a/session2.txt || { echo "repetition $(basename $d): a scene did not run (see $r)"; bad=1; }
	done; return $bad
}
stage_freebsd(){
	need env; same_scripts
	x=$(fb_clean) || die "the FreeBSD test machine is not clean: $x (leftovers of the scan of jails are removed by: $0 $OUT prepare-freebsd)"
	sudo -n true 2>/dev/null || die "sudo -n is needed on the prober (the three client addresses on aodtap0)"
	x=$(ip -o -4 addr show aodtap0 | awk '{print $4}' | grep -v '^10\.99\.0\.1/30$' | tr '\n' ' ')
	[ -z "$x" ] || die "the prober's interface aodtap0 has other addresses than 10.99.0.1/30: $x (those of the scan of jails are removed by: $0 $OUT prepare-freebsd)"
	begin freebsd
	{ echo "# before the repetitions"; ip addr show aodtap0; $SF 'date -u; kldstat; sysctl net.inet.tcp.emu_kind; ifconfig vtnet1'; } > "$OUT/freebsd-before.txt" 2>&1
	trap 'say "freebsd: interrupted, restoring"; fb_restore > "$OUT/freebsd-restore-after-interrupt.txt" 2>&1; exit 1' INT TERM HUP
	( cd "$OUT/test/rep" && exec sh ./freebsd-run-official.sh $FIRST $LAST ) 2>&1 | tee "$OUT/log-freebsd.txt"
	trap - INT TERM HUP
	{ echo "# after the repetitions"; ip addr show aodtap0; $SF 'date -u; kldstat; sysctl net.inet.tcp.emu_kind; ifconfig vtnet1; jls; cat /etc/security/audit_control; service auditd onestatus'; } > "$OUT/freebsd-after.txt" 2>&1
	n=$(ls -d "$OUT"/test/rep/freebsd/[0-9][0-9] 2>/dev/null | wc -l); [ "$n" -eq $((LAST-FIRST+1)) ] || die "expected $((LAST-FIRST+1)) repetitions, found $n"
	fb_check > "$OUT/freebsd-check.txt" 2>&1 || { cat "$OUT/freebsd-check.txt"; die "the FreeBSD stage is not marked finished; the records are kept"; }
	finish freebsd
}

# ---------------------------------------------------------------- conceal
stage_conceal(){
	need env; same_scripts
	x=$(fb_clean) || die "the FreeBSD test machine is not clean: $x"
	$SF 'kldstat -q -m aod' || die "aod.ko is not loaded on the FreeBSD test machine; part2-jail.sh would load it, and this script must not"
	begin conceal; C=$OUT/test/conceal
	scp -q $KO -P 2222 "$T/conceal/part1-conceal.sh" "$T/conceal/part2-jail.sh" "$REPO/freebsd/honeydump.sh" root@127.0.0.1:/root/honey/ || die "scp failed"
	st='date -u +%Y-%m-%dT%H:%M:%SZ; uname -a; kldstat; echo "host emu_kind=$(sysctl -n net.inet.tcp.emu_kind)"; sysctl kern.securelevel kern.disks; jls; kenv | grep honey; mount | grep -c jroot; iostat -Ix vtbd1 | tail -2'
	for p in part1-conceal part2-jail; do
		{ echo "# command: $SF 'sh /root/honey/$p.sh' > $p.txt 2>&1"; echo "# state read before the script:"; $SF "$st"; } > "$C/$p.state-before.txt" 2>&1
		$SF "sh /root/honey/$p.sh" > "$C/$p.txt" 2>&1; echo "exit status of $p.sh: $?" > "$C/$p.exit.txt"
		{ echo "# state read after the script:"; $SF "$st"; } > "$C/$p.state-after.txt" 2>&1
		say "conceal: $p done ($(wc -l < "$C/$p.txt") lines)"
	done
	finish conceal
}

# ---------------------------------------------------------------- linux
linux_restore(){ # stop what the stage started and remove what it put on the machine; stores what it did
	{
	echo "# restore, $(date -u +%Y-%m-%dT%H:%M:%SZ); commands run as root on the Linux test machine:"
	$SL 'sudo sh -s' <<'EOF'
echo "-- stop the container hp"; lxc-stop -n hp 2>&1; lxc-ls -f
echo "-- addresses of the three-client scene (removed here only if a broken run left them)"
for a in 10.0.3.2 10.0.3.3; do ip -br addr show lxcbr0 2>/dev/null | grep -q "$a/" && ip addr del $a/24 dev lxcbr0; done
echo "-- tracer (stopped here only if a broken run left it)"; pgrep -a bpftrace && pkill -INT bpftrace
echo "-- audit rules deleted, auditd stopped"; auditctl -D; auditctl --signal stop 2>&1 || systemctl kill auditd 2>&1; sleep 2
echo "-- bridge and lxcfs stopped"; systemctl stop lxc-net.service lxcfs.service 2>&1
echo "-- the scripts and records in /tmp removed"; rm -rf /tmp/rep; rm -f /tmp/linux-one.sh /tmp/honey.bt /tmp/session.sh /tmp/attack.py /tmp/multi.py
for u in auditd lxcfs lxc-net lxc; do echo "$u: enabled at boot: $(systemctl is-enabled $u 2>&1), now: $(systemctl is-active $u 2>&1)"; done
EOF
	} > "$OUT/linux-guest/restore.txt" 2>&1
	linux_state > "$OUT/linux-guest/after.txt" 2>&1
}
linux_state(){ $SL 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ; echo "== uname -r"; uname -r; echo "== who"; who; echo "== AoD module"; lsmod | grep "^aod_linux " || echo "aod_linux is not loaded"; sysctl net.ipv4.tcp_emu_kind 2>&1; echo "== nf_conntrack lines of lsmod"; lsmod | grep -c nf_conntrack; echo "== services: enabled at boot, running now"; for u in auditd lxcfs lxc-net lxc; do echo "$u: $(systemctl is-enabled $u 2>&1), $(systemctl is-active $u 2>&1)"; done; echo "== containers"; sudo lxc-ls -f; echo "== auditctl -s"; sudo auditctl -s; echo "== auditctl -l"; sudo auditctl -l; echo "== /var/log/audit"; sudo ls -la /var/log/audit; echo "== addresses"; ip -br addr; echo "== listening sockets of the test machine"; sudo ss -ltnp; echo "== /tmp"; ls -la /tmp; echo "== processes"; ps -eo pid,user,lstart,args --sort=start_time | grep -v "\]$"'; }
stage_linux(){
	need env; same_scripts
	G=$OUT/linux-guest
	# refuse when the machine is not as the procedure expects
	x=$($SL 'r=0; s=$(sudo lxc-info -n hp -sH 2>&1); [ "$s" = STOPPED ] || { echo "container hp is not stopped ($s); was setup-linux2.sh run?"; r=1; }
	[ "$(sudo lxc-ls | wc -w)" = 1 ] || { echo "there are other containers than hp: $(sudo lxc-ls | tr "\n" " ")"; r=1; }
	pgrep bpftrace >/dev/null && { echo "bpftrace is running"; r=1; }; [ -e /tmp/rep ] && { echo "/tmp/rep exists"; r=1; }
	for u in auditd lxc-net; do [ "$(systemctl is-active $u)" = active ] && { echo "$u is already running"; r=1; }; done
	if lsmod | grep -q "^aod_linux "; then k=$(sysctl -n net.ipv4.tcp_emu_kind); [ "$k" = 0 ] || { echo "the AoD module is loaded and its setting is $k, not 0"; r=1; }; fi
	[ "$(who | wc -l)" -gt 0 ] && { echo "somebody is logged in:"; who; r=1; }
	n=$(ps -eo args | grep -c "^sshd-session: ubuntu@"); [ "$n" -le 1 ] || { echo "another session of the user ubuntu is open ($n sessions; a command left running there would be in the records):"; ps -eo pid,lstart,args | grep "sshd-session: ubuntu@" | grep -v grep; r=1; }; exit $r') || die "the Linux test machine is not ready: $x"
	begin linux; mkdir -p "$G"
	linux_state > "$G/before.txt" 2>&1
	trap 'say "linux: interrupted, restoring"; linux_restore; exit 1' INT TERM HUP
	(
	echo "# setup, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "-- sudo systemctl start auditd lxcfs lxc-net"; $SL 'sudo systemctl start auditd.service lxcfs.service lxc-net.service; for u in auditd lxcfs lxc-net; do echo "$u: $(systemctl is-active $u)"; done; ip -br addr show lxcbr0; sudo auditctl -s' || { echo "the services did not start"; exit 9; }
	scp -q $KO -P $LPORT "$T/rep/linux-one.sh" "$T/lxc/honey.bt" "$T/lxc/session.sh" "$T/lxc/attack.py" "$T/lxc/multi.py" ubuntu@127.0.0.1:/tmp/ || { echo "scp failed"; exit 9; }
	# the container and its service, with the commands of 23 November 2026 (sudo lines of the system journal of the first machine)
	echo "-- sudo lxc-start -n hp"; $SL 'sudo lxc-start -n hp'; echo "exit $?"
	echo "-- wait for the address of the container"; $SL 'i=0; while [ $i -lt 60 ] && [ -z "$(sudo lxc-info -n hp -iH | grep "^10\.")" ]; do sleep 1; i=$((i+1)); done; echo "waited $i s"; sudo lxc-info -n hp'
	echo "-- check"; $SL "sudo lxc-attach -n hp -- sh -c 'ls -l /root/vuln.sh; which socat; id foo; ss -ltn | grep -c :22'"
	echo "-- service"; timeout 60 $SL "sudo lxc-attach -n hp -- sh -c 'nohup socat TCP-LISTEN:1524,fork,reuseaddr EXEC:\"sh /root/vuln.sh\" >/dev/null 2>&1 &'" < /dev/null; echo "exit $?"
	echo "-- listening sockets inside the container"; $SL 'sudo lxc-attach -n hp -- ss -ltn'
	) > "$G/setup.txt" 2>&1 || { linux_restore; die "setup on the Linux test machine failed; see $G/setup.txt"; }
	CA=$($SL 'sudo lxc-info -n hp -iH | grep "^10\." | head -1')
	case "$CA" in 10.0.3.*) ;; *) linux_restore; die "the container has no address on the bridge ($CA)";; esac
	echo "$CA" > "$G/container-address.txt"; say "linux: container hp at $CA"
	( cd "$OUT/test/rep" && sh ./linux-run-official.sh $FIRST $LAST "$CA" ) 2>&1 | tee "$OUT/log-linux.txt"
	linux_restore; trap - INT TERM HUP
	n=$(ls -d "$OUT"/test/rep/linux/[0-9][0-9] 2>/dev/null | wc -l); [ "$n" -eq $((LAST-FIRST+1)) ] || die "expected $((LAST-FIRST+1)) repetitions, found $n"
	bad=0; for d in "$OUT"/test/rep/linux/[0-9][0-9]; do grep -q '^ssh exit=0' $d/run.txt && grep -q '^attack exit=0' $d/run.txt && grep -q '^multi exit=0' $d/run.txt && grep -q '^lost: ' $d/run.txt && ! grep -q Traceback $d/run.txt || { echo "repetition $(basename $d): a scene did not run (see $d/run.txt)"; bad=1; }; done > "$OUT/linux-check.txt" 2>&1
	[ $bad = 0 ] || { cat "$OUT/linux-check.txt"; die "the Linux stage is not marked finished; the records are kept"; }
	finish linux
}

# ---------------------------------------------------------------- analysis
run_to(){ # output file, then the command (run in OUTDIR/test/rep); the command is stored in the file
	o=$OUT/$1; shift
	{ echo "# command (in test/rep of the output directory): $*"; echo "# made: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; ( cd "$OUT/test/rep" && "$@" ); } > "$o" 2>&1
}
stage_analysis_freebsd(){
	need freebsd; same_scripts; begin analysis-freebsd
	run_to results-freebsd.txt python3 agg.py freebsd
	run_to results-marks-freebsd.txt python3 marks.py freebsd
	run_to results-extra-freebsd.txt python3 extra.py freebsd
	run_to results-extra2-freebsd.txt python3 extra2.py freebsd
	run_to results-peer-in-audit-freebsd.txt python3 peer-in-audit.py freebsd
	run_to results-gaps-freebsd.txt python3 "$HERE/gaps.py" freebsd .
	finish analysis-freebsd
}
stage_analysis_linux(){
	need linux; same_scripts; begin analysis-linux
	L=$(cd "$OUT/test/rep" && ls -d linux/[0-9][0-9])
	run_to results-linux.txt python3 agg.py linux
	run_to results-marks-linux.txt python3 marks.py linux
	run_to results-extra-linux.txt python3 extra.py linux
	run_to results-extra2-linux.txt python3 extra2.py linux
	run_to results-peer-in-audit-linux.txt python3 peer-in-audit.py linux
	run_to results-linux-tree.txt sh -c 'for d in linux/[0-9][0-9]; do printf "%s " $d; python3 tree.py $d; done'
	run_to results-linux-tree-ssh.txt sh -c 'for d in linux/[0-9][0-9]; do printf "%s " $d; python3 ../lxc/tree-ssh.py $d; done'
	run_to results-linux-tree-ssh-root.txt python3 tree-ssh-root.py $L
	run_to results-linux-match-ssh-tree.txt python3 match-ssh-tree.py $L
	run_to results-unlabelled.txt python3 unlabelled.py $L
	run_to results-gaps-linux.txt python3 "$HERE/gaps.py" linux .
	finish analysis-linux
}
stage_summary(){
	if [ -e "$OUT/summary.txt" ]; then say "summary.txt exists and is not written again; printing only"; python3 "$HERE/summary.py" "$OUT"
	else { echo "# command: python3 $HERE/summary.py $OUT"; echo "# made: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; python3 "$HERE/summary.py" "$OUT"; } > "$OUT/summary.txt" 2>&1; cat "$OUT/summary.txt"; fi
}

case "$STAGE" in
env) stage_env;; prepare-freebsd) stage_prepare_freebsd;; freebsd) stage_freebsd;; conceal) stage_conceal;; linux) stage_linux;;
analysis-freebsd) stage_analysis_freebsd;; analysis-linux) stage_analysis_linux;; summary) stage_summary;;
all) stage_env && stage_freebsd && stage_conceal && stage_linux && stage_analysis_freebsd && stage_analysis_linux && stage_summary;;
*) die "unknown stage $STAGE";;
esac

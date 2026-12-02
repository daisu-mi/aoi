#!/bin/sh
# OFFICIAL COPY of ../rep/freebsd-run.sh, made 2026-12-01 for run-all-aoi.sh.
# Differences from the original (diff -u ../rep/freebsd-run.sh freebsd-run-official.sh):
#   1. this header;
#   2. the function snap, and one call of it in each part (a, b, c), placed
#      after the part is set up and before the scene's interval starts.  It
#      reads, on the FreeBSD host and outside the jail, the settings in force
#      at that moment and stores them in NN/{a,b,c}/state.txt.  It changes
#      nothing and runs no process inside the jail.
#   3. a host route on the prober.  Since 24 November 2026 the prober has a
#      link to a second Linux machine with the network 10.99.0.20/30, which is
#      more specific than the 10.99.0.16/29 of the jail's link, so a
#      connection to the jail (10.99.0.20) left through the wrong interface
#      ("No route to host"; seen on 1 December 2026).  If, after the client
#      addresses are added, the route to the jail is not through aodtap0, the
#      script adds "10.99.0.20/32 dev aodtap0 src 10.99.0.17" and deletes it
#      at the end.  The client of the login and service scenes is 10.99.0.17
#      and the jail 10.99.0.20, as before; 10.99.0.20 is the network address
#      of the other link and belongs to no machine there.  The route line is
#      stored in freebsd/route.txt.
# Everything else (commands, order, waits, classes, policies, addresses) is
# the original's.  run-all-aoi.sh copies this file into OUTDIR/test/rep/ and
# runs it there, so the records go to OUTDIR/test/rep/freebsd/NN.
# Repeat the FreeBSD scenes.  usage: freebsd-run-official.sh first last
# Runs on the prober; results go to freebsd/NN/{a,b,c}.  Paths, keys and
# addresses are those of our test setup (a closed link, 10.99.0.0/24).
#   a: module + audit + DTrace; a login over ssh, then the vulnerable service
#   b: audit + DTrace, jail created with allow.setaudit; a login over ssh
#   c: module + audit with accept and fork; three clients at once
cd "$(dirname "$0")"; V=${VMDIR:?set VMDIR to the directory that holds the ssh helper scripts and the key}; S=$V/ssh-target.sh; J=10.99.0.20; L='. /root/honey/freebsd-lib.sh'
O="-i $V/id_vm -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
nap(){ python3 -c "import time;time.sleep($1)"; }
now(){ $S 'date +%s'; }
login(){ (nap 4; for c in 'id' 'uname -sr' 'cat /etc/hosts > /tmp/jail-mark' 'cat /nonexistent-file' '/etc/hosts' 'sleep 30 & kill $!' 'env SECRET=xyz /bin/echo hello' 'passwd foo'; do echo "$c"; nap 1; done; echo 'foobar!'; nap 1; echo 'foobar!'; nap 1; echo exit) | ssh $O -tt root@$J > $1 2>&1; echo "ssh exit=$?"; }
get(){ scp -q $O -P 2222 root@127.0.0.1:$1 $2; }
snap(){ { echo "# read by: $S (settings in force before the interval of part $1 starts)"; $S 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ; echo "== /etc/security/audit_control"; cat /etc/security/audit_control; echo "== auditd"; service auditd onestatus; echo "== kldstat (honey, aod, dtraceall)"; kldstat | grep -e honey -e aod -e dtraceall; echo "== sysctl security.mac.honey"; sysctl security.mac.honey 2>&1; echo "== kenv security.mac.honey.*"; kenv | grep security.mac.honey; echo "== jls -n"; jls -n; echo "== tracers"; pgrep -lf dtrace; echo "== net.inet.tcp.emu_kind on the host (read only)"; sysctl -n net.inet.tcp.emu_kind'; } > $2 2>&1; }
scp -q $O -P 2222 freebsd-lib.sh ../vuln/vuln.sh ../compare/honey.d root@127.0.0.1:/root/honey/
for a in 17 18 19; do sudo -n ip addr add 10.99.0.$a/29 dev aodtap0 2>/dev/null; done
R=; ip route get $J | grep -q 'dev aodtap0 src 10.99.0.17' || { sudo -n ip route add $J/32 dev aodtap0 src 10.99.0.17 && R=1; }
mkdir -p freebsd; { echo "host route added by this script: ${R:-no}"; ip route get $J; ip addr show aodtap0; } > freebsd/route.txt 2>&1
for i in $(seq $1 $2); do
	d=freebsd/$(printf %02d $i); mkdir -p $d/a $d/b $d/c
	{
	# --- a
	$S "$L; audit_on lo,aa,ex,fr,fw,fc,fd,pc cnt,argv,arge; honey_on; net_up; jail_up ''"
	$S "$L; sshd_up; inetd_up; dtrace_up; pgrep -l dtrace | head -1"
	snap a $d/a/state.txt
	T0=$(now); login $d/a/session.txt; nap 2; T1=$(now); echo "$T0 $T1" > $d/a/interval-ssh.txt
	$S "$L; dtrace_down"
	T2=$(now); python3 ../vuln/attack.py $J 1524 > $d/a/session2.txt 2>&1; echo "attack exit=$?"; nap 2; T3=$(now); echo "$T2 $T3" > $d/a/interval-vuln.txt
	$S "$L; audit_get /tmp/audit.log; cp /var/log/honey.log /tmp/honey.log; echo dropped=\$(sysctl -n security.mac.honey.dropped)"
	get /tmp/audit.log $d/a/; get /tmp/honey.log $d/a/; get /tmp/dtrace.log $d/a/; get /tmp/dtrace.err.kept $d/a/dtrace.err
	$S "$L; jail_down; honey_off; audit_off"
	# --- b
	$S "$L; audit_on lo,aa,ex,fr,fw,fc,fd,pc cnt,argv,arge; jail_up allow.setaudit"
	$S "$L; sshd_up; dtrace_up"
	snap b $d/b/state.txt
	T0=$(now); login $d/b/session.txt; nap 2; T1=$(now); echo "$T0 $T1" > $d/b/interval.txt
	$S "$L; dtrace_down; audit_get /tmp/audit.log"
	get /tmp/audit.log $d/b/; get /tmp/dtrace.log $d/b/; get /tmp/dtrace.err.kept $d/b/dtrace.err
	$S "$L; jail_down; audit_off"
	# --- c
	$S "$L; audit_on lo,aa,ex,pc,nt cnt,argv; honey_on; jail_up ''"
	$S "$L; inetd_up"
	snap c $d/c/state.txt
	T0=$(now); python3 ../vuln/multi.py $J 1524 10.99.0.17 10.99.0.18 10.99.0.19; echo "multi exit=$?"; nap 2; T1=$(now); echo "$T0 $T1" > $d/c/interval.txt
	$S "$L; audit_get /tmp/audit.log; cp /var/log/honey.log /tmp/honey.log; echo dropped=\$(sysctl -n security.mac.honey.dropped)"
	get /tmp/audit.log $d/c/; get /tmp/honey.log $d/c/
	$S "$L; jail_down; honey_off; audit_off; net_down"
	} > $d/run.txt 2>&1
	echo "$d: $(grep -h 'exit=\|dropped=\|tracers' $d/run.txt | tr '\n' ' ')"
done
[ -n "$R" ] && sudo -n ip route del $J/32 dev aodtap0
for a in 17 18 19; do sudo -n ip addr del 10.99.0.$a/29 dev aodtap0; done

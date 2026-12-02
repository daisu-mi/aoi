#!/bin/sh
# What root inside the Linux container can reach, once (../conceal/part3-lxc.sh).
#
# usage: run-conceal-lxc.sh OUTDIR
#
# Writes into OUTDIR/test/conceal/: part3-lxc.txt (the transcript), the two
# scripts and the tracing script as they were run, the exit status, and the
# state of the test machine before and after.  Refuses to run twice into the
# same OUTDIR.
#
# Machine: the second Linux test machine through $VMDIR/ssh-linux2.sh
# (127.0.0.1:2224).  The first Linux machine (2223) is not contacted.
# The check needs the fingerprinting module of AoD (aod_linux).  If it is not
# loaded, this script loads $KO and unloads it again at the end; if it is
# loaded already, its setting on the host must be 0 and it is left loaded.
# part3-lxc.sh itself starts and stops auditd, lxcfs, lxc-net, the container
# hp and the tracer, and sets and clears the personality of the container.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); T=$(cd "$HERE/.." && pwd)
VMDIR=${VMDIR:?set VMDIR to the directory that holds the ssh helper scripts and the key}; SL=$VMDIR/ssh-linux2.sh; LPORT=2224
KO=${KO:-/home/ubuntu/aod-parity/linux/aod_linux.ko}
O="-i $VMDIR/id_vm -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
die(){ echo "run-conceal-lxc: $*" >&2; exit 1; }
[ $# -eq 1 ] || { sed -n '2,10p' "$0"; exit 2; }
mkdir -p "$1/test/conceal" || exit 1
C=$(cd "$1/test/conceal" && pwd)
[ -e "$C/part3-lxc.txt" ] && die "$C/part3-lxc.txt exists; use a new OUTDIR"

# refuse when the machine is not as the procedure expects
x=$($SL 'r=0; s=$(sudo lxc-info -n hp -sH 2>&1); [ "$s" = STOPPED ] || { echo "container hp is not stopped ($s)"; r=1; }
pgrep bpftrace >/dev/null && { echo "bpftrace is running"; r=1; }
for u in auditd lxc-net; do [ "$(systemctl is-active $u)" = active ] && { echo "$u is already running"; r=1; }; done
[ "$(who | wc -l)" -gt 0 ] && { echo "somebody is logged in:"; who; r=1; }
n=$(ps -eo args | grep -c "^sshd-session: ubuntu@"); [ "$n" -le 1 ] || { echo "another session of the user ubuntu is open ($n sessions):"; ps -eo pid,lstart,args | grep "sshd-session: ubuntu@" | grep -v grep; r=1; }
if lsmod | grep -q "^aod_linux "; then k=$(sysctl -n net.ipv4.tcp_emu_kind); [ "$k" = 0 ] || { echo "the AoD module is loaded and its setting is $k, not 0"; r=1; }; fi
exit $r') || die "the Linux test machine is not ready: $x"

state(){ $SL 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ; echo "== uname -r"; uname -r; echo "== AoD module"; lsmod | grep "^aod_linux " || echo "aod_linux is not loaded"; cat /sys/module/aod_linux/srcversion 2>/dev/null; sysctl net.ipv4.tcp_emu_kind 2>&1; echo "== services"; for u in auditd lxcfs lxc-net lxc; do echo "$u: $(systemctl is-enabled $u 2>&1), $(systemctl is-active $u 2>&1)"; done; echo "== containers"; sudo lxc-ls -f; echo "== auditctl -l"; sudo auditctl -l; echo "== tracer"; pgrep -a bpftrace; echo "== sessions"; who; ps -eo pid,lstart,args | grep "sshd-session: ubuntu@" | grep -v grep; echo "== /tmp/conceal"; ls -l --time-style=full-iso /tmp/conceal 2>&1'; }

{ echo "command: $0 $*"; echo "started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "user@host: $(id -un)@$(hostname)"; } > "$C/part3-lxc.started.txt"
cp -p "$T/conceal/part3-lxc.sh" "$T/conceal/part3-lxc-inside.py" "$T/lxc/honey.bt" "$C/" || die "cannot copy the scripts"

LOADED=$($SL 'lsmod | grep -q "^aod_linux " && echo yes || echo no')
if [ "$LOADED" = no ]; then
	$SL "sudo insmod $KO" || die "cannot load $KO on the test machine"
	echo "the AoD module was not loaded; loaded $KO (srcversion $($SL 'cat /sys/module/aod_linux/srcversion')); it is unloaded at the end" >> "$C/part3-lxc.started.txt"
else
	echo "the AoD module was loaded already (srcversion $($SL 'cat /sys/module/aod_linux/srcversion')); it is left loaded" >> "$C/part3-lxc.started.txt"
fi
$SL 'rm -rf /tmp/conceal; mkdir /tmp/conceal' && scp -q $O -P $LPORT "$T/conceal/part3-lxc.sh" "$T/conceal/part3-lxc-inside.py" "$T/lxc/honey.bt" ubuntu@127.0.0.1:/tmp/conceal/ || die "scp failed"
state > "$C/part3-lxc.state-before.txt" 2>&1
timeout 600 $SL 'sh /tmp/conceal/part3-lxc.sh' > "$C/part3-lxc.txt" 2>&1 < /dev/null; echo "exit status of part3-lxc.sh: $?" > "$C/part3-lxc.exit.txt"
[ "$LOADED" = no ] && $SL 'sudo rmmod aod_linux' >> "$C/part3-lxc.exit.txt" 2>&1
$SL 'rm -rf /tmp/conceal; sudo rm -f /root/honey-conceal.log /root/honey-conceal.err'
state > "$C/part3-lxc.state-after.txt" 2>&1
echo "finished: $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$C/part3-lxc.started.txt"
cat "$C/part3-lxc.exit.txt"; echo "$(wc -l < "$C/part3-lxc.txt") lines in $C/part3-lxc.txt"

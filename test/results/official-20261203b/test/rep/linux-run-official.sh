#!/bin/sh
# OFFICIAL COPY of ../rep/linux-run.sh, made 2026-12-01 for run-all-aoi.sh.
# Differences from the original (diff -u ../rep/linux-run.sh linux-run-official.sh):
#   1. this header;
#   2. the address of the container is the third argument (the original has
#      10.0.3.229 written in; the container takes its address by DHCP, so
#      run-all-aoi.sh reads it after starting the container and passes it);
#   3. the function snap, called before and after each repetition.  It reads,
#      on the Linux test machine, the settings at that moment (audit status
#      and rules, containers, addresses of
#      the bridge) into NN/state-before.txt and NN/state-after.txt.  It
#      changes nothing.  linux-one.sh empties the audit log at the start of
#      each part, so the reading before a repetition leaves nothing in the
#      records, and the reading after it comes after the log was copied.
#   4. the machine is the second Linux test machine (decision of the author,
#      1 December 2026): the helper is ssh-linux2.sh and the port 2224 where
#      the original has ssh-linux.sh and 2223; the reading of the settings
#      also takes the state of the AoD module (loaded or not, its setting).
# Everything else is the original's.  The scenes themselves are run by the
# unchanged ../rep/linux-one.sh, copied to /tmp of the test machine.
# Repeat the Linux scenes.  usage: linux-run-official.sh first last container-address
# Runs on the prober; results go to linux/NN/.  Paths and keys are those of our test setup.
cd "$(dirname "$0")"; V=${VMDIR:?set VMDIR to the directory that holds the ssh helper scripts and the key}; C=${3:?give the address of the container}
O="-i $V/id_vm -P 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
snap(){ { echo "# read by: $V/ssh-linux2.sh ($1 repetition; container address passed: $C)"; $V/ssh-linux2.sh 'echo "== date"; date -u +%Y-%m-%dT%H:%M:%SZ; echo "== auditctl -s"; sudo auditctl -s; echo "== auditctl -l"; sudo auditctl -l; echo "== lxc-ls -f"; sudo lxc-ls -f; echo "== lxc-info -n hp"; sudo lxc-info -n hp; echo "== addresses of lxcbr0"; ip -br addr show lxcbr0; echo "== AoD module (must be absent or set to 0)"; lsmod | grep "^aod_linux " || echo "aod_linux is not loaded"; sysctl net.ipv4.tcp_emu_kind 2>&1; echo "== nf_conntrack lines of lsmod"; lsmod | grep -c nf_conntrack; echo "== bpftrace processes"; pgrep -a bpftrace; echo "== service on port 1524 (processes of the container named socat)"; pgrep -a socat'; } > $2 2>&1; }
for i in $(seq $1 $2); do
	d=linux/$(printf %02d $i); mkdir -p $d
	snap before $d/state-before.txt
	timeout 500 $V/ssh-linux2.sh "sh /tmp/linux-one.sh $C" 2>&1 | grep -v "WARNING\|delete(\|~~" > $d/run.txt
	scp -q $O "ubuntu@127.0.0.1:/tmp/rep/*" $d/
	snap after $d/state-after.txt
	( cd $d && python3 ../../../lxc/match.py > match.txt 2>&1; python3 ../../../lxc/summary.py > summary.txt 2>&1
	  python3 ../../../lxc/join.py audit-join.log 10.0.3.1 10.0.3.2 10.0.3.3 > join.txt 2>&1
	  python3 ../../../lxc/tally-marks.py m.log 10.0.3.1 10.0.3.2 10.0.3.3 > marks.txt 2>&1 )
	echo "$d: $(tr '\n' ' ' < $d/run.txt)"
done

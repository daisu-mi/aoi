#!/bin/sh
# Prepares the second Linux test machine (linux2, 127.0.0.1:2224) for the
# Linux scenes of AoI.  Run once on the prober; every command is printed
# before its output.      usage: setup-linux2.sh > setup.txt 2>&1
#
# It repeats what was done on the first Linux machine on 22 November 2026,
# as that machine's system journal (sudo lines) and its files show:
#   apt-get install lxc auditd; the subordinate ids of root; /root/unpriv.conf;
#   lxc-create -n hp -f /root/unpriv.conf -t download -- -d ubuntu -r noble -a amd64;
#   inside hp: openssh-server and socat, the user foo, root's authorized key
#   (the key ~/.ssh/id_hp of the machine's user), /root/vuln.sh.
# Not repeated: "mkdir -p /root/lxc-conf" (the directory was never used).
# New here, because this machine is also the machine of the Linux module of
# AoD, whose overhead measurement must see a machine without connection
# tracking and without auditing: nothing of this starts at boot.  lxc-net
# (the bridge and its NAT rules, which load nf_conntrack), lxc (autostart of
# containers), lxcfs and auditd are disabled and stopped at the end; the
# stage "linux" of run-all-aoi.sh starts and stops them itself.
# The service of the container (socat on port 1524) is not started here; the
# stage starts it in each run, as on 23 November.
V=${VMDIR:?set VMDIR to the directory that holds the ssh helper scripts and the key}; S=$V/ssh-linux2.sh
T=$(cd "$(dirname "$0")/.." && pwd)
KO="-i $V/id_vm -P 2224 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o IdentityAgent=none -o IdentitiesOnly=yes"
r(){ echo; echo "# $*"; $S "$*" 2>&1 < /dev/null; echo "[exit $?]"; }

echo "== setup-linux2.sh, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo; echo "== before"
r 'date -u; uname -a; . /etc/os-release; echo $PRETTY_NAME; nproc; free -m | sed -n 2p; df -h / | tail -1'
r 'dpkg -l lxc auditd bpftrace 2>&1 | grep "^ii"; bpftrace --version'
r 'lsmod | grep -c nf_conntrack; lsmod | grep aod; sysctl net.ipv4.tcp_emu_kind'
r 'cat /etc/subuid /etc/subgid'

echo; echo "== packages"
r 'sudo apt-get update -qq'
r 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq lxc auditd'
r 'dpkg -l lxc lxc-utils liblxc-common lxcfs auditd dnsmasq-base uidmap bpftrace 2>&1 | grep "^ii"; lxc-start --version'
r 'sudo grep -A40 "Commandline: apt-get install -y -qq lxc auditd" /var/log/apt/history.log | grep -e Commandline -e "^Install" | tail -2'

echo; echo "== subordinate ids of root, and the configuration for the container"
r 'grep -q "^root:100000:65536" /etc/subuid || echo "root:100000:65536" | sudo tee -a /etc/subuid /etc/subgid; cat /etc/subuid /etc/subgid'
r 'printf "lxc.include = /etc/lxc/default.conf\nlxc.idmap = u 0 100000 65536\nlxc.idmap = g 0 100000 65536\n" | sudo tee /root/unpriv.conf'
r 'cat /etc/lxc/default.conf; grep -v "^#" /etc/default/lxc-net | grep .'

echo; echo "== the container"
r 'sudo systemctl start lxc-net; ip -br addr show lxcbr0'
r 'sudo lxc-ls -f | grep -q "^hp " && echo "hp exists already" || sudo lxc-create -n hp -f /root/unpriv.conf -t download -- -d ubuntu -r noble -a amd64'
r 'sudo cat /var/lib/lxc/hp/config'
r 'sudo lxc-start -n hp; i=0; while [ $i -lt 60 ] && [ -z "$(sudo lxc-info -n hp -iH | grep "^10\.")" ]; do sleep 1; i=$((i+1)); done; sudo lxc-ls -f'
r "sudo lxc-attach -n hp -- sh -c 'export DEBIAN_FRONTEND=noninteractive; apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq openssh-server socat >/dev/null 2>&1; echo apt=\$?; useradd -m foo 2>/dev/null; mkdir -p /root/.ssh; chmod 700 /root/.ssh'"
r '[ -f ~/.ssh/id_hp ] || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_hp; ls -l ~/.ssh/id_hp ~/.ssh/id_hp.pub'
r "cat ~/.ssh/id_hp.pub | sudo lxc-attach -n hp -- sh -c 'cat > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys; systemctl is-active ssh'"
echo; echo "# scp $T/lxc/vuln.sh to /tmp/vuln.sh of the machine"; scp -q $KO "$T/lxc/vuln.sh" ubuntu@127.0.0.1:/tmp/vuln.sh; echo "[exit $?]"
r "cat /tmp/vuln.sh | sudo lxc-attach -n hp -- sh -c 'cat > /root/vuln.sh'; rm -f /tmp/vuln.sh"
r "sudo lxc-attach -n hp -- sh -c 'ls -l /root/vuln.sh; which socat; id foo; ss -ltn | grep -c :22; cat /etc/os-release | grep PRETTY; dpkg -l openssh-server socat systemd | grep ^ii'"
r 'ssh -i ~/.ssh/id_hp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR root@$(sudo lxc-info -n hp -iH | grep "^10\." | head -1) "id; hostname"'
r 'sudo lxc-stop -n hp; sudo lxc-ls -f'

echo; echo "== nothing of this starts at boot; stop it now"
r 'systemctl list-unit-files 2>/dev/null | grep -e "^lxc" -e "^audit" -e dnsmasq'
r 'sudo systemctl disable lxc-net.service lxc.service lxcfs.service auditd.service 2>&1; sudo systemctl stop lxc.service lxc-net.service lxcfs.service 2>&1; sudo auditctl --signal stop 2>&1 || sudo service auditd stop 2>&1; sleep 2'
r 'for u in lxc-net lxc lxcfs auditd; do echo "$u: enabled at boot: $(systemctl is-enabled $u 2>&1), now: $(systemctl is-active $u 2>&1)"; done; grep -i "lxc.start.auto" /var/lib/lxc/hp/config || echo "hp has no autostart line"'

echo; echo "== after"
r 'ip -br addr; lsmod | grep -c nf_conntrack; sudo auditctl -s 2>&1 | head -3; sudo lxc-ls -f; df -h / | tail -1; lsmod | grep aod; sysctl net.ipv4.tcp_emu_kind; ls -l ~/aod-parity/linux/aod_linux.c ~/aod-parity/linux/aod.h ~/aod-parity/linux/aod_linux.ko'
echo; echo "== finished $(date -u +%Y-%m-%dT%H:%M:%SZ)"

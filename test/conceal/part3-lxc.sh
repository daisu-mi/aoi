#!/bin/sh
# What root inside a Linux container can see and do.  The counterpart of
# part2-jail.sh.  The container is the unprivileged LXC container "hp".  On
# the host the recorder (bpftrace with honey.bt) runs and writes to a file of
# the host, audit records executions, opens and signals, and the
# fingerprinting module (aod_linux) is loaded with the Windows personality set
# on the container.
# Runs on the Linux test machine as a user with sudo.  It expects honey.bt
# and part3-lxc-inside.py beside it.
D=$(dirname "$0"); LOG=/root/honey-conceal.log; ERR=/root/honey-conceal.err
r(){ echo; echo "# $*"; sudo sh -c "$*" 2>&1; echo "[exit $?]"; }
c(){ echo; echo "container# $*"; sudo lxc-attach -n hp -- sh -c "$*" 2>&1; echo "[exit $?]"; }

sudo systemctl start auditd lxcfs lxc-net
sudo lxc-start -n hp; sleep 5
sudo service auditd rotate >/dev/null 2>&1; sudo sh -c "rm -f /var/log/audit/audit.log.*; : > /var/log/audit/audit.log"
sudo auditctl -D >/dev/null
sudo auditctl -a always,exit -F arch=b64 -S execve -S openat -S kill -k honey
sudo rm -f $LOG $ERR
sudo sh -c "BPFTRACE_PERF_RB_PAGES=4096 timeout -s INT 300 bpftrace $D/honey.bt -o $LOG 2>$ERR" &
until sudo grep -q "Attached\|ERROR" $ERR 2>/dev/null; do sleep 0.5; done; sleep 1
BT=$(pgrep -x bpftrace | head -1)
CP=$(sudo lxc-info -n hp -p -H)
sudo nsenter -t $CP -n sysctl -q -w net.ipv4.tcp_emu_kind=8
DISK=$(lsblk -d -n -o NAME,TYPE | awk '$2=="disk" && $1!~/^fd/ {print $1; exit}')

echo "== setup (host)"
r "lxc-ls -f"; r "lsmod | grep '^aod_linux '"; r "pgrep -a bpftrace"; r "auditctl -l"
r "nsenter -t $CP -n sysctl net.ipv4.tcp_emu_kind"; r "sysctl net.ipv4.tcp_emu_kind"
r "ls -l $LOG /var/log/audit/audit.log"; r "lsblk -d -n -o NAME,TYPE"

echo; echo "== inside the container, as root"
c "id -u; cat /proc/self/uid_map; systemd-detect-virt -c"
c "ls /dev | wc -l; ls /dev | tr '\n' ' '"
c "ls -l /dev/$DISK /dev/mem /dev/kmem"
c "mknod /tmp/fake c 1 1"
c "mknod /tmp/fakedisk b 253 0"
c "mount -t devtmpfs devtmpfs /mnt"
c "ls -l $LOG /var/log/audit/audit.log"
c "ps ax | grep -c '[b]pftrace'; ps ax | wc -l"
c "kill -INT $BT"
c "dmesg | tail -3"
c "lsmod | grep '^aod_linux '"
c "rmmod aod_linux"
echo; echo "container# python3 - < part3-lxc-inside.py"; sudo lxc-attach -n hp -- python3 - < $D/part3-lxc-inside.py 2>&1; echo "[exit $?]"
c "ls -la /sys/kernel/tracing | head -5; cat /sys/kernel/tracing/kprobe_events; ls /sys/kernel/debug"
c "sysctl net.ipv4.tcp_emu_kind"
c "sysctl -w net.ipv4.tcp_emu_kind=0"
c "lsblk -d -n -o NAME,TYPE; cat /proc/partitions"

echo; echo "== after the attempts (host)"
r "lsmod | grep '^aod_linux '"; r "pgrep -a bpftrace"; r "auditctl -s | grep enabled; auditctl -l"
r "nsenter -t $CP -n sysctl -n net.ipv4.tcp_emu_kind"
sleep 2; sudo pkill -INT bpftrace; wait
r "grep -c rmmod $LOG"
r "cat /var/log/audit/audit.log* | grep -c 'a0=\"rmmod\" a1=\"aod_linux\"'"
r "grep -v '^$' $ERR | head -5"

sudo nsenter -t $CP -n sysctl -q -w net.ipv4.tcp_emu_kind=0
sudo auditctl -D >/dev/null
sudo lxc-attach -n hp -- rm -f /tmp/fake /tmp/fakedisk
sudo lxc-stop -n hp
sudo systemctl stop lxc-net lxcfs auditd 2>/dev/null
r "lxc-ls -f; pgrep -c bpftrace; auditctl -l; sysctl -n net.ipv4.tcp_emu_kind"

#!/usr/bin/env python3
# Run as root inside the container.  The container has no auditctl and no
# bpftool, so the same requests are made to the kernel directly:
#   audit: read the status, switch auditing off, delete all rules
#          (the netlink messages that "auditctl -s", "-e 0" and "-D" send)
#   module: load a module (an empty image; "insmod")
#   bpf:   ask for the first loaded BPF program ("bpftool prog list")
# Each line prints the request and what the kernel answered.
import ctypes, errno, os, socket, struct

def answer(e):
    return "refused: %s (%s)" % (errno.errorcode.get(e, e), os.strerror(e))

def audit(name, mtype, payload=b""):
    NLM_F_REQUEST, NLM_F_ACK = 1, 4
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)  # NETLINK_AUDIT
        s.settimeout(3)
        s.bind((0, 0))
        s.send(struct.pack("=IHHII", 16 + len(payload), mtype,
                           NLM_F_REQUEST | NLM_F_ACK, 1, 0) + payload)
        d = s.recv(8192)
    except OSError as e:
        print("audit: %-22s %s" % (name, answer(e.errno)))
        return
    ln, typ, fl, seq, pid = struct.unpack("=IHHII", d[:16])
    if typ == 2:  # NLMSG_ERROR
        err = -struct.unpack("=i", d[16:20])[0]
        print("audit: %-22s %s" % (name, "accepted" if err == 0 else answer(err)))
    else:
        print("audit: %-22s answered with message type %d" % (name, typ))

audit("read the status", 1000)                                   # AUDIT_GET
# AUDIT_SET, mask AUDIT_STATUS_ENABLED, enabled = 0
audit("switch auditing off", 1001, struct.pack("=10I", 1, 0, 0, 0, 0, 0, 0, 0, 0, 0))
audit("list the rules", 1013)                                    # AUDIT_LIST_RULES
# AUDIT_DEL_RULE with an empty rule (exit list, always): refused or not found
audit("delete a rule", 1012, struct.pack("=3I", 4, 2, 0) + b"\0" * (4 * 64 * 4 + 4))

libc = ctypes.CDLL(None, use_errno=True)
r = libc.syscall(175, ctypes.c_char_p(b""), ctypes.c_ulong(0), ctypes.c_char_p(b""))  # init_module
print("module: load a module         %s" % ("accepted" if r == 0 else answer(ctypes.get_errno())))
attr = ctypes.create_string_buffer(120)
r = libc.syscall(321, 11, attr, 120)                             # bpf(BPF_PROG_GET_NEXT_ID)
if r == 0:
    print("bpf:   first program id     %d" % struct.unpack("=II", attr.raw[:8])[1])
else:
    print("bpf:   list the programs      %s" % answer(ctypes.get_errno()))

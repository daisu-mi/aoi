#!/usr/bin/env python3
"""Login scene on Linux, the ten stored runs: the lines of the tracer that
carry no address, and the executions among them.
Read-only: reads bt1.log, audit.log, t1a and t1b of each run and changes
nothing.  Written after the runs, on 2026-11-29, in answer to a referee; it
is an analysis of the stored records, not part of the harness.

../lxc/match.py and the comparison table of the report use the lines to which
the tracer gave a nonzero address.  This script counts the rest.

Which processes are the container's:
  tracer   every line of bt1.log.  ../lxc/honey.bt prints a line only for a
           process whose PID namespace for future children is not the host's, so the file holds
           container processes only; no further filter is applied.
  auditd   an event of the interval (t1a <= t <= t1b, as in ../lxc/match.py)
           whose SYSCALL record has a user identifier in the range the
           container's configuration maps (100000 to 165535; see README.md,
           "A container of the kind used").

For each run it prints one JSON line:
  tracer_lines           well-formed lines of bt1.log (seven fields, the first
                         a number), the count agg.py calls ssh.tracer_lines
  labelled, unlabelled   lines with a nonzero address, and lines without
  unlabelled_before_first_labelled, unlabelled_after_first_labelled
                         position of the lines without an address in the file
  exec_labelled          executions on lines with an address (the count of
                         the comparison table)
  exec_unlabelled        executions on lines without an address
  exec_unlabelled_processes   how many processes made them
  exec_unlabelled_by_name     the executable (first argument string) of each,
                         with counts
  exec_unlabelled_list   each such execution in file order: process, argument
                         text (cut at 60 characters), and from the audit log
                         the parent identifier of the matching execve event
                         (same process, same argument text), the executable
                         in the parent's last audit record at or before that
                         event (null if the parent has no such record), and
                         whether the tracer gave any line of the parent an
                         address
  audit_exec_container   successful execve events of container processes in
                         the interval
  audit_exec_matching_labelled     how many of them match an execution on a
                         line with an address, by the key of ../lxc/match.py
                         (process, argument text; each record used once)
  audit_exec_matching_unlabelled   how many match an execution on a line
                         without an address, by the same key
  audit_exec_matching_neither      the rest
Opens of the lines without an address are not compared.
usage: unlabelled.py DIR [DIR ...]      (DIR is linux/NN)"""
import re, sys, json, collections

def dec(v): return v.strip('"') if v.startswith('"') else (bytes.fromhex(v).decode(errors='replace') if re.fullmatch(r'[0-9A-F]+', v) and len(v) % 2 == 0 else v)

def run(d):
    ta, tb = (float(open('%s/%s' % (d, f)).read()) for f in ('t1a', 't1b'))
    # the tracer
    lines = lab = before = 0; seen_lab = False; labpids = set()
    XL = collections.Counter(); XU = collections.Counter(); order = []
    for l in open(d + '/bt1.log', errors='replace'):
        f = l.rstrip('\n').split(',', 6)
        if len(f) != 7 or not f[0].isdigit(): continue
        lines += 1
        L = not f[1].startswith('0.0.0.0'); pid = int(f[3])
        if L: lab += 1; seen_lab = True; labpids.add(pid)
        elif not seen_lab: before += 1
        if f[2] == 'exec':
            key = (pid, f[6].replace('\\x00', ' ').strip())
            if L: XL[key] += 1
            else: XU[key] += 1; order.append(key)
    # the audit log: events of the whole file by process (for the parent's
    # executable), and the successful execve events of the interval
    ev = collections.defaultdict(dict)
    for l in open(d + '/audit.log', errors='replace'):
        m = re.match(r'type=(\w+) msg=audit\((\d+\.\d+):(\d+)\): (.*)', l)
        if m:
            e = ev[m.group(3)]; e['t'] = float(m.group(2)); e.setdefault(m.group(1), []).append(m.group(4))
    exe = collections.defaultdict(list); AX = collections.Counter(); ppid_of = {}
    for e in sorted((e for e in ev.values() if 'SYSCALL' in e), key=lambda e: e['t']):
        s = e['SYSCALL'][0]; g = lambda k: (re.search(r'\b%s=("[^"]*"|\S+)' % k, s) or [None, ''])[1].strip('"')
        pid = int(g('pid')); exe[pid].append((e['t'], g('exe')))
        if not (ta <= e['t'] <= tb) or not (100000 <= int(g('uid')) <= 165535): continue
        if g('SYSCALL') == 'execve' and g('success') == 'yes':
            x = e.get('EXECVE', [''])[0]
            key = (pid, ' '.join(dec(m.group(1)) for m in re.finditer(r'\ba\d+=("[^"]*"|[0-9A-F]+)', x)))
            AX[key] += 1; ppid_of.setdefault(key, (int(g('ppid')), e['t']))
    n = lambda c: sum(c.values())
    lst = []
    for key in order:
        pp, t = ppid_of.get(key, (None, None))
        pe = [x for tt, x in exe.get(pp, []) if tt <= t] if pp is not None else []
        lst.append(dict(pid=key[0], args=key[1][:60], audit_ppid=pp, audit_parent_exe=pe[-1] if pe else None,
            parent_labelled=pp in labpids if pp is not None else None))
    mu = n(XU & AX); ml = n(XL & AX)
    return dict(tracer_lines=lines, labelled=lab, unlabelled=lines - lab,
        unlabelled_before_first_labelled=before, unlabelled_after_first_labelled=lines - lab - before,
        exec_labelled=n(XL), exec_unlabelled=n(XU), exec_unlabelled_processes=len(set(k[0] for k in XU)),
        exec_unlabelled_by_name=dict(collections.Counter(k[1].split(' ')[0] for k in order)),
        exec_unlabelled_list=lst, audit_exec_container=n(AX), audit_exec_matching_labelled=ml,
        audit_exec_matching_unlabelled=mu, audit_exec_matching_neither=n(AX) - ml - mu)

for d in sys.argv[1:]:
    print(d, json.dumps(run(d)))

#!/usr/bin/env python3
"""Counts that the paper states and no script of ../rep printed.  Written on
2026-12-01 with run-all-aoi.sh; it reads the records only.  The selections
are those of freebsd-rep.py (FreeBSD) and of ../lxc/match.py and summary.py
(Linux, selection by the tracer's labels); the code below repeats them.

usage: gaps.py freebsd|linux ROOT       (ROOT holds freebsd/NN or linux/NN)

freebsd, per run:
  login.audit_events      the audit records of the jail in the interval of
                          the login scene (a/audit.log), by event name
                          (shows whether any is a read, a write or terminal
                          traffic)
  repeat.audit_events     the same for the repeat without the module (b/)
  repeat.dtrace_lines     lines of the DTrace script in the interval of the
                          repeat without the module (b/dtrace.log), and
                          login.dtrace_lines the same with the module (a/)
linux, per run:
  login.labelled_processes   process identifiers on the tracer's lines with a
                          nonzero address (bt1.log)
  login.audit_events      audit events of the interval made by those
                          processes, by system call and outcome
  login.audit_failed      the unsuccessful ones that are not openat: system
                          call, exit value, executable
  service.*               the same for the service scene (bt2.log)"""
import re, sys, os, glob, json, calendar, time, collections
which, root = sys.argv[1], sys.argv[2]
HDR = re.compile(r'header,\d+,\d+,(.*?),\d+,(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) (\w+) +(\d+) (\d+):(\d+):(\d+) (\d+), \+ (\d+) msec,(.*)')
def fb_audit(fn, t0, t1):
    c = collections.Counter()
    for l in open(fn, errors='replace'):
        m = HDR.match(l)
        if not m or ',zone,j1' not in l: continue
        t = calendar.timegm((int(m.group(7)), time.strptime(m.group(2), '%b').tm_mon, int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6)))) + int(m.group(8)) / 1000
        if t0 <= t <= t1 + 1: c[m.group(1)] += 1
    return dict(sorted(c.items()))
def fb_dtrace(fn, t0, t1):
    n = 0
    for l in open(fn, errors='replace'):
        f = l.rstrip('\n').split(',', 5)
        if len(f) == 6 and f[0].isdigit() and t0 <= int(f[0]) / 1e6 <= t1 + 1: n += 1
    return n
def fb(d):
    t0, t1 = map(int, open(d + '/a/interval-ssh.txt').read().split()); u0, u1 = map(int, open(d + '/b/interval.txt').read().split())
    return {'login.audit_events': fb_audit(d + '/a/audit.log', t0, t1), 'login.dtrace_lines': fb_dtrace(d + '/a/dtrace.log', t0, t1),
            'repeat.audit_events': fb_audit(d + '/b/audit.log', u0, u1), 'repeat.dtrace_lines': fb_dtrace(d + '/b/dtrace.log', u0, u1)}
def lx(d):
    ta, tb, tc = (float(open('%s/%s' % (d, f)).read()) for f in ('t1a', 't1b', 't2b'))
    ev = collections.defaultdict(dict)
    for l in open(d + '/audit.log', errors='replace'):
        m = re.match(r'type=(\w+) msg=audit\((\d+\.\d+):(\d+)\): (.*)', l)
        if m:
            e = ev[m.group(3)]; e['t'] = float(m.group(2)); e.setdefault(m.group(1), []).append(m.group(4))
    out = {}
    for name, fn, t0, t1 in (('login', 'bt1.log', ta, tb), ('service', 'bt2.log', tb, tc)):
        pids = set()
        for l in open(d + '/' + fn, errors='replace'):
            f = l.rstrip('\n').split(',', 6)
            if len(f) < 7 or not f[0].isdigit() or f[1].startswith('0.0.0.0'): continue
            pids.add(int(f[3]))
        c = collections.Counter(); failed = []
        for e in ev.values():
            if not (t0 <= e['t'] <= t1) or 'SYSCALL' not in e: continue
            s = e['SYSCALL'][0]; g = lambda k: (re.search(r'\b%s=("[^"]*"|\S+)' % k, s) or [None, ''])[1].strip('"')
            if int(g('pid')) not in pids: continue
            c['%s %s' % (g('SYSCALL'), 'ok' if g('success') == 'yes' else 'failed')] += 1
            if g('success') != 'yes' and g('SYSCALL') != 'openat': failed.append([g('SYSCALL'), g('exit'), g('exe')])
        out[name + '.labelled_processes'] = len(pids); out[name + '.audit_events'] = dict(sorted(c.items())); out[name + '.audit_failed'] = failed
    return out
for d in sorted(glob.glob('%s/%s/[0-9][0-9]' % (root, which))):
    print(which + '/' + os.path.basename(d), json.dumps(fb(d) if which == 'freebsd' else lx(d), sort_keys=True))

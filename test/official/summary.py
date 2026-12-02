#!/usr/bin/env python3
"""The numbers of one official run, in the order of the paper's tables.

usage: summary.py OUTDIR      (OUTDIR as written by run-all-aoi.sh)

Measures nothing and matches nothing: it only reads the results-*.txt files
that the analysis stages wrote, the per-run summary.txt of the Linux scenes
(output of test/lxc/summary.py, written by the run script) and the two
transcripts of test/conceal, and prints the values.  A value that was the
same in all runs is printed once; otherwise the smallest and the largest,
then the value of every run.  After "| paper:" stands the value printed in
the manuscript of 1 December 2026, for comparison by eye; it is not used in
any way.  "n/a (file)" means the file of that stage is not there yet."""
import sys, os, re, json, glob

out = sys.argv[1]

def agg(name):
    """results-freebsd.txt / results-linux.txt -> {key: [value of each run]}"""
    d = {}; n = 0
    for l in open(os.path.join(out, name)):
        if l.startswith('#'): continue
        m = re.match(r'\w+: (\d+) repetitions', l)
        if m: n = int(m.group(1)); continue
        m = re.match(r'\s+(\S+)\s+(.*)', l.rstrip('\n'))
        if not m: continue
        k, v = m.groups()
        a = re.match(r'(.*) \(all runs\)$', v); b = re.search(r'(\[.*\])$', v)
        if a:
            x = a.group(1)
            try: x = json.loads(x)
            except ValueError: pass
            d[k] = [x] * n
        elif b: d[k] = json.loads(b.group(1))
    return d

def jl(name, prefix):
    """lines 'prefix/NN {json}' -> [(NN, dict)]"""
    R = []
    for l in open(os.path.join(out, name)):
        m = re.match(re.escape(prefix) + r'/(\d\d) (\{.*\})\s*$', l)
        if m: R.append((m.group(1), json.loads(m.group(2))))
    return R

def show(vals):
    vals = list(vals)
    if not vals: return 'no runs'
    if all(v == vals[0] for v in vals): return '%s (all %d runs)' % (vals[0], len(vals))
    try: return '%s to %s  %s' % (min(vals), max(vals), vals)
    except TypeError: return str(vals)

def row(label, vals, paper=None):
    try: s = show(vals() if callable(vals) else vals)
    except (OSError, IOError) as e: s = 'n/a (%s)' % os.path.basename(str(e.filename))
    except Exception as e: s = 'n/a (%s: %s)' % (type(e).__name__, e)
    print('  %-58s %s' % (label, s))      # the third argument (an earlier note of the expected value) is not printed

def head(t): print('\n' + t)

def get(d, path):
    for p in path.split('/'): d = d[p]
    return d
def col(rows, path): return [get(d, path) for _, d in rows]
def lazy(f): return f          # rows take callables so that a missing file only empties its own rows

# ------------------------------------------------------------------ FreeBSD
F = lambda: agg('results-freebsd.txt')
X = lambda: jl('results-extra-freebsd.txt', 'freebsd')
X2 = lambda: jl('results-extra2-freebsd.txt', 'freebsd')
P = lambda: jl('results-peer-in-audit-freebsd.txt', 'freebsd')
def one_kill(rows, path):          # extra2 prints a dictionary when there is exactly one signal 15 / one kill record
    return [1 if isinstance(get(d, path), dict) else len(get(d, path)) for _, d in rows]

print('Summary of %s' % os.path.abspath(out))
head('== Table "One scripted SSH session as recorded by each tool": Jail on FreeBSD 15.1 (module, audit, DTrace)')
row('Executions: module, audit, DTrace', lambda: list(zip(F()['ssh.exec.0'], F()['ssh.exec.1'], F()['ssh.exec.2'])), '12, 12, 12')
row('Failed executions: module, audit, matched', lambda: list(zip(F()['ssh.exec_failed.0'], F()['ssh.exec_failed.1'], F()['ssh.exec_failed_match'])), 'new record kind')
row('Opens, succeeded: module, audit, DTrace', lambda: list(zip(F()['ssh.open_ok.0'], F()['ssh.open_ok.1'], F()['ssh.open_ok.2'])), '198, 198, 198')
row('Opens, failed: module, audit, DTrace', lambda: [tuple(F()['ssh.open.%d' % i][r] - F()['ssh.open_ok.%d' % i][r] for i in range(3)) for r in range(len(F()['ssh.open.0']))], '61, 61, 61')
row('The scripted kill: module', lambda: one_kill(X2(), 'login/module'), 1)
row('The scripted kill: audit', lambda: one_kill(X2(), 'login/audit'), 1)
row('The scripted kill: DTrace', lambda: one_kill(X2(), 'login/dtrace'), 1)
row('Terminal input, lines: module', lambda: col(X(), 'ssh.module_terminal/tty-in'), 'yes')
row('Terminal input, records: DTrace, runs without the module', lambda: col(X(), 'ssh.dtrace_repeat/tty-in'), 'yes')
row('  (DTrace with the module: records; all in equal pairs)', lambda: list(zip(col(X(), 'ssh.dtrace_with_module/tty-in'), col(X(), 'ssh.dtrace_with_module/tty_in_all_in_equal_pairs'))), 'each character twice')
row('Password, times seen: module', lambda: col(X(), 'ssh.module_terminal/tty-in_lines_with_password'), 2)
row('Password, times seen: audit (records that contain it)', lambda: col(X(), 'ssh.audit_password_records/a'), 0)
row('Password, times seen: DTrace, runs without the module', lambda: col(X(), 'ssh.dtrace_repeat/password'), 2)
row('Terminal output, lines: module', lambda: col(X(), 'ssh.module_terminal/tty-out'), 'yes')
row('Terminal output, records: DTrace, runs without the module', lambda: col(X(), 'ssh.dtrace_repeat/tty-out'), 'yes')
row('Reads, writes of files, lines: module', lambda: list(zip(col(X(), 'ssh.module_terminal/read'), col(X(), 'ssh.module_terminal/write'))), 'yes')
row('Reads, writes of files, records: DTrace (with the module)', lambda: list(zip(col(X(), 'ssh.dtrace_with_module/read'), col(X(), 'ssh.dtrace_with_module/write'))), 'yes')
row('Selected lines: module', lambda: F()['ssh.module_lines'], '441-476')
row('Selected records: audit', lambda: F()['ssh.audit_records'], 500)
def dtrace_repeat_total():
    f = F(); R = []
    for i, (_, d) in enumerate(X()):
        e = d['ssh.dtrace_repeat']
        R.append(e['tty-in'] + e['tty-out'] + e['read'] + e['write'] + sum(e['signals'].values()) + f['setaudit.exec.0'][i] + f['setaudit.open.0'][i])
    return R
row('Selected lines: DTrace, runs without the module (sum of its events)', dtrace_repeat_total, '1,379-1,388')
G = lambda: jl('results-gaps-freebsd.txt', 'freebsd')
row('Selected lines: DTrace, runs without the module (counted)', lambda: col(G(), 'repeat.dtrace_lines'), '1,379-1,388')
def rw(rows, key):   # audit records of the selection whose event is a read, a write or terminal traffic (opens are named "open(2) - read" and are not such events)
    return [sum(v for k, v in d[key].items() if re.match(r'(p?read|p?write|p?readv|p?writev|ioctl)\(', k)) for _, d in rows]
row('audit: records that are a read, a write or terminal traffic', lambda: rw(G(), 'login.audit_events'), 'none')
row('audit: kinds of events among the selected records', lambda: [len(d['login.audit_events']) for _, d in G()])
row('With the client address as label: module', lambda: F()['ssh.module_labelled'], '386-421')
row('With the client address in the audit subject: audit', lambda: F()['ssh.audit_intruder'], 0)
row('Audit records with the client address in another field', lambda: col(P(), 'login/client_anywhere'), 10)
row('  where (field: records)', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'login/where')], 'SSH_CLIENT, SSH_CONNECTION')

head('== Text of "The same intrusion, three recorders": FreeBSD')
row('Executions matched: module-audit, module-DTrace', lambda: list(zip(F()['ssh.exec_match_audit'], F()['ssh.exec_match_dtrace'])), '12, 12')
row('Opens matched: module-audit, module-DTrace', lambda: list(zip(F()['ssh.open_match_audit'], F()['ssh.open_match_dtrace'])), '259, 259')
row('Opens in each stream: module, audit, DTrace', lambda: list(zip(F()['ssh.open.0'], F()['ssh.open.1'], F()['ssh.open.2'])), '259')
row('Without the module: executions DTrace, audit, matched', lambda: list(zip(F()['setaudit.exec.0'], F()['setaudit.exec.1'], F()['setaudit.exec_match'])), '12 (run 04: 13)')
row('Without the module: opens DTrace, audit, matched', lambda: list(zip(F()['setaudit.open.0'], F()['setaudit.open.1'], F()['setaudit.open_match'])), '259 (run 04: 264)')
row('sleep 30 executed by the killed process: module (with module)', lambda: col(X2(), 'login/module/exec'), 'no')
row('sleep 30 executed by the killed process: DTrace (without module)', lambda: [json.dumps(x, sort_keys=True) for x in col(X2(), 'repeat/dtrace')], 'run 04: yes, signal first, same time')
row('Opens that share their key with another: shared, all', lambda: [tuple(x) for x in col(X(), 'ssh.open_shared_key')], '88 of 259')
row('Executions that share their key: shared, all', lambda: [tuple(x) for x in col(X(), 'ssh.exec_shared_key')], '0 of 12')

head('== Text of "TCP peer attribution": FreeBSD, login scene')
row('Module lines without an address: all, before first labelled', lambda: list(zip(col(X(), 'ssh.module_unlabelled/unlabelled'), col(X(), 'ssh.module_unlabelled/before_first_labelled'))), '55, 55')
row('Audit subject addresses of the selected records', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'login/subject')], '10.0.2.2: 500')
row('Execution records: SSH_CLIENT by address', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'login/exec_ssh_vars/SSH_CLIENT')], '10.99.0.17: 10, 10.0.2.2: 2')
row('Execution records: SSH_CONNECTION by address', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'login/exec_ssh_vars/SSH_CONNECTION')], '10.99.0.17: 10, 10.0.2.2: 2')
row('allow.setaudit, no module: records', lambda: col(P(), 'repeat_setaudit/records'), '500 (run 04: 507)')
row('allow.setaudit, no module: subject addresses', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'repeat_setaudit/subject')], '10.0.2.2 on all')
row('allow.setaudit, no module: records with the client address', lambda: col(P(), 'repeat_setaudit/client_anywhere'), '10 (run 04: 11)')

head('== Table "The service scene (no login)": Jail on FreeBSD 15.1')
row('module: records', lambda: F()['service.module_lines'], 114)
row('module: with the client address as label', lambda: F()['service.module_labelled'], 91)
row('module: executions, opens', lambda: list(zip([x[0] for x in col(X(), 'service.exec')], col(X2(), 'service.open/module'))), '9, 73')
row('audit: records', lambda: F()['service.audit_records'], 155)
row('audit: client address in the subject, elsewhere', lambda: list(zip(F()['service.audit_intruder'], col(P(), 'service/client_anywhere'))), '0, 0')
row('audit: executions, opens', lambda: list(zip([x[1] for x in col(X(), 'service.exec')], col(X2(), 'service.open/audit'))), '9, 73')
row('failed executions: module, audit, matched', lambda: list(zip(F()['service.exec_failed.0'], F()['service.exec_failed.1'], F()['service.exec_failed_match'])), 'new record kind')
row('matched: executions, opens', lambda: list(zip(col(X(), 'service.exec_match'), col(X2(), 'service.open/matched'))), 'all (9, 73)')
row('module lines without an address: all, before first labelled', lambda: list(zip(col(X(), 'service.module_unlabelled/unlabelled'), col(X(), 'service.module_unlabelled/before_first_labelled'))), '23, 23')
row('audit subject addresses', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'service/subject')], '10.0.2.2 on all')
row('execution records: SSH_CLIENT by address', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'service/exec_ssh_vars/SSH_CLIENT')], '10.0.2.2: 9')

head('== "Can the audit trail be made to answer?" and "Several clients at once": FreeBSD, three-client scene')
row('records with a client address, whole trail (where)', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'three_whole_trail/where')], 'socket-inet: 3')
row('  their audit events', lambda: [json.dumps(x, sort_keys=True) for x in col(P(), 'three_whole_trail/events')], 'accept(2): 3')
row('audit records of the interval', lambda: col(X(), 'three.audit_jail_records.interval/total'), '526-528')
row('  their subject addresses', lambda: [json.dumps(x, sort_keys=True) for x in col(X(), 'three.audit_jail_records.interval/subject')], '10.0.2.2 on all')
row('audit records with the jail name, whole trail', lambda: col(X(), 'three.audit_jail_records.whole_trail/total'), '577-579')
row('  of these with a zero address in the subject', lambda: [x.get('0.0.0.0', 0) for x in col(X(), 'three.audit_jail_records.whole_trail/subject')], 32)
row('join: marked executions right, wrong, none', lambda: list(zip(F()['three.join_marks.0'], F()['three.join_marks.1'], F()['three.join_marks.2'])), '24, 0, 0')
def marks(name):
    R = []
    for l in open(os.path.join(out, name)):
        f = l.split()
        if len(f) == 7 and f[0].isdigit(): R.append(tuple(int(x) for x in f[1:]))
    return R
row('marks: found, right, wrong, none, missing, duplicate', lambda: marks('results-marks-freebsd.txt'), '24, 24, 0, 0, 0, 0')
row('module: lines of the scene', lambda: F()['three.module_lines'], '859-908')
row('module: changes of address between labelled neighbours', lambda: col(X(), 'three.module_interleave/changes_between_labelled_neighbours'), '428-547')
row('module: marked lines right, wrong, none', lambda: list(zip(F()['three.module_marks.0'], F()['three.module_marks.1'], F()['three.module_marks.2'])), '72-85, 0, 0')
row('module: processes with two addresses', lambda: col(X(), 'three.module_interleave/processes_with_two_addresses'), 0)

# ------------------------------------------------------------------ Linux
L = lambda: agg('results-linux.txt')
LX = lambda: jl('results-extra-linux.txt', 'linux')
LX2 = lambda: jl('results-extra2-linux.txt', 'linux')
LP = lambda: jl('results-peer-in-audit-linux.txt', 'linux')
LT = lambda: jl('results-linux-tree.txt', 'linux')
LR = lambda: jl('results-linux-tree-ssh-root.txt', 'linux')
LM = lambda: jl('results-linux-match-ssh-tree.txt', 'linux')
LU = lambda: jl('results-unlabelled.txt', 'linux')
LG = lambda: jl('results-gaps-linux.txt', 'linux')
def persum(pattern, block):
    """a number from the per-run summary.txt (block 0: login scene, 1: service scene)"""
    R = []
    fs = sorted(glob.glob(os.path.join(out, 'test/rep/linux/[0-9][0-9]/summary.txt')))
    if not fs: raise IOError(2, 'no file', 'test/rep/linux/NN/summary.txt')
    for f in fs:
        b = re.split(r'\n== ', open(f, errors='replace').read())[1:][block]
        m = re.search(pattern, b); R.append(tuple(int(x) for x in m.groups()) if m else None)
    return R
EX = r'exec 成功 (\d+)\(bpftrace (\d+)\)、open 成功/失敗 (\d+)/(\d+)\(bpftrace (\d+)/(\d+)\)、kill (\d+)'   # auditd exec, bpftrace exec, auditd open ok, failed, bpftrace open ok, failed, auditd kill

head('== Table "One scripted SSH session as recorded by each tool": Container on Linux 7.0 (bpftrace, auditd), selection by the tracer\'s labels')
row('Executions: bpftrace, auditd', lambda: list(zip(L()['ssh.exec.0'], L()['ssh.exec.1'])), '26-27, 26-27')
row('Failed executions: bpftrace, auditd, matched', lambda: list(zip(L()['ssh.exec_failed.0'], L()['ssh.exec_failed.1'], L()['ssh.exec_failed_match'])), 'new record kind')
row('Opens, succeeded: bpftrace, auditd', lambda: [(x[4], x[2]) for x in persum(EX, 0)], '330, 330')
row('Opens, failed: bpftrace, auditd', lambda: [(x[5], x[3]) for x in persum(EX, 0)], '99, 99')
row('The scripted kill: bpftrace (signal 15 lines)', lambda: one_kill(LX2(), 'login/bpftrace'), 1)
row('The scripted kill: auditd (kill events)', lambda: [x[6] for x in persum(EX, 0)], 1)
row('Terminal input characters, password times: bpftrace', lambda: persum(r'端末の入力 (\d+) 文字、パスワード foobar! (\d+) 回', 0), 'yes, 2')
row('Terminal output lines: bpftrace', lambda: [x[0] for x in persum(r'端末の出力 (\d+) 行', 0)], 'yes')
row('Selected lines: bpftrace (all carry an address)', lambda: L()['ssh.tracer_labelled'], '708-709')
row('Selected events: auditd', lambda: L()['ssh.audit_records'], '460-461')
row('auditd events with the client address in a record', lambda: L()['ssh.audit_intruder'], 0)
row('auditd: selected events by system call and outcome', lambda: [json.dumps(x, sort_keys=True) for x in col(LG(), 'login.audit_events')], 'opens, executions, kill, one failed write')
row('auditd: failed events that are not openat', lambda: [json.dumps(x) for x in col(LG(), 'login.audit_failed')], 'one failed write by the SSH server')
row('login identity (auid) of the selected events', lambda: L()['ssh.audit_owner'], 'administrator on all')

head('== Table "Login scene on Linux: ... under the two selections"')
row('By labels: executions bpftrace, auditd, matched', lambda: [(d['labelled']['exec'][0], d['labelled']['exec'][1], d['labelled']['exec_match']) for _, d in LM()], '26 (27), matched all')
row('By labels: opens bpftrace, auditd, matched', lambda: [(d['labelled']['open'][0], d['labelled']['open'][1], d['labelled']['open_match']) for _, d in LM()], '429, 429, 428')
row('By labels: lines of the script', lambda: L()['ssh.tracer_labelled'], '708 (709)')
row('By labels: processes', lambda: col(LG(), 'login.labelled_processes'), '25 (26)')
row('From the audit log: processes in the tree', lambda: col(LR(), 'exec/tree_processes'), '24 (25)')
row('From the audit log: roots (executions of sshd -D -R)', lambda: col(LR(), 'exec_roots'), 1)
row('From the audit log: lines of the script from the tree', lambda: col(LR(), 'exec/in_tree'), '704 (705)')
row('From the audit log: executions bpftrace, auditd, matched', lambda: [(d['exec']['exec'][0], d['exec']['exec'][1], d['exec']['exec_match']) for _, d in LM()], '25 (26), matched all')
row('From the audit log: opens bpftrace, auditd, matched', lambda: [(d['exec']['open'][0], d['exec']['open'][1], d['exec']['open_match']) for _, d in LM()], '426, 426, 425')
row('Left over, tracer only', lambda: [json.dumps([x[1:] for x in d['exec']['only_tracer']]) for _, d in LM()], 'ptmx')
row('Left over, auditd only', lambda: [json.dumps([x[1:] for x in d['exec']['only_auditd']]) for _, d in LM()], 'no name')
row('Tree lines without an address', lambda: col(LR(), 'exec/tree_without_label'), 1)
row('Labelled lines outside the tree', lambda: col(LR(), 'exec/labelled_outside_tree'), 5)
row('  which', lambda: [json.dumps(x, sort_keys=True) for x in col(LR(), 'exec/outside')], 'exec, 3 opens, read by dirname')

head('== Text: Linux, login scene')
row('Event lines in the tracer file of the scene', lambda: L()['ssh.tracer_lines'], '2,585-3,003')
row('Lines without an address', lambda: col(LU(), 'unlabelled'), '1,877-2,295')
row('Executions without an address: executions, processes', lambda: list(zip(col(LU(), 'exec_unlabelled'), col(LU(), 'exec_unlabelled_processes'))), 'include 8 by 5 processes of the user session')
row('  by executable', lambda: [json.dumps(x, sort_keys=True) for x in col(LU(), 'exec_unlabelled_by_name')])
row('sleep 30 executed by the killed process: bpftrace', lambda: [json.dumps(x, sort_keys=True) for x in col(LX2(), 'login/bpftrace')], 'run 03: yes, execution first')
row('Opens that share their key: shared, all', lambda: [tuple(x) for x in col(LX(), 'ssh.open_shared_key')], '232 of 429')
row('Executions that share their key: shared, all', lambda: [tuple(x) for x in col(LX(), 'ssh.exec_shared_key')], '0')
row('Audit events of the interval with the client address', lambda: col(LP(), 'login/client_anywhere'), 0)
row('Login identities of the events of the interval', lambda: [json.dumps(x, sort_keys=True) for x in col(LP(), 'login/auid')])
row('Lost events reported by bpftrace', lambda: L()['lost'], 0)

head('== Table "The service scene (no login)": Container on Linux 7.0')
row('bpftrace: lines with an address', lambda: L()['service.tracer_labelled'], 261)
row('bpftrace: executions, opens', lambda: list(zip(L()['service.exec.0'], L()['service.open.0'])), '9, 229')
row('auditd: events', lambda: L()['service.audit_records'], 242)
row('auditd: events with the client address', lambda: list(zip(L()['service.audit_intruder'], col(LP(), 'service/client_anywhere'))), '0')
row('auditd: executions, opens', lambda: list(zip(L()['service.exec.1'], L()['service.open.1'])), '9, 229')
row('failed executions: bpftrace, auditd, matched', lambda: list(zip(L()['service.exec_failed.0'], L()['service.exec_failed.1'], L()['service.exec_failed_match'])), 'new record kind')
row('matched: executions, opens', lambda: list(zip(L()['service.exec_match'], L()['service.open_match'])), '9, 229')
row('tree from the audit log: processes', lambda: col(LT(), 'tree_processes'), 8)
row('tree: lines, labelled in tree, labelled outside, tree without label', lambda: [(d['in_tree'], d['labelled_in_tree'], d['labelled_outside_tree'], d['tree_without_label']) for _, d in LT()], '261, 261, 0, 0')
row('other event lines of the script (file lines - labelled)', lambda: [a - b for a, b in zip(L()['service.tracer_lines'], L()['service.tracer_labelled'])], '544-551')

head('== Linux, three-client scene')
row('accept events of the service: successful, with a peer address', lambda: list(zip(L()['three.accepts.0'], L()['three.accepts.1'])), '3, 3')
row('events of the whole log that name a client address', lambda: col(LP(), 'three_whole_log/client_anywhere'), '3 + 20')
row('  where', lambda: [json.dumps(x, sort_keys=True) for x in col(LP(), 'three_whole_log/where')])
row('join: marked executions right, wrong, none', lambda: list(zip(L()['three.join_marks.0'], L()['three.join_marks.1'], L()['three.join_marks.2'])), '24, 0, 0')
row('marks: found, right, wrong, none, missing, duplicate', lambda: marks('results-marks-linux.txt'), '24, 24, 0, 0, 0, 0')
row('bpftrace: marked lines right, wrong, none', lambda: list(zip(L()['three.tracer_marks.0'], L()['three.tracer_marks.1'], L()['three.tracer_marks.2'])), '48, 0, 0')

# ------------------------------------------------------------------ conceal
def transcript(name):
    """[(command, [output lines], exit)] of a transcript of test/conceal"""
    R = []; cur = None
    for l in open(os.path.join(out, 'test/conceal', name), errors='replace'):
        l = l.rstrip('\n')
        m = re.match(r'(#|jail#) (.*)', l)
        if m: cur = [m.group(1) + ' ' + m.group(2), [], None]; R.append(cur); continue
        if cur is None: continue
        m = re.search(r'\[exit (\d+)\]$', l)
        if m:
            if l[:m.start()].strip(): cur[1].append(l[:m.start()].strip())
            cur[2] = int(m.group(1)); cur = None
        elif l.strip(): cur[1].append(l)
    return R
head('== Table "Write operations that iostat reports for the log disk" (test/conceal/part1-conceal.txt, one run)')
try:
    txt = open(os.path.join(out, 'test/conceal/part1-conceal.txt'), errors='replace').read()
    a, b = txt.split('== check 3 again')
    first = a.split('== check 2')[0]
    w = [float(x) for x in re.findall(r'^vtbd1\s+\S+\s+(\S+)', first, re.M)]
    lg = re.findall(r'# sysctl -n security\.mac\.honey\.logged[^\n]*\n(\d+)', first)
    print('  %-58s %s' % ('Direct: records accepted (logged after - before)', int(lg[1]) - int(lg[0]) if len(lg) > 1 else lg))
    print('  %-58s %s' % ('Direct: write operations before, after', w))
    w = [float(x) for x in re.findall(r'^vtbd1\s+\S+\s+(\S+)', b, re.M)]
    print('  %-58s %s' % ('Ordinary: records accepted', re.findall(r'records written: (\d+)', b)))
    print('  %-58s %s' % ('Ordinary: write operations before, after', w))
    c2 = txt.split('== check 2')[1].split('== check 1')[0]
    print('  No open file (check 2), as printed:')
    for l in c2.strip().splitlines()[1:]:
        if l.strip(): print('      ' + l)
except (OSError, IOError) as e: print('  n/a (%s)' % os.path.basename(str(e.filename)))
except Exception as e: print('  n/a (%s: %s)' % (type(e).__name__, e))
head('== Table "What root inside a FreeBSD jail could do and see" (test/conceal/part2-jail.txt, one run): every command, its exit status, its output')
try:
    for c, o, x in transcript('part2-jail.txt'):
        print('  %-62s exit %s | %s' % (c[:62], x, ' / '.join(s.strip() for s in o)[:150]))
except (OSError, IOError) as e: print('  n/a (%s)' % os.path.basename(str(e.filename)))

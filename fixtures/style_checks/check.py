"""Check all expectations, so the pre-change run exposes every gap at once."""
import json, sys
r = json.load(open(sys.argv[1]))
errors = []
def check(label, actual, expected):
    ok = actual == expected
    print(f'{"PASS" if ok else "FAIL"} {label}: {actual!r}; expected {expected!r}')
    if not ok: errors.append(label)
snap = r['metrics_snapshot']
a = snap['assurance']['error_swallowing']
fs = {f['name']: f for file in a['per_file'] for f in file.get('functions', [])}
for name in ['closure_bypass','path_bypass','read_bypass','write_bypass','match_bypass','if_bypass','discard_bypass','labeled_not_reason','block_not_reason','separated_not_reason']:
    check(name, fs[name].get('poison_bypass',0), 1)
    check(name+' handled', fs[name]['handled'], 0)
for name in ['acknowledged_bypass','trailing_ack']:
    check(name+' acknowledged', fs[name].get('acknowledged',0), 1)
    check(name+' handled', fs[name]['handled'], 0)
for name in ['ordinary','unrelated','not_recovery']:
    check(name+' handled', fs[name]['handled'], 1)
check('discard bypass not double counted', fs['discard_bypass']['swallowed'], 0)
b = snap.get('semantic',{}).get('boolean_traps',[])
check('boolean traps',len(b),42)
sample_lines = {i for i, line in enumerate(open('src/lib.rs'), 1) if '// sample ' in line}
for line in sorted(sample_lines):
    check(f'reviewed bool site {line}',len([x for x in b if x['line'] == line]),1)
findings = [e['finding'] for e in r['findings']]
for lint, expected in [('code_before_main',4),('deref_polymorphism',2)]:
    hits = [x for x in findings if x['lint']==lint]
    check(lint,len(hits),expected)
    check(lint+' advisory severity',len([x for x in hits if x['severity']=='info']),expected)
hits=[x for x in findings if x['lint']=='code_before_main']
check('panic init escalation',len([x for x in hits if x.get('confidence',0)==1.0]),2)
api=snap['assurance']['api_hygiene']
if '--opt-out' in sys.argv:
    check('opt-out additional_counts keys',list(api.get('additional_counts',{}).keys()),['clippy::expect_used'])
    check('opt-out expect_used unverified without sidecar entry',api.get('additional_counts',{}).get('clippy::expect_used'),'unverified')
    check('opt-out reports missing expect_used','clippy::expect_used' in api.get('missing_lints',[]),True)
    check('opt-out omits default ptr_arg from missing_lints','clippy::ptr_arg' in api.get('missing_lints',[]),False)
elif '--configured' in sys.argv:
    check('default+configured additional_counts len',len(api.get('additional_counts',{})),29)
    check('wildcard count',api.get('additional_counts',{}).get('clippy::wildcard_imports',0),1)
    check('configured expect_used present','clippy::expect_used' in api.get('additional_counts',{}),True)
    check('missing lint warning','clippy::ptr_arg' in api.get('missing_lints',[]),True)
else:
    check('default additional_counts len',len(api.get('additional_counts',{})),28)
    check('wildcard count',api.get('additional_counts',{}).get('clippy::wildcard_imports',0),1)
    check('missing lint warning','clippy::ptr_arg' in api.get('missing_lints',[]),True)
sys.exit(bool(errors))

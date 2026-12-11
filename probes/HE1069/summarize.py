#!/usr/bin/env python3
"""Extract evidence and require an exact-site manual grade for every candidate."""
import collections
import csv
import hashlib
import json
from pathlib import Path
import subprocess

probe = Path(__file__).resolve().parent
root = probe.parents[1]
report = json.loads((probe / '.work/repros-scan.json').read_text())
metrics = report['metrics']['assurance']['error_swallowing']
functions = [fn for file in metrics['per_file'] for fn in file.get('functions', [])]
ranked = sorted((f for f in functions if f['total_sites'] > 0),
                key=lambda f: (-f['espei'], -f['swallowed'], -f['panic'],
                               -f['total_sites'], f['name']))
ranks = {f['name']: rank for rank, f in enumerate(ranked, 1)}
sites = [site for file in metrics['per_file'] for site in file.get('findings', [])
         if site['fn_name'].startswith('he1069_')]
controls = json.loads((probe / 'evidence/positive-controls.json').read_text())
control_counts = collections.Counter(c['owner'] for c in controls['candidates'])
for number in range(1, 9):
    assert any(owner.startswith(f'he1069_{number:02}_') for owner in control_counts)
assert not any(owner.startswith('he1069_09_') for owner in control_counts)
compact = {
    'command': 'timeout --kill-after=5s 180s heur scan --format json -- cargo +nightly check --locked --offline',
    'cwd': 'probes/HE1069/repros',
    'scan_exit_code': 0,
    'rustc': subprocess.check_output(['rustc', '+nightly', '--version'], text=True).strip(),
    'reproduction_functions': [f for f in functions if f['name'].startswith('he1069_')],
    'site_findings': sites,
    'dilution_functions': [f for f in functions if f['name'].startswith(('swallowed_', 'bound_', 'default_'))],
    'hotspots': metrics['hotspots'],
    'dilution_ranks': {f['name']: ranks[f['name']] for f in functions
                       if f['name'] in ('swallowed_10', 'swallowed_50', 'swallowed_200')},
    'ranking_reference_functions': [f for f in functions if f['name'].startswith('reference_')],
    'control_candidates_per_function': dict(control_counts),
    'source_sha256': {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in sorted((probe / 'repros/src').glob('*.rs'))},
}
(probe / 'evidence/repros.json').write_text(json.dumps(compact, indent=2) + '\n')
held = json.loads((probe / 'evidence/held-out.json').read_text())
with (probe / 'evidence/grades.tsv').open() as stream:
    grades = list(csv.DictReader(stream, delimiter='\t'))
assert len(grades) == len(held['candidates'])
for index, (grade, candidate) in enumerate(zip(grades, held['candidates']), 1):
    assert int(grade['id']) == index
    assert grade['grade'] in ('TP', 'FP') and grade['reason']
    for key in ('path', 'line', 'column', 'owner', 'shape', 'producer'):
        assert grade[key] == str(candidate[key]), (index, key, 'candidate changed; re-review required')
tp = sum(g['grade'] == 'TP' for g in grades)
precision = {'parsed_files': held['parsed_files'], 'tp': tp, 'fp': len(grades) - tp,
             'total': len(grades), 'precision': tp / len(grades),
             'grading_target': 'silent I/O/decode failure merged with absent record or empty observation; not confirmed bugs'}
(probe / 'evidence/precision.json').write_text(json.dumps(precision, indent=2) + '\n')
rows = ['| # | Candidate (`path:line`) | Shape | Grade | Code reason |',
        '|---:|---|---|:---:|---|']
for g in grades:
    rows.append(f"| {g['id']} | `{g['path']}:{g['line']}` | `{g['shape']}` | {g['grade']} | {g['reason']} |")
(probe / '.work/held-out-table.md').write_text('\n'.join(rows) + '\n')
print(json.dumps(precision))

#!/usr/bin/env python3
"""Run the unmodified gate with a timeout on every descendant heur scan."""
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import time

root = Path(__file__).resolve().parents[2]
assert Path.cwd() == root
log_path = root / 'probes/HE1069/.work/gate.log'
scans = {}
started = time.monotonic()
reason = None
env = os.environ.copy()
env['HE1069_REAL_CARGO'] = shutil.which('cargo')
env['PATH'] = str(root / 'probes/HE1069/gate-bin') + os.pathsep + env['PATH']
env.pop('CARGO_ENCODED_RUSTFLAGS', None)
with log_path.open('w') as log:
    proc = subprocess.Popen(['sh', 'scripts/gate'], stdout=log, stderr=subprocess.STDOUT,
                            start_new_session=True, env=env)
    while proc.poll() is None:
        now = time.monotonic()
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            try:
                pid = int(entry.name)
                if os.getpgid(pid) != proc.pid:
                    continue
                args = (entry / 'cmdline').read_bytes().split(b'\0')
                if len(args) < 2 or args[1] != b'scan':
                    continue
                if Path(os.fsdecode(args[0])).name != 'heur':
                    continue
                scans.setdefault(pid, now)
                if now - scans[pid] > 180:
                    reason = f'heur scan pid {pid} exceeded 180 seconds'
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
        if now - started > 1800:
            reason = 'gate exceeded 1800 seconds'
        if reason:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            break
        time.sleep(0.2)
code = 124 if reason else proc.returncode
result = {'command': 'sh scripts/gate', 'exit_code': code,
          'elapsed_seconds': round(time.monotonic() - started, 2),
          'scan_processes_observed': len(scans), 'scan_timeout_seconds': 180,
          'timeout_reason': reason}
(root / 'probes/HE1069/evidence/gate.json').write_text(json.dumps(result, indent=2) + '\n')
print(json.dumps(result))
raise SystemExit(code)

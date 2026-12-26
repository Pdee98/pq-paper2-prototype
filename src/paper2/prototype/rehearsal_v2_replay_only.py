"""Transport-only continuation of the final, already collected diagnostic attempt.

The CLI is executed from the ORIGINAL clean scientific checkout. This file lives
in a separate transport checkout; no scientific module is overlaid or replaced.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

# Direct-file execution deliberately imports science from the working checkout.
if __name__ == '__main__':
    sys.path.insert(0, str(Path.cwd()))

SOURCE_RUN = '51918523930'
SOURCE_COMMIT = '6304494030e0de7f65b138116d00657d9b18f3c3'
READER_SHA = 'b499e9d566af491816fa8ac9d80ddcc30b3a0422becb60259e9746adc7262180'
ARTIFACTS = {
    'paper2-g3-control-51918523930': ('17901959617', '5a315600a8e62ad688437f92898b13caf0334901a8cf1e607b7faa01b105126d'),
    'paper2-g3-packet-51918523930-0': ('17900849850', 'bacb12280723f154994d7fd8f54db617b6b9d9b29d638e2f9df379aafa7a1040'),
    'paper2-g3-packet-51918523930-1': ('17902855178', '9f4cc11fdb21b46797aa11f17dfa03dd0188846caefee7655eb90251b37fe905'),
}
ALLOWED_CHANGES = {
    'src/paper2/prototype/rehearsal_v2.py',
    'src/paper2/prototype/rehearsal_v2_replay_only.py',
    'src/paper2/prototype/paper2-g3-rehearsal-v2-replay.yml',
    '.github/workflows/paper2-g3-rehearsal-v2-replay.yml',
    'tests/paper2/test_phase5a_replay_transport.py',
    'tests/paper2/test_phase5a_protocol.py',
    'tests/paper2/test_phase5a_replay.py',
}


def canonical_digest(value):
    """Remove only the optional leading algorithm label; require SHA-256 hex."""
    if not isinstance(value, str):
        raise ValueError('SHA-256 digest string required')
    value = value.removeprefix('sha256:').lower()
    if not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('invalid SHA-256 digest')
    return value


def acknowledged(rows, item):
    selected = [row for row in rows if str(row['id']) == str(item['id'])]
    if len(selected) != 1:
        raise ValueError('packet upload receipt mismatch: expected exactly one artifact')
    if canonical_digest(selected[0]['digest']) != canonical_digest(item['digest']):
        raise ValueError('packet upload receipt mismatch: digest differs')
    return selected[0]


def checkout(root):
    def git(*args):
        return subprocess.check_output(['git', *args], cwd=root).decode().strip()
    return dict(commit=git('rev-parse', 'HEAD'), clean=not git('status', '--porcelain'))


def check_payloads(science, controller):
    from src.paper2.prototype import export as exporter
    exporter.verify(science); exporter.verify(controller)
    def payload(root):
        value = json.loads((Path(root)/'BUNDLE_MANIFEST.json').read_text())
        return {row['path']: row['sha256'] for row in value['files']}
    old, new = payload(science), payload(controller)
    changes = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
    if set(changes) - ALLOWED_CHANGES:
        raise ValueError('continuation payload changes exceed artifact lookup/transport')
    return changes


def source_inventory(source_run):
    from src.paper2.prototype import remote_authorization as remote
    if str(source_run) != SOURCE_RUN:
        raise ValueError('only the authorised attempt-2 ARM source may be replayed')
    current = remote.run_info(os.environ['GITHUB_RUN_ID'])
    if current.get('run_attempt', 1) != 1:
        raise ValueError('GitHub re-run jobs refused; use the replay-only dispatch')
    info = remote.run_info(source_run)
    if info['head_sha'] != SOURCE_COMMIT or info.get('run_attempt', 1) != 1:
        raise ValueError('source ARM commit/attempt differs')
    jobs = remote.api(f"repos/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{source_run}/jobs?per_page=100")
    completed = [j for j in jobs['jobs'] if j['name'] == 'g3']
    if len(completed) != 1 or completed[0].get('conclusion') != 'success':
        raise ValueError('sealed ARM collection did not complete successfully')
    rows = remote.artifacts(source_run)
    selected = []
    for name, (aid, digest) in ARTIFACTS.items():
        row = remote.exact(rows, name)
        if str(row['id']) != aid or row.get('expired'):
            raise ValueError('missing/expired or substituted ARM artifact')
        acknowledged(rows, dict(id=aid, digest=digest))
        selected.append(row)
    return selected


def binding(rows, changes):
    return dict(schema='paper2-attempt2-replay-transport-v1', attempt=2,
        source_run_id=SOURCE_RUN, source_code_commit=SOURCE_COMMIT,
        replay_workflow_run_id=os.environ['GITHUB_RUN_ID'],
        transport_code_commit=os.environ['GITHUB_SHA'],
        scientific_replay_code_commit=SOURCE_COMMIT, scientific_replay_tree_clean=True,
        new_experimental_attempt_consumed=False, reader_source_sha256=READER_SHA,
        transport_payload_changes=changes,
        artifacts=[dict(id=str(r['id']), name=r['name'], digest=canonical_digest(r['digest'])) for r in rows])


def verify_binding(value, expected):
    if value != expected:
        raise ValueError('sealed replay transport/source identity differs')


@contextmanager
def scientific_context():
    # Original science enforces the ORIGINAL clean checkout. Do not relabel it
    # as the controller commit; both real commits are in the outer receipt.
    with patch.dict(os.environ, GITHUB_SHA=SOURCE_COMMIT):
        yield


def fetch_source(destination, rows):
    from src.paper2.prototype import rehearsal_v2 as v2, remote_authorization as remote
    original_rows = [dict(row, digest=canonical_digest(row['digest'])) for row in rows]
    # Normalise only artifact lookup representation. The pinned fetch function
    # still verifies ZIP digests, transport inventories, raw seals and ledger.
    with scientific_context(), patch.dict(os.environ, GITHUB_RUN_ID=SOURCE_RUN), \
            patch.object(remote, 'artifacts', return_value=original_rows):
        part = v2.fetch_current(destination)
    if part['attempt'] != 2 or part['source_run_id'] != SOURCE_RUN:
        raise ValueError('source is not the collected final attempt')
    return part


def attach(directory, receipt):
    from src.paper2.prototype import replay
    directory = Path(directory)
    replay.verify_files(directory, 'RESULT_MANIFEST.json')
    manifest = replay.read(directory/'RESULT_MANIFEST.json')
    replay.save(directory/'REPLAY_TRANSPORT.json', receipt)
    replay.seal(directory, 'RESULT_MANIFEST.json', dict(
        provenance=manifest['provenance'], transport_provenance=receipt))


def verify_result(directory, receipt):
    from src.paper2.prototype import replay
    manifest = replay.verify_files(directory, 'RESULT_MANIFEST.json')
    verify_binding(manifest.get('transport_provenance'), receipt)
    verify_binding(replay.read(Path(directory)/'REPLAY_TRANSPORT.json'), receipt)


def fetch_results(destination, receipt):
    from src.paper2.prototype import remote_authorization as remote
    root = Path(destination); root.mkdir(parents=True, exist_ok=False)
    rows = remote.artifacts(os.environ['GITHUB_RUN_ID'])
    prefix = 'paper2-v2-result-'+os.environ['GITHUB_RUN_ID']+'-'
    for name in sorted({r['name'] for r in rows if r['name'].startswith(prefix)}):
        row = remote.exact(rows, name)
        target = remote.download(row, root/str(row['id']))
        verify_result(target, receipt)


def outcome(output, receipt, jobs):
    from src.paper2.prototype import replay, remote_authorization as remote
    results = {k: v['result'] for k, v in jobs.items()}
    if set(results) != {'prepare-replay', 'replay', 'q7'}:
        raise ValueError('incomplete replay-only workflow outcome context')
    root = Path(output); root.mkdir(parents=True, exist_ok=False)
    q7 = None
    if results['q7'] == 'success':
        row = remote.exact(remote.artifacts(os.environ['GITHUB_RUN_ID']),
                           'paper2-v2-q7-'+os.environ['GITHUB_RUN_ID'])
        target = remote.download(row, root/'q7')
        verify_result(target, receipt)
        q7 = replay.read(target/'result.json')['verdict']
    replay.save(root/'result.json', dict(namespace='paper2-g3-rehearsal-v2',
        status='complete' if all(v == 'success' for v in results.values()) else 'replay incomplete',
        attempt=2, experimental_attempt_consumed=True, new_experimental_attempt_consumed=False,
        retryable=False, q7_verdict=q7, job_results=results, transport_provenance=receipt))
    replay.seal(root, 'RESULT_MANIFEST.json', dict(transport_provenance=receipt))


def main():
    from src.paper2.prototype import replay, rehearsal_v2 as v2
    p = argparse.ArgumentParser()
    p.add_argument('command', choices=('matrix', 'run', 'fetch-results', 'gather', 'outcome'))
    p.add_argument('--source-run-id', required=True)
    p.add_argument('--root', type=Path, required=True)
    p.add_argument('--run-id'); p.add_argument('--output', type=Path)
    args = p.parse_args()
    science = Path.cwd(); controller = Path(__file__).resolve().parents[3]
    old, new = checkout(science), checkout(controller)
    if old != dict(commit=SOURCE_COMMIT, clean=True) or not new['clean'] or new['commit'] != os.environ['GITHUB_SHA']:
        raise ValueError('both scientific and transport checkouts must be clean and pinned')
    if replay.sha256_file(science/'src/paper2/prototype/rehearsal_v2_q7.py') != READER_SHA:
        raise ValueError('unchanged Q7 reader required')
    changes = check_payloads(science, controller)
    rows = source_inventory(args.source_run_id); receipt = binding(rows, changes)
    if args.command in ('matrix', 'run'):
        # The only override is the acquisition function. All original model,
        # metric, validity, comparison and Q7 functions remain unchanged.
        with patch.object(v2, 'fetch_current', side_effect=lambda dest: fetch_source_pinned(dest, rows)), scientific_context():
            if args.command == 'matrix':
                v2.matrix(args.root)
                replay.save(args.root/'REPLAY_TRANSPORT.json', receipt)
            else:
                v2.run(args.root, args.run_id, args.output)
                attach(args.output.parent/'capsule', receipt)
    elif args.command == 'fetch-results':
        fetch_results(args.root, receipt)
    elif args.command == 'gather':
        for result in args.root.rglob('result.json'):
            verify_result(result.parent, receipt)
        with scientific_context():
            v2.gather(args.root, args.output)
            attach(args.output, receipt)
    else:
        outcome(args.root, receipt, json.loads(os.environ['V2_JOB_RESULTS']))


# Capture the unpatched function once to avoid recursion during acquisition.
def fetch_source_pinned(destination, rows):
    from src.paper2.prototype import rehearsal_v2 as v2
    with patch.object(v2, 'fetch_current', PINNED_FETCH):
        return fetch_source(destination, rows)


if __name__ == '__main__':
    from src.paper2.prototype.rehearsal_v2 import fetch_current as PINNED_FETCH
    main()

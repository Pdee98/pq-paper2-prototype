"""Literal transport regressions; no model, comparison or Q7 expectations changed."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile
from src.paper2.prototype import rehearsal_v2_replay_only as t
from src.paper2.prototype import rehearsal_v2 as v2, remote_authorization as remote
from src.paper2.prototype import replay, transport


class ReplayTransport(unittest.TestCase):
    def test_digest_representation_only_and_strict_selection(self):
        digest = 'a' * 64
        row = dict(id=7, digest='sha256:' + digest.upper())
        self.assertEqual(t.acknowledged([row], dict(id='7', digest=digest)), row)
        for rows in ([], [row, row]):
            with self.assertRaisesRegex(ValueError, 'exactly one'):
                t.acknowledged(rows, dict(id=7, digest=digest))
        with self.assertRaisesRegex(ValueError, 'digest differs'):
            t.acknowledged([row], dict(id=7, digest='b' * 64))
        for value in (' sha256:' + digest, 'SHA256:' + digest, 'sha256:sha256:' + digest, digest[:-1], None):
            with self.assertRaises(ValueError):
                t.canonical_digest(value)

    def test_actual_zip_still_requires_digest_and_crc(self):
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td)/'packet.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('receipt.json', b'{"sealed":true}')
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertTrue(transport.verify_uploaded_zip(archive, 'sha256:' + digest))
            with self.assertRaisesRegex(ValueError, 'digest mismatch'):
                transport.verify_uploaded_zip(archive, '0' * 64)

    def test_inventory_pins_all_three_original_artifacts_and_successful_arm(self):
        rows = [dict(name=n, id=i, digest='sha256:'+h, expired=False)
                for n, (i, h) in t.ARTIFACTS.items()]
        source = dict(head_sha=t.SOURCE_COMMIT, run_attempt=1)
        with patch.dict(os.environ, GITHUB_RUN_ID='900', GITHUB_REPOSITORY='test/repo'), \
                patch.object(remote, 'run_info', return_value=source), \
                patch.object(remote, 'api', return_value=dict(jobs=[dict(name='g3', conclusion='success')])), \
                patch.object(remote, 'artifacts', return_value=rows):
            self.assertEqual(t.source_inventory(t.SOURCE_RUN), rows)
            for bad in (rows[:-1], rows + [rows[0]], [dict(rows[0], digest='0'*64), *rows[1:]]):
                with patch.object(remote, 'artifacts', return_value=bad), self.assertRaises(ValueError):
                    t.source_inventory(t.SOURCE_RUN)
            with self.assertRaisesRegex(ValueError, 'authorised'):
                t.source_inventory('900')
            with patch.object(remote, 'run_info', return_value=dict(source, run_attempt=2)), \
                    self.assertRaisesRegex(ValueError, 're-run jobs refused'):
                t.source_inventory(t.SOURCE_RUN)

    def test_acquisition_changes_only_run_and_digest_representation_then_restores(self):
        rows = [dict(id=1, digest='sha256:'+'a'*64)]
        observed = {}
        def fetch(destination):
            observed.update(rid=os.environ['GITHUB_RUN_ID'], commit=os.environ['GITHUB_SHA'],
                            rows=remote.artifacts('ignored'))
            return dict(attempt=2, source_run_id=t.SOURCE_RUN)
        with patch.dict(os.environ, GITHUB_RUN_ID='900', GITHUB_SHA='b'*40), \
                patch.object(v2, 'fetch_current', side_effect=fetch):
            t.fetch_source('unused', rows)
            self.assertEqual(os.environ['GITHUB_RUN_ID'], '900')
            self.assertEqual(os.environ['GITHUB_SHA'], 'b'*40)
        self.assertEqual(observed, dict(rid=t.SOURCE_RUN, commit=t.SOURCE_COMMIT,
                                       rows=[dict(id=1, digest='a'*64)]))

    def test_sealed_binding_retains_both_runs_and_commits_and_rejects_tampering(self):
        with patch.dict(os.environ, GITHUB_RUN_ID='900', GITHUB_SHA='b'*40):
            receipt = t.binding([], ['transport-only'])
        self.assertEqual(receipt['source_run_id'], '51918523930')
        self.assertEqual(receipt['replay_workflow_run_id'], '900')
        self.assertEqual(receipt['scientific_replay_code_commit'], t.SOURCE_COMMIT)
        self.assertEqual(receipt['transport_code_commit'], 'b'*40)
        self.assertFalse(receipt['new_experimental_attempt_consumed'])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            replay.save(root/'result.json', dict(code_commit=t.SOURCE_COMMIT))
            replay.seal(root, 'RESULT_MANIFEST.json')
            original = replay.read(root/'RESULT_MANIFEST.json')['provenance']
            t.attach(root, receipt); t.verify_result(root, receipt)
            self.assertEqual(replay.read(root/'RESULT_MANIFEST.json')['provenance'], original)
            with self.assertRaisesRegex(ValueError, 'source identity'):
                t.verify_result(root, dict(receipt, source_run_id='901'))
            replay.save(root/'REPLAY_TRANSPORT.json', dict(receipt, attempt=3))
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                t.verify_result(root, receipt)

    def test_payload_change_boundary_never_allows_science(self):
        from src.paper2.prototype import export
        with tempfile.TemporaryDirectory() as td, patch.object(export, 'verify'):
            roots = [Path(td)/n for n in ('science', 'controller')]
            for root in roots:root.mkdir()
            def write(root, entries):
                (root/'BUNDLE_MANIFEST.json').write_text(json.dumps(dict(files=entries)))
            row = dict(path='src/paper2/model/engine.py', sha256='a'*64)
            write(roots[0], [row]); write(roots[1], [dict(row, sha256='b'*64)])
            with self.assertRaisesRegex(ValueError, 'exceed artifact lookup/transport'):
                t.check_payloads(*roots)
            write(roots[1], [row, dict(path='src/paper2/prototype/rehearsal_v2_replay_only.py', sha256='b'*64)])
            self.assertEqual(t.check_payloads(*roots), ['src/paper2/prototype/rehearsal_v2_replay_only.py'])
            diagnostic = 'tests/paper2/test_phase5a_replay.py'
            write(roots[1], [row, dict(path=diagnostic, sha256='b'*64)])
            self.assertEqual(t.check_payloads(*roots), [diagnostic])

    def test_workflow_only_replays_original_clean_science_with_existing_timeouts(self):
        root = Path(t.__file__).parent
        text = (root/'paper2-g3-rehearsal-v2-replay.yml').read_text()
        jobs = __import__('re').findall(r'^  ([\w-]+):\n', text.split('jobs:\n', 1)[1], __import__('re').M)
        self.assertEqual(jobs, ['prepare-replay', 'replay', 'q7', 'outcome'])
        self.assertNotIn('ubuntu-24.04-arm', text)
        self.assertNotIn('production run', text)
        self.assertNotIn('workflow_call:', text)
        self.assertIn('workflow_dispatch:', text)
        self.assertEqual(text.count('ref: '+t.SOURCE_COMMIT), 4)
        self.assertIn('timeout-minutes: ${{ matrix.timeout_minutes }}', text)
        self.assertEqual(text.count('timeout-minutes: 60'), 2)
        self.assertIn('timeout-minutes: 20', text)
        self.assertIn('source_run_id:', text)
        self.assertEqual(hashlib.sha256((root/'rehearsal_v2_q7.py').read_bytes()).hexdigest(), t.READER_SHA)

    def test_failure_material_is_not_a_consumable(self):
        with tempfile.TemporaryDirectory(prefix='failed-attempt-evidence-') as td:
            with self.assertRaisesRegex(ValueError, 'UNVERIFIED'):
                t.verify_result(td, {})

    def test_outcome_does_not_consume_or_authorise_another_attempt(self):
        jobs = {k: dict(result='failure' if k == 'replay' else 'skipped')
                for k in ('prepare-replay', 'replay', 'q7')}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)/'outcome'
            t.outcome(root, dict(source_run_id=t.SOURCE_RUN, replay_workflow_run_id='900'), jobs)
            replay.verify_files(root, 'RESULT_MANIFEST.json')
            value = replay.read(root/'result.json')
            self.assertEqual(value['attempt'], 2)
            self.assertTrue(value['experimental_attempt_consumed'])
            self.assertFalse(value['new_experimental_attempt_consumed'])
            self.assertFalse(value['retryable'])
            self.assertIsNone(value['q7_verdict'])
            self.assertEqual(value['status'], 'replay incomplete')


if __name__ == '__main__':unittest.main()

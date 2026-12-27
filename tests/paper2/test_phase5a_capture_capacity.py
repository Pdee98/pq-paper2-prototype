"""Authorised capacity-only repair: literal counts, sealed preflights and final attempt."""
from tests.paper2._provenance import setUpModule,tearDownModule
import json,math,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from src.paper2.prototype import capture_capacity as sizing,stage_capture as capture,replay


class Capacity(unittest.TestCase):
    def test_fixture_baseline_passes_only_for_unit_identity(self):
        import os
        from tests.paper2._provenance import fixture_baseline
        a=dict(rows=8192,backend='ed25519',k=1,path='occupancy')
        with tempfile.TemporaryDirectory() as td,fixture_baseline('ed25519',1,{'occupancy'}):
            value=sizing.preflight(Path(td)/'unit',a)
            self.assertEqual(value['status'],'PASS')
            self.assertEqual(value['historical_baseline']['source'],'TEST FIXTURE (not measured)')
            replay.verify_files(Path(td)/'unit/capture-preflight','RESULT_MANIFEST.json')
            # Each environment marker independently forbids synthetic evidence.
            for i,env in enumerate((dict(PURPOSE='validation'),dict(PURPOSE='paper2-g3-rehearsal-v2'),
                                   dict(PAPER2_CAPTURE_NAMESPACE='paper2-g3-v1'),dict(PART='7X'))):
                with self.subTest(env=env),patch.dict(os.environ,env):
                    target=Path(td)/str(i)
                    with self.assertRaisesRegex(ValueError,'TEST FIXTURE baseline forbidden'):
                        sizing.preflight(target,a)
                    replay.verify_files(target/'capture-preflight','RESULT_MANIFEST.json')
                    self.assertEqual(replay.read(target/'capture-preflight/result.json')['status'],'INVALID')
                    self.assertFalse((target/'stages.bin').exists())
            # A valid sealed ledger is binding even with the unit environment.
            import hashlib
            ledger=Path(td)/'ledger';ledger.mkdir()
            raw=b'{"namespace":"paper2-g3-v1"}\n'
            (ledger/'SEED_LEDGER.json').write_bytes(raw)
            (ledger/'SEED_LEDGER.sha256').write_text(hashlib.sha256(raw).hexdigest())
            with self.assertRaisesRegex(ValueError,'TEST FIXTURE baseline forbidden'):
                sizing.preflight(ledger/'run',a)
            replay.verify_files(ledger/'run/capture-preflight','RESULT_MANIFEST.json')

    def test_production_ed25519_without_measured_baseline_still_rejected(self):
        import os
        a=dict(rows=8192,backend='ed25519',k=1,path='occupancy')
        self.assertEqual(sizing.baseline_evidence(a)['status'],'NOT RECORDED')
        with tempfile.TemporaryDirectory() as td,patch.dict(os.environ,dict(PURPOSE='validation',PART='7X')):
            with self.assertRaisesRegex(ValueError,'baseline NOT RECORDED'):
                sizing.preflight(Path(td)/'unknown',a)
            replay.verify_files(Path(td)/'unknown/capture-preflight','RESULT_MANIFEST.json')
            self.assertFalse((Path(td)/'unknown/stages.bin').exists())

    def test_catalogue_allowance_covers_observed_40_for_all_job_catalogues(self):
        # events = 2J, so 64 events/J gives 128 rows/J before idle/base:
        # 128 / 40 = 3.2. k and policy do not enter the catalogue formula.
        for k in (1,2,3):
            for n in (0,1,128,256,117292,125615):
                blocks=[dict(tx_ids=range(min(128,n-i))) for i in range(0,n,128)]
                cfg=dict(admissions=range(n),blocks=blocks,k=k)
                a=capture.capacity_bound(cfg);jobs=2*n+len(blocks)
                self.assertEqual(a['event_units'],2*jobs)
                self.assertGreaterEqual(a['rows'],128*jobs)
                self.assertGreaterEqual(a['rows'],40*jobs*3.2)
                if n==125615:self.assertLess(sizing.extents(a['rows'])['total_bytes']+sizing.GIB,12*sizing.GIB)

    def test_18700_sends_per_second_twelve_seconds_19_rows_complete(self):
        # 18,700 * 12 = 224,400 sends; *19 = 4,263,600 rows.
        # min=160,427 ns at k=3 bounds 18,700/s; safety factor is exactly 2.
        a=sizing.probe_bound(12,3,160427)
        expected=math.ceil(12*3e9/160427*19*2)+8192
        self.assertEqual(a['rows'],expected)
        with tempfile.TemporaryDirectory() as td:
            r=capture.Recorder(td,a['rows'],dict(window='fake-rate-probe'))
            for send in range(224400):
                for i in range(19):r.append(send*53476+i,capture.E['release'],capture.F['loop'])
            receipt=r.finish(True)
            self.assertEqual(receipt['count'],4263600);self.assertFalse(receipt['overflow'])

    def test_beyond_bound_and_nonadvancing_spin_remain_invalid(self):
        a=sizing.probe_bound(.0001,1,100000)
        with tempfile.TemporaryDirectory() as td:
            r=capture.Recorder(td,a['rows'],{})
            with self.assertRaisesRegex(capture.CaptureOverflow,'stage capture overflow'):
                for i in range(a['rows']+1):r.append(i,capture.E['release'],capture.F['loop'])
            value=r.finish(False);self.assertTrue(value['overflow']);self.assertIn('INVALID',value['status'])
            self.assertEqual(value['sha256'],capture.sha(Path(td)/'stages.bin'))
        for capacity in (100,200):
            with tempfile.TemporaryDirectory() as td:
                r=capture.Recorder(td,capacity,{})
                with self.assertRaisesRegex(capture.CaptureOverflow,'non-advancing idle spin'):
                    for _ in range(4097):r.idle_interval(1,1,'poll')
                value=r.finish(False);self.assertTrue(value['overflow']);self.assertIn('INVALID',value['status'])

    def test_pilot_primitive_statistics_exclude_registration_and_preparation(self):
        class V:
            def __init__(self,*args):pass
            def register(self,*args):pass
            def prepare(self,*args):return args
            def primitive(self,*args):return True
            def release(self,*args):pass
            def close(self):pass
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'pilot.json';replay.save(path,dict(backend='sleep',transactions={'A':{},'B':{}},blocks={'C':{}}))
            with patch('src.paper2.prototype.backends.Verifier',V),patch('src.paper2.prototype.corpus.signed_parts',return_value=(b'm',b's',b'p')),patch.object(sizing.time,'monotonic_ns',side_effect=[100,150,200,230,300,340]):
                value=sizing.measure_pilot(path)
            self.assertEqual(value['minimum_ns'],30)
            self.assertEqual(value['signature_types']['transaction'],dict(count=2,min_ns=30,p01_ns=30,median_ns=40,max_ns=50))
            self.assertEqual(value['signature_types']['block']['min_ns'],40)
            self.assertFalse(value['registration_included']);self.assertEqual(sizing.pilot(path),value)
            path.write_text('{}')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):sizing.pilot(path)

    def test_preflight_seals_pass_or_invalid_before_capture_allocation(self):
        from src.paper2.prototype import gc_control
        memory=dict(rss_bytes={'1':1000},available_bytes=64*sizing.GIB,total_bytes=64*sizing.GIB)
        with tempfile.TemporaryDirectory() as td,patch.object(gc_control,'memory_snapshot',return_value=memory),patch.object(sizing.shutil,'disk_usage',return_value=type('Disk',(),{'free':1000*sizing.GIB})()):
            good=Path(td)/'good';value=sizing.preflight(good,sizing.probe_bound(12,3,80827))
            self.assertEqual(value['status'],'PASS');replay.verify_files(good/'capture-preflight','RESULT_MANIFEST.json')
            bad=Path(td)/'bad'
            memory['rss_bytes']={'1':12*sizing.GIB}
            with self.assertRaisesRegex(ValueError,'process memory bound'):sizing.preflight(bad,dict(rows=200000000))
            replay.verify_files(bad/'capture-preflight','RESULT_MANIFEST.json')
            self.assertEqual(replay.read(bad/'capture-preflight/result.json')['status'],'INVALID')
            self.assertFalse((bad/'stages.bin').exists())
            memory['rss_bytes']={'1':1000}
            memory['available_bytes']=1
            with self.assertRaisesRegex(ValueError,'host available'):sizing.preflight(Path(td)/'host',dict(rows=1))
            replay.verify_files(Path(td)/'host/capture-preflight','RESULT_MANIFEST.json')
            host=replay.read(Path(td)/'host/capture-preflight/result.json')
            self.assertEqual(host['status'],'INVALID')
            self.assertEqual(host['failures'],['host available memory'])
            self.assertFalse((Path(td)/'host/stages.bin').exists())
        with tempfile.TemporaryDirectory() as td,patch.object(gc_control,'memory_snapshot',return_value=dict(memory,available_bytes=64*sizing.GIB)),patch.object(sizing.shutil,'disk_usage',return_value=type('Disk',(),{'free':1})()):
            with self.assertRaisesRegex(ValueError,'disk preflight'):sizing.preflight(Path(td)/'disk',dict(rows=1))

    def test_full_calibration_plan_replaces_partial_reserve(self):
        value=sizing.calibration_projection()
        self.assertGreater(value['raw_bytes'],7339564818)
        self.assertEqual(set(value['backends']),{'xmss','ml_dsa_44'})
        self.assertLess(value['compressed_bytes'],value['raw_bytes'])
        self.assertAlmostEqual(sizing.OBSERVED_ZIP_RATIO,12.704649098,places=8)

    def test_cross_bundle_capture_change_is_sealed_and_scoped(self):
        from src.paper2.prototype import rehearsal_v2_attempts as a
        old=a.CAPACITY_PREDECESSOR;new='a'*40
        comparison=dict(base_commit={'sha':old},files=[dict(filename='src/paper2/prototype/capture_capacity.py',status='added',additions=10,deletions=0,sha='b'*40,patch='capacity only')])
        with tempfile.TemporaryDirectory() as td,patch.dict(a.os.environ,{'GITHUB_REPOSITORY':'owner/repo'}),patch.object(a.remote,'api',return_value=comparison):
            v=a.sizing_change(Path(td)/'ok',old,new,'51852422035')
            self.assertEqual((v['old_bundle_commit'],v['new_bundle_commit']),(old,new))
            replay.verify_files(Path(td)/'ok/capture-sizing-change','RESULT_MANIFEST.json')
            comparison['files'][0]['filename']='src/paper2/prototype/rehearsal_v2_q7.py'
            with self.assertRaisesRegex(ValueError,'not limited'):a.sizing_change(Path(td)/'bad',old,new,'51852422035')
            with self.assertRaisesRegex(ValueError,'unapproved'):a.sizing_change(Path(td)/'other',old,new,'100')
            with self.assertRaisesRegex(ValueError,'only attempts'):a.validate(3,'51852422035')

    def test_attempt2_accepts_sealed_earlier_bundle_and_no_third_across_bundles(self):
        from src.paper2.prototype import rehearsal_v2_attempts as a
        old=a.CAPACITY_PREDECESSOR;new='a'*40
        current=dict(workflow_id=7,display_title=a.PREFIX+'2 previous-51852422035',run_attempt=1)
        previous=dict(head_sha=old,status='completed',run_attempt=1,display_title=a.PREFIX+'1 previous-')
        prior=dict(namespace=a.NAMESPACE,attempt=1,source_run_id='51852422035',retryable=True,
            status='failure',repository='owner/repo',code_commit=old,experimental_attempt_consumed=True)
        comparison=dict(base_commit={'sha':old},files=[dict(filename='src/paper2/prototype/calibration.py',status='modified')])
        def api(path):return comparison if '/compare/' in path else dict(workflow_runs=[])
        env=dict(GITHUB_RUN_ID='60000000000',GITHUB_SHA=new,GITHUB_REPOSITORY='owner/repo')
        with tempfile.TemporaryDirectory() as td,patch.dict(a.os.environ,env),patch.object(a.remote,'run_info',side_effect=[current,previous]),patch.object(a.remote,'api',side_effect=api),patch.object(a,'sealed_download',return_value=prior):
            accepted=a.authorize(Path(td),2,'51852422035')
            self.assertEqual(a.load(td,2)['attempt'],2)
            self.assertEqual(accepted['sizing_change']['old_bundle_commit'],old)
            replay.verify_files(Path(td)/'capture-sizing-change','RESULT_MANIFEST.json')
        # A consumed attempt 2 at ANY bundle cannot be redispatched as a third.
        with tempfile.TemporaryDirectory() as td,patch.dict(a.os.environ,env),patch.object(a.remote,'run_info',return_value=current),patch.object(a.remote,'api',return_value=dict(workflow_runs=[dict(id=59999999999,display_title=a.PREFIX+'2 previous-51852422035',status='completed',conclusion='success')])):
            with self.assertRaisesRegex(ValueError,'third attempt'):a.authorize(Path(td),2,'51852422035')

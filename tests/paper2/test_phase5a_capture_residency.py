"""I/O-only bounds and unchanged evidence; all expected numbers are literal."""
from tests.paper2._provenance import setUpModule,tearDownModule
import json,os,struct,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from src.paper2.prototype import stage_capture as s,capture_residency as r,capture_capacity as c,gc_control as g,replay


class Residency(unittest.TestCase):
    def test_raw_records_and_timing_bytes_identical_at_chunk_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for controlled in (False,True):
                directory=root/str(controlled);directory.mkdir()
                with patch.object(r,'CHUNK',65536),patch.dict(os.environ,{'PAPER2_CAPTURE_TIMERS':'1'}),patch.object(s.time,'monotonic_ns',return_value=123):
                    recorder=s.Recorder(directory,2000,{},residency_control=controlled)
                    for i in range(2000):recorder.append(i,s.E['release'],s.F['loop'],job=i)
                    recorder.finish(True)
            for name in ('stages.bin','capture-timings.bin','stages.json'):
                self.assertEqual((root/'False'/name).read_bytes(),(root/'True'/name).read_bytes(),name)
            # Explicit timing samples exercise several view boundaries without
            # relying on machine-dependent timer values.
            for controlled in (False,True):
                directory=root/('timing-'+str(controlled));directory.mkdir()
                with patch.object(r,'CHUNK',65536):
                    timings=s.CaptureTimings(directory,20000,controlled)
                    for i in range(20000):timings.append(i+1)
                    self.assertEqual(sum(timings),200010000);timings.close()
            self.assertEqual((root/'timing-False/capture-timings.bin').read_bytes(),(root/'timing-True/capture-timings.bin').read_bytes())

    def test_commit_count_overflow_and_partial_recovery_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            recorder=s.Recorder(td,2,{})
            recorder.append(1,s.E['release'],s.F['loop'])
            original=recorder.map.pack
            def fail_row(fmt,offset,*values):
                if offset>=24:raise OSError('synthetic row write failure')
                return original(fmt,offset,*values)
            with patch.object(recorder.map,'pack',side_effect=fail_row):
                with self.assertRaisesRegex(OSError,'row write'):recorder.append(2,s.E['release'],s.F['loop'])
            self.assertEqual(recorder.count,1)
            self.assertEqual(recorder.map.unpack('<Q',8),(1,))
            recorder.append(2,s.E['release'],s.F['loop'])
            with self.assertRaises(s.CaptureOverflow):recorder.append(3,s.E['release'],s.F['loop'])
            recorder.preserve();self.assertEqual(len(list(s.rows(td,allow_partial=True))),2)
            recorder.finish(False)
            self.assertTrue((Path(td)/'capture-residency.json').exists())

    def test_two_gigabytes_of_rows_keep_resident_views_bounded(self):
        # 20,000,000 fixed-width rows * 112 = 2,240,000,000 B (>2 GiB).
        # Bulk writes use exactly the production sliding view/commit header.
        count=20000000;row=s.ROW.pack(1,s.E['release'],s.F['loop'],*([-1]*11))
        rows_per_chunk=r.CHUNK//112;payload=row*rows_per_chunk
        peak_resident=peak_mapped=0
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'stages.bin'
            with path.open('x+b') as file:
                file.truncate(24+count*112);mapping=r.CaptureMap(file)
                mapping.pack(s.HEADER,0,s.MAGIC,0,count);written=0
                while written<count:
                    n=min(rows_per_chunk,count-written)
                    mapping.write(24+written*112,payload if n==rows_per_chunk else row*n)
                    written+=n;mapping.pack('<Q',8,written)
                    peak_resident=max(peak_resident,mapping.resident_bytes())
                    peak_mapped=max(peak_mapped,mapping.mapped_bytes)
                    self.assertLessEqual(peak_resident,r.STAGE_WINDOW)
                    self.assertLessEqual(peak_mapped,r.STAGE_WINDOW)
                self.assertGreater(mapping.chunks_released,30);mapping.close()
                file.seek(0);self.assertEqual(s.HEADER.unpack(file.read(24)),(s.MAGIC,count,count))
                file.seek(24+(count-1)*112);self.assertEqual(file.read(112),row)
            self.assertEqual(path.stat().st_size,2240000024)
        print('RESIDENCY_RECEIPT '+json.dumps(dict(rows=count,row_bytes=2240000000,peak_resident_view_bytes=peak_resident,
            peak_mapped_bytes=peak_mapped,stage_window_bytes=r.STAGE_WINDOW,
            measurement='QueryWorkingSetEx of active file views on Windows; mincore on Linux')),flush=True)

    def test_preflight_uses_bounded_residency_not_extent_or_expected_density(self):
        memory=dict(rss_bytes={'1':4*c.GIB},available_bytes=64*c.GIB,total_bytes=64*c.GIB)
        disk=type('Disk',(),{'free':1000*c.GIB})()
        with tempfile.TemporaryDirectory() as td,patch.object(g,'memory_snapshot',return_value=memory),patch.object(c.shutil,'disk_usage',return_value=disk):
            value=c.preflight(Path(td)/'fit',dict(rows=61276211),expected_rows=18924200)
            self.assertEqual(value['extents']['total_bytes'],8958174424)
            self.assertEqual(value['process_budget_bytes'],4*c.GIB+512*1024**2)
            self.assertEqual(value['status'],'PASS')
            # A low expected write count never excuses excessive RSS baseline.
            memory['rss_bytes']={'1':12*c.GIB-512*1024**2+1}
            with self.assertRaisesRegex(ValueError,'process memory bound'):c.preflight(Path(td)/'fail',dict(rows=61276211),expected_rows=1)
            replay.verify_files(Path(td)/'fail/capture-preflight','RESULT_MANIFEST.json')
            self.assertEqual(replay.read(Path(td)/'fail/capture-preflight/result.json')['status'],'INVALID')
            self.assertFalse((Path(td)/'fail/stages.bin').exists())

    def test_scoped_prior_guard_evidence_and_unknown_path_refused(self):
        for k,path in ((1,'cycle'),(2,'cycle'),(3,'finite-policy')):
            value=c.baseline_evidence(dict(backend='ml_dsa_44',k=k,path=path))
            self.assertEqual(value['status'],'MEASURED attempt-2 total RSS upper bound')
            self.assertGreater(value['bytes'],0)
        # Author 2026-12-26 supplies measured/scaled k2 prototype evidence;
        # an actually undocumented path must still be refused.
        self.assertEqual(c.baseline_evidence(dict(backend='ml_dsa_44',k=2,path='undocumented'))['status'],'NOT RECORDED')
        memory=dict(rss_bytes={'1':1000},available_bytes=64*c.GIB,total_bytes=64*c.GIB)
        with tempfile.TemporaryDirectory() as td,patch.object(g,'memory_snapshot',return_value=memory),patch.object(c.shutil,'disk_usage',return_value=type('Disk',(),{'free':1000*c.GIB})()):
            with self.assertRaisesRegex(ValueError,'baseline NOT RECORDED'):
                c.preflight(Path(td)/'missing',dict(rows=1,backend='ml_dsa_44',k=2,path='undocumented'))
            accepted=c.preflight(Path(td)/'accepted',dict(rows=1,backend='ml_dsa_44',k=2,path='cycle'))
            self.assertEqual(accepted['historical_baseline']['status'],'MEASURED attempt-2 total RSS upper bound')
            self.assertEqual(accepted['measured_preallocation_rss_bytes'],1000)

    def test_window_start_sampled_peak_and_end_are_flushed(self):
        from src.paper2.prototype.progress import Progress
        samples=[dict(parent_pid=1,rss_bytes={'1':x,'2':50},available_bytes=free,total_bytes=32*c.GIB)
                 for x,free in ((100,10*c.GIB),(300,9*c.GIB),(200,11*c.GIB))]
        with tempfile.TemporaryDirectory() as td,patch.object(g,'memory_snapshot',side_effect=samples):
            progress=Progress(td);sampler=g.MemorySampler(progress,td,[2])
            sampler.start();sampler.sample(force=True);sampler.finish();progress.close()
            rows=[json.loads(line) for line in (Path(td)/'progress.jsonl').read_text().splitlines()]
            summary=next(x for x in rows if x['phase']=='memory_window')
            self.assertEqual(summary['peak_rss_bytes'],{'1':300,'2':50})
            self.assertEqual(summary['minimum_available_bytes'],9*c.GIB)
            self.assertEqual(summary['start']['rss_bytes']['1'],100)
            self.assertEqual(summary['end']['rss_bytes']['1'],200)
            self.assertIn('memory_start',[x['phase'] for x in rows]);self.assertIn('memory_end',[x['phase'] for x in rows])

"""Locked author arithmetic and D3 handling; no new scientific thresholds."""
import copy,hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from src.paper2.prototype import production as p,replay,g3_decision as d,run7_authority as a,capture_capacity as c,gc_control as g
from src.paper2.prototype.cycle_protocol import cold_cycle_reference


class Run7Legacy(unittest.TestCase):
    def refs(self,dispatcher):
        return {b:{k:cold_cycle_reference(k,dict(admission=.001,block_tx=.001,block_sig=.001),dispatcher,1)
            for k in (1,2)} for b in ('xmss','ml_dsa_44')}

    def test_secondary_ineligible_does_not_abort_primary_plan_or_affect_verdict(self):
        with patch.object(p,'generate_workload',return_value=dict(transactions=['a'],blocks=['b'])):
            cells,rows,_=p.plan(self.refs(.0006247638024193548),'7X')
        self.assertGreater(cells[16]['dispatcher_utilisation'],.5)
        self.assertTrue(rows);self.assertNotIn(16,{r['cell_id'] for r in rows})
        index=dict(cells=[cells[0],cells[16]],cell_ids=[0,16],runs=[],excluded_cells=[],source_run_id='s',code_commit='c')
        result=d.gather_records(index,[])
        self.assertEqual(result['secondary_regime'][0]['category'],'INELIGIBLE')
        self.assertAlmostEqual(result['secondary_regime'][0]['planned_load'],.6968821748145013)
        self.assertEqual(result['secondary_regime'][0]['guard'],.5)
        self.assertEqual(result['failures'],[])

    def test_eligible_secondary_runs_at_registered_rate_once(self):
        with patch.object(p,'generate_workload',return_value=dict(transactions=['a'],blocks=['b'])):
            _,rows,_=p.plan(self.refs(.0001),'7X')
        secondary=[r for r in rows if r['cell_id']==16]
        self.assertEqual(len(secondary),1);self.assertEqual(secondary[0]['replicate'],0)
        self.assertEqual(secondary[0]['cell']['rate'],1115.433019832252)

    def test_secondary_prototype_invariant_still_fails_g3(self):
        cell=dict(role='secondary',dispatcher_utilisation=.1)
        run=dict(run_id='secondary-regime',cell_id=16,replicate=0,manifest_sha256='h')
        index=dict(cells=[cell],cell_ids=[16],runs=[run],excluded_cells=[],source_run_id='s',code_commit='c')
        record=dict(run_id='secondary-regime',cell_id=16,replicate=0,input_sha256='h',source_run_id='s',code_commit='c',
                    prototype=dict(violations=[dict(check='synthetic invariant')]))
        result=d.gather_records(index,[record]);self.assertEqual(result['verdict'],'FAIL')
        self.assertEqual(result['failures'][0]['check'],'prototype invariant')

    def test_author_selection_is_sealed_invalid_receipt_without_changing_q7(self):
        with self.assertRaisesRegex(ValueError,'unknown production purpose'):p.prepare('.', '7X',purpose='unrecognised')
        with tempfile.TemporaryDirectory() as td:
            value=a.write_selection(td)
            self.assertEqual(value['model'],'legacy');self.assertEqual(value['q7_verdict'],'INVALID')
            self.assertEqual(value['q7_attempt'],2)
            self.assertEqual(value,a.verify_selection(Path(td)/'legacy-selection'))
            bad=copy.deepcopy(value);bad['model']='explicit'
            replay.save(Path(td)/'legacy-selection/result.json',bad);replay.seal(Path(td)/'legacy-selection','RESULT_MANIFEST.json')
            with self.assertRaisesRegex(ValueError,'unapproved'):a.verify_selection(Path(td)/'legacy-selection')

    def test_registered_seed_ledger_and_rehearsal_disjointness(self):
        value=a.seed_ledger();self.assertEqual(value,a.seed_ledger());self.assertEqual(value['overlap_count'],0)
        # Locked pre-fix JSON bytes: only tuple/list representation changed.
        self.assertEqual(hashlib.sha256((json.dumps(value,separators=(',',':'))+'\n').encode()).hexdigest(),
                         'f8bca85c200b039d8eb1af177cf6714565ad7b68617a84d96d2e025305a05c62')
        self.assertTrue(any(e['identity']=='paper2-g3-cycle-secondary-regime' for e in value['entries']))
        cell=dict(backend='xmss',k=2,rho_cold=.85,rate=10,period=12.8)
        self.assertEqual(p.parameters(cell,0,'validation'),p.group_parameters(cell,0))
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(a.write_ledger(td),a.verify_ledger(td))

    def test_role_matched_bounds_and_host_margin_hand_values(self):
        allocation=dict(backend='ml_dsa_44',k=2,path='prototype',rows=1,admissions=125615)
        value=c.baseline_evidence(allocation)
        self.assertEqual(value['dispatcher_bytes'],6881387086)
        self.assertEqual(value['worker_bytes'],64770705)
        self.assertEqual(value['host_bytes'],7010928496)
        memory=dict(rss_bytes={'1':1000},available_bytes=10686599168,total_bytes=16715862016)
        disk=type('Disk',(),{'free':1000*c.GIB})()
        with tempfile.TemporaryDirectory() as td,patch.object(g,'memory_snapshot',return_value=memory),patch.object(c.shutil,'disk_usage',return_value=disk):
            result=c.preflight(td,allocation)
        self.assertEqual(result['process_budget_bytes'],7418257998)
        self.assertEqual(result['worker_budget_bytes'],601641617)
        self.assertEqual(result['host_margin_bytes'],991316112)

    def test_documented_baseline_source_required_and_unknown_refused(self):
        value=json.loads(c.MEMORY_RECEIPT.read_bytes());value['entries']['ml_dsa_44/2/prototype']['sources']=[]
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/'receipt.json';path.write_text(json.dumps(value))
            with patch.object(c,'MEMORY_RECEIPT',path):
                with self.assertRaisesRegex(ValueError,'documented measured baseline source'):
                    c.baseline_evidence(dict(backend='ml_dsa_44',k=2,path='prototype'))
        self.assertEqual(c.baseline_evidence(dict(backend='ml_dsa_44',k=2,path='unknown'))['status'],'NOT RECORDED')

    def test_report_only_support_gap_and_no_explicit_selection(self):
        original=dict(backend='xmss',k=2,rate=10,period=12.8,cycle_means={'admission':.001},
            primary_cycle_samples='primary.csv',held_out_cycle_samples='held.csv',
            primary_dispatcher_tables='primary-table',held_out_dispatcher_tables='held-table')
        legacy=a.legacy_packet_cell(original)
        self.assertEqual(set(original)-set(legacy),{'primary_dispatcher_tables','held_out_dispatcher_tables'})
        self.assertEqual(legacy,{k:original[k] for k in ('backend','k','rate','period','cycle_means','primary_cycle_samples','held_out_cycle_samples')})
        self.assertEqual(original['primary_dispatcher_tables'],'primary-table')
        info=dict(exact_size_support=dict(block_sizes=[105,128,154],slots={slot:dict(support={
            'block_arrival':{'128':['valid'],'154':['valid']},'acceptance':{'105':['valid'],'128':['valid']}})
            for slot in ('primary','held_out')}))
        result=a.support_audit(info)
        self.assertTrue(result['report_only'])
        self.assertEqual(result['slots']['primary']['block_arrival']['missing_sizes'],[105])
        self.assertEqual(result['slots']['held_out']['acceptance']['missing_sizes'],[154])

    def test_fixed_author_caps_and_legacy_replay_timeout(self):
        from src.paper2.prototype.run7_projection import qualify
        cell=dict(backend='xmss',k=1,period=1)
        rows=[dict(run_id='r',cell_id=0,cell=cell,transactions=100)]
        groups={'g':dict(cell=cell,messages=101,transactions=100)}
        projection=p.projection(rows,groups,['xmss'],validation=True)
        self.assertEqual(projection['signing']['xmss']['cap_seconds'],5600)
        result=qualify(projection,rows,groups,['xmss'])
        self.assertTrue(result['passed']);self.assertEqual(result['replay'][0]['models'],['legacy'])
        self.assertEqual(result['replay'][0]['timeout_minutes'],60)
        self.assertGreater(result['transport']['disk_threshold_bytes'],projection['transport']['disk_threshold_bytes'])


if __name__=='__main__':unittest.main()

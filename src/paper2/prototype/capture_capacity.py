"""Engineering-only capture sizing; catalogue counts and scientific inputs stay unchanged."""
import json,math,shutil,time
from pathlib import Path

BASE=8192
GIB=1024**3
OBSERVED_ZIP_RATIO=7339564818/577707008
OBSERVED_METADATA_RATIO=7339564818/6076037712
OBSERVED_PER_WORKER_RATE={'xmss':2938,'ml_dsa_44':7018}
# Observed total-RSS peaks are conservative sampled baseline upper bounds;
# never subtract file length from RSS. See the retained baseline receipts.
BASELINES={
    ('xmss',1,'occupancy'):134565888,('xmss',2,'occupancy'):231923712,('xmss',3,'occupancy'):330428416,
    ('xmss',1,'finite-policy'):92758016,('xmss',2,'finite-policy'):120119296,('xmss',3,'finite-policy'):149663744,
    ('xmss',1,'cycle'):1775112192,('xmss',2,'cycle'):3497799680,
    ('xmss',1,'prototype'):2387374080,('xmss',2,'prototype'):4305903616,
    ('ml_dsa_44',1,'occupancy'):272211968,('ml_dsa_44',2,'occupancy'):507740160,('ml_dsa_44',3,'occupancy'):665399296,
    ('ml_dsa_44',1,'finite-policy'):134897664,('ml_dsa_44',2,'finite-policy'):204730368,
    ('ml_dsa_44',1,'prototype'):4378636288,
}
MEMORY_RECEIPT=Path(__file__).with_name('run7-memory-baselines.json')


def measured_baseline(allocation):
    """Authorised role-matched bounds; no mapped/file bytes are subtracted."""
    import hashlib
    from fractions import Fraction
    raw=MEMORY_RECEIPT.read_bytes();doc=json.loads(raw)
    key='/'.join(str(allocation.get(k)) for k in ('backend','k','path'))
    item=doc['entries'].get(key)
    if item is None:return None
    if (not doc.get('authority') or doc.get('source_run_id')!='51918523930' or
            not item.get('sources') or any(not s.get('source') or len(s.get('sha256',''))!=64 for s in item['sources'])):
        raise ValueError('documented measured baseline source required')
    parent,worker=item['dispatcher_bytes'],item['worker_bytes']
    if 'roles' in item:
        n=max(item['target_N'],allocation.get('admissions',item['target_N']))
        values=[math.ceil(max(Fraction(r['scaled_term_fraction'])*n/item['target_N'],
                             Fraction(str(r['absolute_floor_bytes'])))) for r in item['roles']]
        parent,worker=values
    return dict(status=item['status'],bytes=parent,dispatcher_bytes=parent,worker_bytes=worker,
                host_bytes=parent+allocation['k']*worker,source=doc['authority'],
                receipt_sha256=hashlib.sha256(raw).hexdigest(),evidence=item,
                convention=doc['convention'])


def baseline_evidence(allocation):
    measured=measured_baseline(allocation)
    if measured is not None:return measured
    key=(allocation.get('backend'),allocation.get('k'),allocation.get('path'))
    if key in BASELINES:
        return dict(status='observed total-RSS upper bound; no file-length subtraction',bytes=BASELINES[key],
                    source='attempt 1 retained memory receipts / diagnostic v5 retained memory receipts')
    if key[0] in (None,'sleep'):
        return dict(status='live pre-allocation sample; synthetic or unspecified context',bytes=None)
    return dict(status='NOT RECORDED',bytes=None)


def probe_bound(window_s,k,minimum_ns):
    if (not math.isfinite(window_s) or window_s<=0 or isinstance(k,bool) or
            not isinstance(k,int) or k<1 or not math.isfinite(minimum_ns) or minimum_ns<=0):
        raise ValueError('positive probe window, workers and measured minimum required')
    rate=k*1e9/minimum_ns
    return dict(kind='PROBE',window_s=window_s,k=k,minimum_ns=minimum_ns,
        send_rate_bound=rate,rows_per_send_max=19,safety_factor=2,fixed_base=BASE,
        rows=math.ceil(window_s*rate*19*2)+BASE)


def extents(rows):
    return dict(stage_bytes=24+112*rows,timer_bytes=16+8*(4*rows+280*60*1000),
                total_bytes=40+144*rows+134400000)


def calibration_projection(backends=('xmss','ml_dsa_44')):
    # Full plan: 9 occupancy windows, 18 finite policy probes, up to 12 cycle
    # windows and 6 selected donor copies per backend. 12 seconds per window.
    detail={}
    for backend in backends:
        rate=OBSERVED_PER_WORKER_RATE.get(backend)
        if rate is None:continue
        occupancy=216*rate*19*112
        cycles_and_copies=324*rate*40*112
        # Planning pilot: 256 arrivals + 256 tx proofs + two block signatures.
        # Exact Poisson catalogue counts are checked before each finite probe.
        probes=18*(256+256+2)*40*112
        raw=math.ceil((occupancy+cycles_and_copies+probes)*OBSERVED_METADATA_RATIO*1.25)
        detail[backend]=dict(occupancy_stage_bytes=occupancy,cycle_and_donor_stage_bytes=cycles_and_copies,
            policy_probe_stage_bytes=probes,raw_bytes=raw,compressed_bytes=math.ceil(raw/OBSERVED_ZIP_RATIO),
            per_worker_rate=rate)
    return dict(raw_bytes=sum(d['raw_bytes'] for d in detail.values()),
        compressed_bytes=sum(d['compressed_bytes'] for d in detail.values()),backends=detail,
        basis='attempt 1 whole-window/measurement peak worker rates rounded up; 19 occupancy and 40 catalogue rows/send; full replacement/donor plan; measured metadata ratio and 25% margin; measured ZIP ratio is a projection, not a guarantee')


def summarize(values):
    values=sorted(values)
    if not values or values[0]<=0:raise ValueError('INVALID: pilot primitive clock did not advance')
    n=len(values)
    return dict(count=n,min_ns=values[0],p01_ns=values[max(0,math.ceil(.01*n)-1)],
        median_ns=(values[(n-1)//2]+values[n//2])/2,max_ns=values[-1])


def measure_pilot(corpus_path):
    from .backends import Verifier
    from .corpus import signed_parts
    from . import replay
    path=Path(corpus_path);doc=json.loads(path.read_bytes());v=Verifier(doc['backend']);samples={}
    try:
        for family,entries in (('transaction',doc['transactions'].values()),('block',doc['blocks'].values())):
            values=[]
            for entry in entries:
                parts=signed_parts(entry);v.register(parts[2]);prepared=v.prepare(*parts)
                try:
                    start=time.monotonic_ns();valid=v.primitive(prepared);elapsed=time.monotonic_ns()-start
                finally:v.release(prepared)
                if not valid:raise ValueError('INVALID: pilot verification failed before sizing')
                values.append(elapsed)
            samples[family]=summarize(values)
    finally:v.close()
    value=dict(schema='paper2-pilot-primitive-timing-v1',backend=doc['backend'],
        corpus_sha256=replay.sha256_file(path),clock='monotonic_ns',registration_included=False,
        preparation_included=False,signature_types=samples,
        minimum_ns=min(s['min_ns'] for s in samples.values()))
    replay.save(path.with_suffix('.timing.json'),value)
    return value


def pilot(corpus_path):
    from . import replay
    path=Path(corpus_path);receipt=path.with_suffix('.timing.json')
    value=replay.read(receipt) if receipt.is_file() else measure_pilot(path)
    if value['corpus_sha256']!=replay.sha256_file(path):raise ValueError('pilot timing corpus hash mismatch')
    if value['minimum_ns']!=min(v['min_ns'] for v in value['signature_types'].values()):
        raise ValueError('pilot timing minimum mismatch')
    return value


def fixture_identity_forbidden(directory):
    """A fixture dependency cannot authorise a workflow or ledger-bound run."""
    import os
    purpose=os.environ.get('PURPOSE','').lower()
    namespace=os.environ.get('PAPER2_CAPTURE_NAMESPACE','').lower()
    if (purpose=='validation' or purpose.startswith('paper2-g3') or
            namespace.startswith('paper2-g3') or os.environ.get('PART') in ('7X','7M')):
        return True
    directory=Path(directory).resolve()
    candidates=[directory,*directory.parents]
    if os.environ.get('G3_ROOT'):candidates.append(Path(os.environ['G3_ROOT']).resolve())
    return any((p/name).exists() for p in candidates
               for name in ('SEED_LEDGER.json','control/SEED_LEDGER.json'))


def preflight(directory,allocation,expected_rows=None):
    """Seal PASS/INVALID before allocating; resident memory guards remain active."""
    from . import replay,gc_control
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True)
    from .capture_residency import STAGE_WINDOW,TIMING_WINDOW,MARGIN
    extent=extents(allocation['rows']);memory=gc_control.memory_snapshot()
    current=max(memory['rss_bytes'].values(),default=0)
    historical=baseline_evidence(allocation)
    baseline=max(current,historical['bytes'] or 0)
    resident=STAGE_WINDOW+TIMING_WINDOW
    budget=baseline+resident+MARGIN
    host_baseline=max(sum(memory['rss_bytes'].values()),historical.get('host_bytes',baseline))
    host_budget=host_baseline+resident+MARGIN
    reserve=calibration_projection()
    anchor=next((p.parent for p in directory.parents if p.name=='calibration'),directory.parent)
    present=sum(p.stat().st_size for p in anchor.rglob('*') if p.is_file())
    disk_threshold=math.ceil(1.5*(extent['total_bytes']+max(0,reserve['raw_bytes']-present)))
    free=shutil.disk_usage(directory).free
    failures=[]
    if (historical.get('source','').upper().startswith('TEST FIXTURE') and
            fixture_identity_forbidden(directory)):
        failures.append('TEST FIXTURE baseline forbidden for workflow or ledger identity')
    if historical['status']=='NOT RECORDED':failures.append('baseline NOT RECORDED')
    if budget>=12*GIB:failures.append('process memory bound')
    if historical.get('worker_bytes',0)+resident+MARGIN>=12*GIB:failures.append('worker process memory bound')
    if memory['available_bytes']<=host_budget+2*GIB:failures.append('host available memory')
    if free<disk_threshold:failures.append('disk preflight')
    written=expected_rows if expected_rows is not None else allocation['rows']//2
    result=dict(schema='paper2-capture-sizing-v1',status='INVALID' if failures else 'PASS',
        allocation=allocation,extents=extent,expected_stage_bytes=24+112*written,
        expected_timer_bytes=16+32*written+134400000,memory=memory,process_headroom_bytes=MARGIN,
        historical_baseline=historical,measured_preallocation_rss_bytes=current,baseline_budget_bytes=baseline,
        stage_residency_window_bytes=STAGE_WINDOW,timing_residency_window_bytes=TIMING_WINDOW,
        process_budget_bytes=budget,process_margin_bytes=12*GIB-budget,
        host_baseline_bytes=host_baseline,host_budget_bytes=host_budget,
        worker_budget_bytes=historical.get('worker_bytes',0)+resident+MARGIN,
        host_margin_bytes=memory['available_bytes']-host_budget-2*GIB,
        host_budget_note='conservative: includes baseline again although available already excludes it',
        disk_free_bytes=free,disk_threshold_bytes=disk_threshold,failures=failures,
        calibration_projection=reserve,unused_mmap_extent_is_not_written=True)
    target=directory/'capture-preflight';target.mkdir(exist_ok=False)
    replay.save(target/'result.json',result);replay.seal(target,'RESULT_MANIFEST.json')
    if failures:raise ValueError('INVALID: capture sizing preflight: '+', '.join(failures))
    return result

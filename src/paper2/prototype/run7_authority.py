"""Author-selected legacy route after final INVALID Q7; never alters Q7."""
import argparse,hashlib,json
from pathlib import Path
from . import replay
from .rehearsal_v2 import validation_identities,identities,digest
from src.paper2.model.service_times import STREAM_NAMES,derive_seed

AUTHORITY=Path(__file__).with_name('run7-legacy-authority.json')
READER='b499e9d566af491816fa8ac9d80ddcc30b3a0422becb60259e9746adc7262180'


def selection():
    raw=AUTHORITY.read_bytes();doc=json.loads(raw)
    q7_raw=doc['q7_result_bytes'].encode();seal_raw=doc['q7_manifest_bytes'].encode()
    seal=json.loads(seal_raw);q7=json.loads(q7_raw)
    expected=next(r['sha256'] for r in seal['files'] if r['path']=='result.json')
    if (hashlib.sha256(seal_raw).hexdigest()!=doc['q7_manifest_sha256'] or
            hashlib.sha256(q7_raw).hexdigest()!=expected or q7['verdict']!='INVALID' or
            q7['attempt']!=2 or q7['reader_source_sha256']!=READER or
            replay.sha256_file(Path(__file__).with_name('rehearsal_v2_q7.py'))!=READER or
            doc.get('model')!='legacy' or doc.get('author_decision_date')!='2026-12-26' or
            doc.get('source_arm_run_id')!='51918523930' or doc.get('source_replay_run_id')!='51963110696'):
        raise ValueError('author legacy-selection evidence mismatch')
    return dict(schema='paper2-run7-author-legacy-selection-v1',model='legacy',
        authority_sha256=hashlib.sha256(raw).hexdigest(),q7_manifest_sha256=doc['q7_manifest_sha256'],
        q7_verdict='INVALID',q7_attempt=2,source_arm_run_id=doc['source_arm_run_id'],
        source_replay_run_id=doc['source_replay_run_id'],author_decision_date=doc['author_decision_date'],
        basis='Author decision after final INVALID; no Q7 selection fabricated; latency gap is a limitation; exact-size support failure is a finding.')


def write_selection(root):
    target=Path(root)/'legacy-selection'
    if target.exists():return verify_selection(target)
    target.mkdir(parents=True)
    replay.save(target/'result.json',selection());replay.seal(target,'RESULT_MANIFEST.json')
    return verify_selection(target)


def verify_selection(directory):
    replay.verify_files(directory,'RESULT_MANIFEST.json')
    value=replay.read(Path(directory)/'result.json')
    if value!=selection():raise ValueError('unapproved production model selection')
    return value


def seed_ledger():
    # Registered identities are unchanged; attempts deliberately reuse them.
    domains=sorted(set(validation_identities()))
    historic=[]
    for namespace in ('paper2-g3-rehearsal-v1','paper2-g3-rehearsal-v2'):
        historic.extend(identities(namespace))
        if namespace.endswith('v1'):
            # V1 used the original suffixed cycle identities, not the v2 mapping.
            for b in ('xmss','ml_dsa_44'):
                for k in (1,2):
                    for family in ('backlog','traffic'):
                        historic.append((f'paper2-cycle-{family}-{b}{k}'+namespace,0,'v1 calibration'))
    old={derive_seed(i,s,r) for i,r,_ in historic for s in STREAM_NAMES}
    entries=[]
    for i,r,purpose in domains:
        for stream in STREAM_NAMES:
            seed=derive_seed(i,stream,r)
            if seed in old:raise ValueError('run7/rehearsal seed overlap')
            entries.append(dict(identity=i,replicate=r,stream=stream,seed=str(seed),purpose=purpose))
        for stream in ('corpus-identity','dispatcher-cost-identity'):
            entries.append(dict(identity=i,replicate=r,stream=stream,identity_sha256=digest([i,r,stream]),purpose=purpose))
    return dict(schema='paper2-run7-seed-ledger-v1',namespace='registered run7 identities unchanged',
        entries=entries,rehearsal_domains=[list(row) for row in historic],rehearsal_attempts=[1,2],overlap_count=0,
        rehearsal_seed_digest=digest(sorted(map(str,old))),
        operational_attempts='same identities; fresh host calibration; no failed-attempt samples reused',
        signing_setup='native randomness; no signing material in ledger')


def write_ledger(root):
    root=Path(root);value=seed_ledger()
    replay.save(root/'SEED_LEDGER.json',value)
    (root/'SEED_LEDGER.sha256').write_text(replay.sha256_file(root/'SEED_LEDGER.json')+'\n')
    return value


def verify_ledger(root):
    root=Path(root);value=replay.read(root/'SEED_LEDGER.json')
    if ((root/'SEED_LEDGER.sha256').read_text().strip()!=replay.sha256_file(root/'SEED_LEDGER.json') or
            value!=seed_ledger()):raise ValueError('run7 seed ledger mismatch')
    return value


def support_receipt(packet,ref):
    """Report-only exact-size coverage; never selects or runs the explicit model."""
    from . import dispatcher_tables
    packet=Path(packet);info=replay.read(packet/'info.json');slots={}
    config=replay.read(packet/'config.json')
    sizes=[len(b['tx_ids']) for b in config['blocks']]
    for slot in dispatcher_tables.SLOTS:
        directory=Path(ref[slot+'_dispatcher_tables'])
        replay.verify_files(directory,'COST_MANIFEST.json');table=replay.read(directory/'tables.json')
        if (table['backend'],table['k'],table['slot'])!=(info['backend'],info['cell']['k'],slot):
            raise ValueError('support audit calibration identity mismatch')
        slots[slot]=dict(table_sha256=replay.sha256_file(directory/'tables.json'),
            manifest_sha256=replay.sha256_file(directory/'COST_MANIFEST.json'),support=table['support'])
    return dict(schema='paper2-exact-size-support-report-v1',report_only=True,model='legacy',
        block_sizes=sizes,slots=slots)


def legacy_packet_cell(cell):
    """Keep calibration table paths out of the empirical replay handoff.

    The report-only support receipt carries their seals instead. Every rate,
    capacity, policy, validity and service field is retained unchanged.
    """
    return {k:v for k,v in cell.items() if k not in ('primary_dispatcher_tables','held_out_dispatcher_tables')}


def support_audit(info):
    receipt=info['exact_size_support'];out={}
    for slot,value in receipt['slots'].items():
        out[slot]={family:dict(checked=len(receipt['block_sizes']),
            missing_sizes=sorted({n for n in receipt['block_sizes'] if str(n) not in value['support'].get(family,{})}),
            unsupported_blocks=sum(str(n) not in value['support'].get(family,{}) for n in receipt['block_sizes']))
            for family in ('block_arrival','acceptance')}
    return dict(report_only=True,slots=out,limitation='Exact-size calibration support; no extrapolation; legacy simulations unaffected.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);a=p.parse_args()
    write_selection(a.root);write_ledger(a.root)

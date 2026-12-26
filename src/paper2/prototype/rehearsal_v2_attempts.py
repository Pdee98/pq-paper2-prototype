"""Two-attempt DIAGNOSTIC authorisation from sealed repository evidence."""
import argparse
import json
import os
from pathlib import Path
from . import replay,remote_authorization as remote

NAMESPACE='paper2-g3-rehearsal-v2'
PREFIX='Paper2 DIAGNOSTIC rehearsal v2 attempt-'
SELF_TEST_STEP='Runner self-tests with visible failure evidence'
AUTH_STEP='Authorise exactly the first or second diagnostic attempt'
LEDGER_STEP='Enumerate and seal all v2 seed domains before any signing'
CAPACITY_PREDECESSOR='573e4d919103a08e31cc18ada20073320fb36c7a'
CAPACITY_CHANGE_PATHS={
    'src/paper2/prototype/capture_capacity.py',
    'src/paper2/prototype/capture_residency.py','src/paper2/prototype/gc_control.py',
    'src/paper2/prototype/runtime.py','tests/paper2/test_phase5a_capture_residency.py',
    'src/paper2/prototype/calibration.py','src/paper2/prototype/stage_capture.py',
    'src/paper2/prototype/production.py','src/paper2/prototype/transport_budget.py',
    'src/paper2/prototype/rehearsal_v2.py','src/paper2/prototype/rehearsal_v2_attempts.py',
    'tests/paper2/test_phase5a_capture_capacity.py','tests/paper2/test_phase5a_deviation9_capture.py',
    'BUNDLE_MANIFEST.json','BUNDLE_MANIFEST.sha256',
}


def sizing_change(root,old,new,previous_run):
    """Author's one cross-bundle exception; seal the authenticated exact diff."""
    import hashlib
    if str(previous_run)!='51852422035' or old!=CAPACITY_PREDECESSOR:
        raise ValueError('unapproved capture-sizing predecessor')
    repo=os.environ['GITHUB_REPOSITORY']
    comparison=remote.api(f'repos/{repo}/compare/{old}...{new}')
    files=comparison.get('files',[])
    if (comparison.get('base_commit',{}).get('sha')!=old or
            not files or any(f['filename'] not in CAPACITY_CHANGE_PATHS or
                f.get('status') not in ('modified','added') for f in files)):
        raise ValueError('cross-bundle diff is not limited to capture sizing')
    value=dict(schema='paper2-capture-sizing-change-v1',old_bundle_commit=old,
        new_bundle_commit=new,attempt_1_run_id=str(previous_run),repository=repo,
        authority='author capture-capacity repair; final attempt 2; no scientific change',
        changes=[dict(path=f['filename'],status=f['status'],additions=f.get('additions'),
            deletions=f.get('deletions'),blob_sha=f.get('sha'),
            patch_sha256=hashlib.sha256(f.get('patch','').encode()).hexdigest()) for f in files])
    directory=Path(root)/'capture-sizing-change';directory.mkdir(parents=True)
    replay.save(directory/'result.json',value);replay.seal(directory,'RESULT_MANIFEST.json')
    return value


def pre_ledger_failure(jobs,job_results):
    """Require authenticated step evidence; absent artifact alone proves nothing."""
    matches=[j for j in jobs.get('jobs',[]) if j.get('name')=='g3']
    if len(matches)!=1 or job_results.get('g3')!='failure':
        raise ValueError('cannot prove pre-ledger failure from authenticated jobs')
    job=matches[0];steps=job.get('steps',[])
    def one(name):
        found=[s for s in steps if s.get('name')==name]
        if len(found)!=1:raise ValueError('missing/ambiguous pre-ledger step evidence')
        return found[0]
    auth=one(AUTH_STEP);ledger=one(LEDGER_STEP);tests=one(SELF_TEST_STEP)
    if (job.get('conclusion')!='failure' or auth.get('conclusion')!='skipped' or
            ledger.get('conclusion')!='skipped' or tests.get('conclusion') not in ('failure','skipped') or
            not tests['number']<auth['number']<ledger['number'] or
            not any(s.get('conclusion')=='failure' and s.get('number',float('inf'))<=tests['number'] for s in steps)):
        raise ValueError('cannot prove failure before authorization and seed ledger')
    if any(job_results.get(n)!='skipped' for n in ('prepare-replay','replay','q7')):
        raise ValueError('downstream work exists in purported pre-ledger failure')
    return dict(phase='pre-ledger failure',experimental_attempt_consumed=False,
        classification='PRE-EXPERIMENT INFRASTRUCTURE FAILURE',
        explanation='pre-ledger failure, no experimental attempt consumed')


def validate(attempt,previous_run,previous=None):
    if isinstance(attempt,bool) or attempt not in (1,2):raise ValueError('only attempts 1 and 2 are permitted')
    if attempt==1:
        if previous_run:raise ValueError('attempt 1 cannot name a predecessor')
    elif (not previous_run or not previous or previous.get('namespace')!=NAMESPACE or
          previous.get('attempt')!=1 or str(previous.get('source_run_id'))!=str(previous_run) or
          previous.get('retryable') is not True or previous.get('status') not in ('failure','INVALID')):
        raise ValueError('attempt 2 requires sealed failure/INVALID evidence from attempt 1')
    return attempt


def sealed_download(run_id,name,destination):
    directory=remote.download(remote.exact(remote.artifacts(run_id),name),destination)
    replay.verify_files(directory,'RESULT_MANIFEST.json')
    return replay.read(directory/'result.json')


def authorize(root,attempt,previous_run=''):
    validate(attempt,previous_run,dict(namespace=NAMESPACE,attempt=1,source_run_id=previous_run,retryable=True,status='failure') if previous_run else None)
    root=Path(root);rid=os.environ['GITHUB_RUN_ID'];code=os.environ['GITHUB_SHA'];repo=os.environ['GITHUB_REPOSITORY']
    current=remote.run_info(rid)
    if current.get('run_attempt',1)!=1:raise ValueError('use explicit attempt 2; GitHub rerun jobs is not authorised')
    if not current['display_title'].startswith(PREFIX+str(attempt)+' '):raise ValueError('workflow attempt identity mismatch')
    # One execution per attempt and bundle. This prevents redispatching attempt
    # 1 or 2 to obtain an unregistered third measurement opportunity.
    page=1
    while True:
        runs=remote.api(f"repos/{repo}/actions/workflows/{current['workflow_id']}/runs?event=workflow_dispatch&per_page=100&page={page}")['workflow_runs']
        for run in runs:
            if not (int(run['id'])<int(rid) and run['display_title'].startswith(PREFIX+str(attempt)+' ')):continue
            if run.get('status')!='completed' or run.get('conclusion')!='failure':
                raise ValueError('this v2 attempt was already used; a third attempt is forbidden')
            prior_run=str(run['id'])
            receipt=sealed_download(prior_run,'paper2-v2-attempt-outcome-'+prior_run,root/('pre-ledger-'+prior_run))
            if (receipt.get('namespace')!=NAMESPACE or receipt.get('source_run_id')!=prior_run or
                    receipt.get('repository')!=repo or receipt.get('code_commit')!=code or
                    receipt.get('attempt')!=attempt or receipt.get('status')!='pre-ledger failure' or
                    receipt.get('experimental_attempt_consumed') is not False or receipt.get('retryable') is not False):
                raise ValueError('this v2 attempt was already used; a third attempt is forbidden')
            pre_ledger_failure(receipt['jobs'],receipt['job_results'])
        if len(runs)<100:break
        page+=1
    prior=None
    if attempt==2:
        info=remote.run_info(previous_run)
        if info.get('status')!='completed' or info.get('run_attempt',1)!=1 or not info['display_title'].startswith(PREFIX+'1 '):
            raise ValueError('predecessor is not completed attempt 1 of this bundle')
        prior=sealed_download(previous_run,'paper2-v2-attempt-outcome-'+previous_run,root/'prior-attempt')
        if prior.get('repository')!=repo or prior.get('code_commit')!=info['head_sha']:raise ValueError('prior attempt repository/commit mismatch')
        validate(attempt,previous_run,prior)
        if info['head_sha']!=code:
            if prior.get('experimental_attempt_consumed') is not True:
                raise ValueError('cross-bundle predecessor did not consume attempt 1')
            sizing_change(root,info['head_sha'],code,previous_run)
    value=dict(namespace=NAMESPACE,attempt=attempt,attempt_1_run_id=previous_run,source_run_id=rid,
        code_commit=code,repository=repo,prior_outcome=prior,accepted=True,
        sizing_change=(replay.read(root/'capture-sizing-change/result.json')
                       if (root/'capture-sizing-change/result.json').is_file() else None),
        design='same workload namespace; fresh host calibration; no prior samples reused')
    output=root/'attempt-authorization';output.mkdir(parents=True,exist_ok=False)
    replay.save(output/'result.json',value);replay.seal(output,'RESULT_MANIFEST.json')
    return value


def load(root,attempt):
    directory=Path(root)/'attempt-authorization';replay.verify_files(directory,'RESULT_MANIFEST.json')
    value=replay.read(directory/'result.json')
    if value.get('attempt')!=attempt or value.get('namespace')!=NAMESPACE or value.get('accepted') is not True:
        raise ValueError('missing or wrong accepted attempt identity')
    validate(attempt,value.get('attempt_1_run_id',''),value.get('prior_outcome'))
    return value


def outcome(root,attempt,previous_run,job_results):
    root=Path(root);root.mkdir(parents=True,exist_ok=False)
    job_results={name:(value['result'] if isinstance(value,dict) else value) for name,value in job_results.items()}
    rid=os.environ['GITHUB_RUN_ID'];repo=os.environ['GITHUB_REPOSITORY'];code=os.environ['GITHUB_SHA']
    # Authenticated job results are supplied by the workflow needs context, not
    # inferred from raw UNVERIFIED evidence. Q7, when present, is hash-verified.
    if set(job_results)!={'g3','prepare-replay','replay','q7'}:raise ValueError('incomplete authenticated job outcome context')
    rows=remote.artifacts(rid)
    jobs=remote.api(f'repos/{repo}/actions/runs/{rid}/jobs?per_page=100')
    auth_name='paper2-v2-attempt-authorization-'+rid
    if not any(r['name']==auth_name for r in rows):
        proof=pre_ledger_failure(jobs,job_results)
        value=dict(namespace=NAMESPACE,attempt=attempt,attempt_1_run_id=previous_run,
            source_run_id=rid,repository=repo,code_commit=code,status='pre-ledger failure',
            retryable=False,job_results=job_results,jobs=jobs,**proof)
        replay.save(root/'result.json',value);replay.seal(root,'RESULT_MANIFEST.json')
        return value
    auth=sealed_download(rid,auth_name,root/'accepted')
    if auth.get('attempt')!=attempt or auth.get('source_run_id')!=rid or auth.get('repository')!=repo or auth.get('code_commit')!=code:
        raise ValueError('accepted attempt receipt differs from current execution')
    status='failure' if any(v!='success' for v in job_results.values()) else 'complete'
    q7=None
    if any(r['name']=='paper2-v2-q7-'+rid for r in rows):
        q7=sealed_download(rid,'paper2-v2-q7-'+rid,root/'q7')
        from . import rehearsal_v2_q7
        if (q7.get('namespace')!=NAMESPACE or q7.get('attempt')!=attempt or q7.get('code_commit')!=code or
                q7.get('reader_source_sha256')!=replay.sha256_file(Path(rehearsal_v2_q7.__file__))):
            raise ValueError('wrong Q7 attempt/source/reader')
        if q7['verdict']=='INVALID':status='INVALID'
    elif status=='complete':raise ValueError('missing Q7 evidence in completed execution')
    # The workflow context is authoritative but keep its corresponding API job
    # receipt too; a later authoriser can inspect the bound failure evidence.
    value=dict(namespace=NAMESPACE,attempt=attempt,attempt_1_run_id=previous_run,
        source_run_id=rid,repository=repo,code_commit=code,status=status,
        retryable=attempt==1 and status in ('failure','INVALID'),job_results=job_results,
        jobs=jobs,q7_verdict=q7['verdict'] if q7 else None,
        accepted_receipt_sha256=replay.sha256_file(root/'accepted/RESULT_MANIFEST.json'),
        experimental_attempt_consumed=True)
    # Nested original evidence stays covered; this small receipt is distinct
    # from raw failed-attempt outputs, which remain non-consumable.
    replay.save(root/'result.json',value);replay.seal(root,'RESULT_MANIFEST.json')
    return value


def main():
    p=argparse.ArgumentParser();p.add_argument('command',choices=('authorize','outcome'))
    p.add_argument('--root',type=Path,required=True);p.add_argument('--attempt',type=int,required=True)
    p.add_argument('--previous-run',default='')
    a=p.parse_args()
    if a.command=='authorize':authorize(a.root,a.attempt,a.previous_run)
    else:outcome(a.root,a.attempt,a.previous_run,json.loads(os.environ['V2_JOB_RESULTS']))

if __name__=='__main__':main()

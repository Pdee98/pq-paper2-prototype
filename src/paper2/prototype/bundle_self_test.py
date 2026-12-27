"""Mandatory delivery gate: exercise a fresh, single-commit prototype checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import unittest
from . import export as exporter

EXPECTED_SKIPS={
    'test_generated_workflow_passes_actionlint_and_old_context_fails (test_phase5a_protocol.Protocol.test_generated_workflow_passes_actionlint_and_old_context_fails)':
        'actionlint is an export-time gate; already enforced before bundle export',
}
WORKFLOWS=('paper2-g3.yml','paper2-g3-rehearsal-v2.yml')


def runner_environment(template,runner_temp,checkout_commit):
    """Resolve the self-test step's job and preceding GITHUB_ENV assignments.

    No collection-step environment is inherited by rehearsal self-tests. Local
    paths substitute for RUNNER_TEMP; tokens are empty and inputs mirror 7X's
    initial attempt. Unknown expressions fail closed instead of being omitted.
    """
    text=Path(template).read_text();prefix=text[:text.index(runner_command(template))]
    block=prefix.split('    env:\n',1)[1].split('    steps:\n',1)[0]
    context={'github.run_id':'local-bundle-self-test','github.job':'g3','github.token':'',
             'inputs.part':'7X','inputs.attempt':'1','inputs.mode':'initial',
             'inputs.previous_run_id':'','inputs.attempt_1_run_id':'',
             'inputs.aggregate_run_id':'','inputs.cells':''}
    def resolve(match):
        key=match[1].strip()
        if key not in context:raise ValueError('unknown self-test environment context: '+key)
        return context[key]
    values=dict(RUNNER_TEMP=str(runner_temp),GITHUB_SHA=checkout_commit,
                GITHUB_ACTIONS='true',GITHUB_RUN_ID=context['github.run_id'],GITHUB_JOB='g3')
    for key,value in re.findall(r'^      ([A-Z_][A-Z0-9_]*): (.*)$',block,re.M):
        value=value.strip()
        if value[:1] in ("'",'"'):value=value[1:-1]
        values[key]=re.sub(r'\$\{\{\s*(.*?)\s*\}\}',resolve,value)
    for assignment in re.findall(r'^          echo "([^"\n]+)" >> "\$GITHUB_ENV"$',prefix,re.M):
        key,value=assignment.split('=',1)
        value=re.sub(r'\$([A-Z_][A-Z0-9_]*)',lambda m:values[m[1]],value)
        values[key]=value
    return values


def runner_command(template):
    text=Path(template).read_text()
    found=re.findall(r"^(?:        run: |          )(python -m unittest discover -s tests/paper2 -p 'test_phase5a\*\.py' -v(?: -f)?) >",text,re.M)
    if len(found)!=1 or ' -f' not in found[0]:raise ValueError('missing unique fail-fast runner self-test command')
    return found[0]


def test_inventory(root):
    """Discover, never execute, exactly the runner's complete ordered test set."""
    root=Path(root).resolve()
    command=runner_command(root/'src/paper2/prototype/paper2-g3-rehearsal-v2.yml')
    suite=unittest.TestLoader().discover(str(root/'tests/paper2'),pattern='test_phase5a*.py')
    def flatten(value):
        for item in value:
            if isinstance(item,unittest.TestSuite):yield from flatten(item)
            else:yield item.id()
    ids=list(flatten(suite))
    if any('_FailedTest.' in name for name in ids):raise ValueError('runner test discovery has import errors')
    contract=dict(runner_command=command,test_ids=ids,expected_skips=EXPECTED_SKIPS)
    digest=hashlib.sha256(json.dumps(contract,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return dict(**contract,discovered_count=len(ids),inventory_sha256=digest,
        python=sys.version,platform=sys.platform)


def write_inventory(root,output):
    result=test_inventory(root);Path(output).write_text(json.dumps(result,indent=2))
    print(json.dumps(dict(discovered_tests=result['discovered_count'],inventory_sha256=result['inventory_sha256'])),flush=True)
    return result


def run(destination,receipts,allow_dirty=False):
    destination=Path(destination).resolve();receipts=Path(receipts).resolve()
    receipts.mkdir(parents=True,exist_ok=False)
    manifest=exporter.export(destination,allow_dirty=allow_dirty)
    git=shutil.which('git')
    if not git:raise RuntimeError('Git is required for single-commit bundle self-test gate')
    def call(*args):return subprocess.check_output([git,*args],cwd=destination,stderr=subprocess.STDOUT).decode().strip()
    call('init','-b','main')
    for name,value in (('core.autocrlf','false'),('core.safecrlf','false'),('core.filemode','false'),('core.longpaths','true')):
        call('config','--local',name,value)
    # Reuse the already authorised local identity; never invent an identity.
    for name in ('user.name','user.email'):
        value=subprocess.check_output([git,'config','--local',name],cwd=exporter.ROOT).decode().strip()
        call('config','--local',name,value)
    call('add','-A');call('commit','-m','Bundle self-test fixture: single exported checkout')
    if call('rev-list','--count','HEAD')!='1':raise ValueError('gate requires exactly one checkout commit')
    records=[]
    for workflow in WORKFLOWS:
        record=_run_workflow(destination,receipts/workflow,call,manifest,workflow)
        records.append(record)
    result=dict(source_commit=manifest['source_commit'],source_dirty=manifest['source_dirty'],
                workflows=records,returncode=0,workflow_count=len(records))
    (receipts/'receipt.json').write_text(json.dumps(result,indent=2))
    exporter.verify(destination)
    return result


def _run_workflow(destination,receipts,call,manifest,workflow):
    receipts.mkdir();scratch=receipts/'temp';scratch.mkdir()
    template=destination/'src/paper2/prototype'/workflow
    command=runner_command(template)
    declared=runner_environment(template,scratch,call('rev-parse','HEAD'))
    env={k:v for k,v in os.environ.items() if not k.startswith('PAPER2_') and
         k not in ('PART','PURPOSE','ATTEMPT','MODE','PREVIOUS_RUN','AGGREGATE_RUN','FOLLOWUP_CELLS')}
    env.update(declared)
    env.update(TEMP=str(scratch),TMP=str(scratch))
    # First-step directory creation, without running cleanup/native provisioning.
    (Path(env['G3_ROOT'])/'control').mkdir(parents=True)
    # Imports must resolve in the exported checkout, without the source repo.
    env.pop('PYTHONPATH',None)
    inventory_path=receipts/'local-test-inventory.json'
    subprocess.run([sys.executable,'-B','-m','src.paper2.prototype.bundle_self_test',
        '--inventory',str(destination),'--inventory-output',str(inventory_path)],
        cwd=destination,env=env,check=True)
    inventory=json.loads(inventory_path.read_text())
    argv=shlex.split(command);argv[0]=sys.executable
    started=time.monotonic()
    log=receipts/'local-tests.txt'
    with log.open('wb') as out:
        result=subprocess.run(argv,cwd=destination,env=env,stdout=out,stderr=subprocess.STDOUT)
    output=log.read_text(encoding='utf-8',errors='replace')
    skips=dict(re.findall(r"^(.+?) \.\.\. skipped '(.+)'$",output,re.M))
    executed=re.findall(r"^test_\w+ \(([^)]+)\) \.\.\. ",output,re.M)
    count=re.search(r'^Ran (\d+) tests? in ',output,re.M)
    complete=(executed==inventory['test_ids'] and count is not None and int(count[1])==inventory['discovered_count'])
    record=dict(workflow=workflow,workflow_sha256=exporter.sha256_file(template),
        self_test_environment=declared,
        source_commit=manifest['source_commit'],source_dirty=manifest['source_dirty'],
        runner_command=command,argv=argv,checkout_commit=call('rev-parse','HEAD'),checkout_commits=1,
        returncode=result.returncode,wall_seconds=time.monotonic()-started,
        skips=skips,expected_skips=EXPECTED_SKIPS,skip_set_matches=skips==EXPECTED_SKIPS,
        discovered_count=inventory['discovered_count'],executed_count=int(count[1]) if count else None,
        executed_test_ids=executed,inventory_sha256=inventory['inventory_sha256'],complete_inventory_executed=complete,
        checkout_clean=not call('status','--porcelain'),
        summary=output[output.rfind('\nRan '):].strip(),
        output_sha256=exporter.sha256_file(log),manifest_sha256=exporter.sha256_file(destination/'BUNDLE_MANIFEST.json'))
    (receipts/'receipt.json').write_text(json.dumps(record,indent=2))
    if result.returncode or skips!=EXPECTED_SKIPS or not record['checkout_clean'] or not complete:
        raise RuntimeError('bundle self-test gate failed; evidence retained')
    return record


def main():
    p=argparse.ArgumentParser();p.add_argument('--destination',type=Path)
    p.add_argument('--receipts',type=Path);p.add_argument('--allow-dirty',action='store_true')
    p.add_argument('--inventory',type=Path);p.add_argument('--inventory-output',type=Path)
    args=p.parse_args()
    if args.inventory:
        if not args.inventory_output:p.error('--inventory-output required')
        write_inventory(args.inventory,args.inventory_output)
    else:
        if not args.destination or not args.receipts:p.error('--destination and --receipts required')
        print(json.dumps(run(args.destination,args.receipts,args.allow_dirty),indent=2))

if __name__=='__main__':main()

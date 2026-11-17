"""Mandatory delivery gate: exercise a fresh, single-commit prototype checkout."""
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from . import export as exporter

EXPECTED_SKIPS={
    'test_generated_workflow_passes_actionlint_and_old_context_fails (test_phase5a_protocol.Protocol.test_generated_workflow_passes_actionlint_and_old_context_fails)':
        'actionlint is an export-time gate; already enforced before bundle export',
}


def runner_command(template):
    text=Path(template).read_text()
    found=re.findall(r"^        run: (python -m unittest discover -s tests/paper2 -p 'test_phase5a\*\.py' -v(?: -f)?) >",text,re.M)
    if len(found)!=1 or ' -f' not in found[0]:raise ValueError('missing unique fail-fast runner self-test command')
    return found[0]


def run(destination,receipts,allow_dirty=False):
    destination=Path(destination).resolve();receipts=Path(receipts).resolve()
    receipts.mkdir(parents=True,exist_ok=False)
    manifest=exporter.export(destination,allow_dirty=allow_dirty)
    command=runner_command(destination/'src/paper2/prototype/paper2-g3-rehearsal-v2.yml')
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
    scratch=receipts/'temp';scratch.mkdir()
    env=dict(os.environ,GITHUB_ACTIONS='true',GITHUB_SHA=call('rev-parse','HEAD'),
        PYTHONDONTWRITEBYTECODE='1',PYTHONPYCACHEPREFIX=str(receipts/'pycache'),
        TEMP=str(scratch),TMP=str(scratch))
    # Imports must resolve in the exported checkout, without the source repo.
    env.pop('PYTHONPATH',None)
    argv=shlex.split(command);argv[0]=sys.executable
    started=time.monotonic()
    log=receipts/'local-tests.txt'
    with log.open('wb') as out:
        result=subprocess.run(argv,cwd=destination,env=env,stdout=out,stderr=subprocess.STDOUT)
    output=log.read_text(encoding='utf-8',errors='replace')
    skips=dict(re.findall(r"^(.+?) \.\.\. skipped '(.+)'$",output,re.M))
    record=dict(source_commit=manifest['source_commit'],source_dirty=manifest['source_dirty'],
        runner_command=command,argv=argv,checkout_commit=call('rev-parse','HEAD'),checkout_commits=1,
        returncode=result.returncode,wall_seconds=time.monotonic()-started,
        skips=skips,expected_skips=EXPECTED_SKIPS,skip_set_matches=skips==EXPECTED_SKIPS,
        checkout_clean=not call('status','--porcelain'),
        summary=output[output.rfind('\nRan '):].strip(),
        output_sha256=exporter.sha256_file(log),manifest_sha256=exporter.sha256_file(destination/'BUNDLE_MANIFEST.json'))
    (receipts/'receipt.json').write_text(json.dumps(record,indent=2))
    if result.returncode or skips!=EXPECTED_SKIPS or not record['checkout_clean']:
        raise RuntimeError('bundle self-test gate failed; evidence retained')
    exporter.verify(destination)
    return record


def main():
    p=argparse.ArgumentParser();p.add_argument('--destination',type=Path,required=True)
    p.add_argument('--receipts',type=Path,required=True);p.add_argument('--allow-dirty',action='store_true')
    args=p.parse_args();print(json.dumps(run(args.destination,args.receipts,args.allow_dirty),indent=2))

if __name__=='__main__':main()

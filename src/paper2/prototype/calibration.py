"""Fresh-process fixed-corpus throughput and per-job occupancy capture."""

import csv
import json
from multiprocessing.connection import wait
from pathlib import Path
import time

from .corpus import signed_parts
from .workers import Workers
from .runtime import run
from .analysis import distribution,costs
from src.paper2.verify.invariants import check
from .stage_capture import Recorder,Boundaries,measure_cost,audit,E,F,S


def calibrate_once(corpus_path,k,output,replicate,warmup=2,measurement=10,diagnostic=False):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    corpus=json.loads(Path(corpus_path).read_text());backend=corpus["backend"]
    txs=list(corpus["transactions"].values())[:128]
    if len(txs)!=128 or not corpus["blocks"]:raise ValueError("calibration requires 128 distinct transaction messages and a block")
    block=next(iter(corpus["blocks"].values()))
    from . import capture_capacity as sizing
    timing=sizing.pilot(corpus_path)
    allocation=dict(sizing.probe_bound(warmup+measurement,k,timing['minimum_ns']),backend=backend,path='occupancy')
    if __import__('os').environ.get('PAPER2_CAPTURE_TIMERS')=='1':
        sizing.preflight(output,allocation)
    fixed=[("admission",signed_parts(t)) for t in txs]+[("block_tx",signed_parts(t)) for t in txs]+[("block_sig",signed_parts(block))]
    keys=list({parts[2] for _,parts in fixed})
    from .gc_control import WindowGC, MemorySampler
    from .pause_attribution import PauseRecorder
    from .progress import Progress
    workers=Workers(k,backend,keys,0,60,str(output))
    progress=Progress(output);monitor=PauseRecorder(output,detailed=diagnostic)
    control=WindowGC(output,monitor)
    sampler=MemorySampler(progress,output,[p.pid for p in workers.processes])
    samples=[];running={};serial=0;decision=[];spans=[]
    epoch=None;end=(warmup+measurement)*1e9
    import platform
    capture=Recorder(output,allocation['rows'],dict(window='occupancy',backend=backend,k=k,replicate=replicate,
        host=platform.node(),calibration_only=True,capacity_formula=allocation,
        pilot_timing=timing),cost=None if __import__('os').environ.get('PAPER2_CAPTURE_TIMERS')=='1' else measure_cost(output))
    boundaries=Boundaries(capture)
    def dispatch(worker):
        nonlocal serial
        begin=time.monotonic_ns();cls,parts=fixed[serial%len(fixed)];identity=str(serial);serial+=1
        # Numeric serial is its job identity; no per-job string catalog allocation.
        boundaries.begin(begin,F['send'],S['send_pre'],job=int(identity),worker=worker)
        # Selection time is a diagnostic, not a substitute for Model decision costs.
        decision.append(time.monotonic_ns()-begin)
        send=time.monotonic_ns();boundaries.record(send,E['send']);boundaries.change(send,S['send_tail'])
        workers.pipes[worker].send(("verify",identity,*parts))
        returned=time.monotonic_ns();boundaries.record(returned,E['pipe_return']);boundaries.end(returned)
        running[worker]=(identity,cls,send)
    complete=False
    try:
        control.enter();epoch=time.monotonic_ns();progress.phase('epoch',epoch_ns=epoch)
        sampler.start()
        for worker in range(k):dispatch(worker)
        while running:
            sampler.sample()
            begin=time.monotonic_ns();ready=wait([workers.pipes[w] for w in running],timeout=15)
            returned=time.monotonic_ns();capture.idle_interval(begin,returned,'poll')
            if not ready:raise TimeoutError("concurrency calibration worker stalled")
            for worker in list(running):
                pipe=workers.pipes[worker]
                if pipe not in ready:continue
                span_begin=time.monotonic_ns()
                if diagnostic:monitor.begin_span(len(spans),'_receive',span_begin)
                reply=pipe.recv();receive=time.monotonic_ns();identity,cls,send=running.pop(worker)
                # Transport before abstract receive is separate from post-receive work.
                capture.idle_interval(span_begin,receive,'poll')
                boundaries.begin(receive,F['completion_'+cls],S['complete_'+cls],job=int(identity),worker=worker)
                boundaries.record(receive,E['receive'])
                if reply[0]!="result" or reply[1]!=identity or not reply[4]:
                    raise RuntimeError("fixed valid corpus failed verification")
                _,_,start,finish,_=reply
                samples.append(dict(backend=backend+":"+cls,operation="verify",variant="valid",
                    duration_ns=receive-send,primitive_ns=finish-start,job_class=cls,
                    job_id=identity,worker_id=worker,
                    source=f"concurrency-k{k}-rep{replicate}",send_ns=send-epoch,receive_ns=receive-epoch))
                boundaries.record(time.monotonic_ns(),E['group_end']);boundaries.change(time.monotonic_ns(),S['complete_tail'])
                if receive-epoch<end:dispatch(worker)
                boundaries.end(time.monotonic_ns())
                if diagnostic:
                    span_end=time.monotonic_ns();monitor.end_span(span_end)
                    spans.append(dict(id=len(spans),kind='_receive',start_ns=span_begin,end_ns=span_end,
                                      start_t=(span_begin-epoch)/1e9,end_t=(span_end-epoch)/1e9))
        progress.phase('drain_end',running=0)
        sampler.finish()
        control.leave();workers.handshake("after")
        complete=True
    finally:
        try:sampler.finish()
        finally:
            control.leave(partial=True);workers.close();monitor.finish(partial=bool(running));progress.close()
            capture.finish(complete,boundaries.busy_ns)
    partition=audit(output)
    if not partition['passed']:raise ValueError('INVALID: occupancy stage partition audit failed')
    (output/'stage-partition.json').write_text(json.dumps(partition,indent=2))
    if diagnostic:
        from .serialisation import write_json
        write_json(output/'dispatcher_spans.json',spans)
    selected=[s for s in samples if warmup*1e9<=s["send_ns"]<end]
    with (output/"occupancy.csv").open("x",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=tuple(samples[0]));writer.writeheader();writer.writerows(selected)
    result=dict(backend=backend,k=k,replicate=replicate,warmup=warmup,measurement=measurement,
        epoch_ns=epoch,diagnostic_instrumentation=diagnostic,gc_control=dict(version=7,state='gc_state.json'),
        throughput=len(selected)/measurement,primitive_and_occupancy_samples=len(selected),
        selection_overhead_ns=distribution(decision),worker_metadata=workers.metadata,
        clock_offsets=workers.clock_records,samples=str(output/"occupancy.csv"))
    # Reuse actual Model decisions for a separate dispatcher-cost probe in this
    # fresh calibration process. Its samples never come from a validation run.
    probes=[]
    for policy in ("fifo","block_priority"):
        config=dict(corpus["workload"],k=k,policy=dict(name=policy),q_max=10000,
            cache=dict(capacity=4096,ttl=2*corpus["workload"]["block_period"]),
            pool=dict(enabled=True,capacity_bytes=16*1024*1024),diagnostic_instrumentation=diagnostic,
            stage_capture_window='dispatcher-probe',output_dir=str(output/("dispatcher-"+policy)))
        from src.paper2.model.service_times import sha256_file
        e,m=run(config,corpus_path,validated_sha256=sha256_file(Path(corpus_path)))
        violations=check(e,e.parent/"jobs.csv",m)
        if violations:raise ValueError("calibration prototype invariants failed: "+str(violations[:3]))
        meta=json.loads(m.read_text());n=len(corpus["workload"]["admissions"]);mapped=costs(meta)
        probes.append(dict(policy=policy,dispatcher_per_tx=meta["prototype"]["dispatcher_non_ipc_ns"]/max(n,1)/1e9,
                           dispatcher_definition="active minus measured Pipe send/recv/poll; waits already excluded; no IPC cost added to simulator",
                           mapped_dispatcher=mapped,manifest=str(m)))
    result.update(dispatcher_per_tx=max(p["dispatcher_per_tx"] for p in probes),dispatcher_probes=probes,
                  simulation="separate deterministic replay workflow (Deviation 3)")
    (output/"calibration.json").write_bytes(json.dumps(result,indent=2).encode()+b"\n")
    return result

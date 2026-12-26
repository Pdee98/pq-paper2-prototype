"""Capture-aware engineering projections; no rate, cap or workload changes."""
import math
from .capture_capacity import OBSERVED_ZIP_RATIO,extents
from .deviation9_budget import replay_projection


def qualify(proj,rows,groups,backends):
    raw=sum(math.ceil(r['transactions']*40*112*(2+1/128)) for r in rows)
    encoded=math.ceil(raw/OBSERVED_ZIP_RATIO*1.25)
    largest=max((math.ceil(r['transactions']*40*112*(2+1/128)) for r in rows),default=0)
    allocations=[]
    for r in rows:
        # Full 256-tx block cap is a conservative allocation upper bound.
        n=r['transactions'];b=math.floor(90/r['cell']['period']);t=b*256;j=n+t+b
        bound=64*(n+b+t+j)+(n+b+j+1)+8192
        allocations.append(extents(bound)['total_bytes'])
    extra=encoded+2*largest+max(allocations,default=0)
    io=dict(proj['transport']);io['before_capture_peak_bytes']=io['peak_runner_bytes']
    io['peak_runner_bytes']+=extra;io['disk_threshold_bytes']=math.ceil(1.5*io['peak_runner_bytes'])
    io['compressed_upload_bytes']+=encoded
    io.update(capture_raw_bytes=raw,capture_compressed_bytes=encoded,
        capture_extra_peak_bytes=extra,mmap_extent_upper_bound_bytes=max(allocations,default=0),
        capture_basis='40 rows/send, two proofs/tx plus block signature, 112 B/row; measured 12.7x ZIP ratio with 25% margin; full block-cap extent')
    result=dict(proj,transport=io,replay=[dict(run_id=r['run_id'],cell_id=r['cell_id'],
        **replay_projection(r['transactions'],('legacy',))) for r in rows])
    # Caps are fixed by author. A larger signing projection is a preparation stop,
    # never permission to enlarge the fixed cap or reduce the workload.
    result['passed']=bool(proj['passed']) and all(v['projected_seconds']*2<=v['cap_seconds'] for v in proj['signing'].values())
    return result

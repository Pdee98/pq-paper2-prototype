"""One actual git snapshot per unit-test module, unchanged throughout that module.

No model files or Git state change during the suite. Source/input checksums
remain freshly computed by every run; CLI subprocesses keep normal provenance.
"""

from unittest.mock import patch
from contextlib import contextmanager
from src.paper2.model.engine import _git_state

_patcher = None
_memory_patcher = None
_disk_patcher = None


@contextmanager
def fixture_baseline(backend,k,paths):
    """Explicit synthetic baseline; production has no such evidence source.

    These small real-backend unit fixtures inject 100 MiB per process, just
    like the memory snapshot dependency. Preflight still runs. Only the scoped
    unit identity is substituted; a real ledger is never hidden or removed.
    """
    import os
    from src.paper2.prototype import capture_capacity as sizing
    original=sizing.baseline_evidence
    def baseline(allocation):
        if (allocation.get('backend'),allocation.get('k'))==(backend,k) and allocation.get('path') in paths:
            return dict(status='synthetic unit fixture',source='TEST FIXTURE (not measured)',
                        bytes=100*1024**2,worker_bytes=100*1024**2,host_bytes=(k+1)*100*1024**2)
        return original(allocation)
    with (patch.dict(os.environ,dict(PURPOSE='TEST-FIXTURE',PART='TEST-FIXTURE',
                                    PAPER2_CAPTURE_NAMESPACE='TEST-FIXTURE')),
          patch.object(sizing,'baseline_evidence',side_effect=baseline)):
        yield


def setUpModule():
    global _patcher, _memory_patcher, _disk_patcher
    actual = _git_state()
    _patcher = patch("src.paper2.model.engine._git_state", return_value=actual)
    _patcher.start()
    # Functional test fixtures do not depend on the developer host's current
    # free RAM. Production never uses this stub; threshold tests override it.
    import os
    def memory(pids=()):
        return dict(parent_pid=os.getpid(),rss_bytes={str(pid):100*1024**2 for pid in [os.getpid(),*pids]},
                    available_bytes=8*1024**3,total_bytes=32*1024**3)
    _memory_patcher=patch('src.paper2.prototype.gc_control.memory_snapshot',side_effect=memory)
    _memory_patcher.start()
    # Sizing runs in production's self-test environment as well. Synthetic
    # functional fixtures use sufficient disk; disk-threshold tests override
    # this dependency explicitly, just like memory-threshold tests above.
    from types import SimpleNamespace
    _disk_patcher=patch('src.paper2.prototype.capture_capacity.shutil',
        SimpleNamespace(disk_usage=lambda directory:SimpleNamespace(free=1024**4)))
    _disk_patcher.start()


def tearDownModule():
    _disk_patcher.stop()
    _memory_patcher.stop()
    _patcher.stop()

"""Sliding file views for capture I/O; record formats and limits are unchanged."""
import mmap
import os
import struct

CHUNK = 64 * 1024**2
STAGE_WINDOW = 128 * 1024**2
TIMING_WINDOW = 128 * 1024**2
MARGIN = 256 * 1024**2


class CaptureMap:
    """Release each previous chunk view before opening its successor.

    A small permanent header view supports commit counters. The data view has
    one allocation-granularity overlap for a row crossing a chunk boundary.
    Even counting duplicate header/data pages, each file maps less than its
    128 MiB budget. No page-reclamation assumption is needed after unmapping.
    """
    def __init__(self, file, controlled=True):
        self.file = file
        self.size = os.fstat(file.fileno()).st_size
        self.controlled = controlled
        self.base = None
        self.view = None
        self.header = mmap.mmap(file.fileno(), min(self.size, mmap.ALLOCATIONGRANULARITY)) if controlled else None
        if not controlled:
            self.view = mmap.mmap(file.fileno(), 0)
            self.base = 0
        self.peak_mapped_bytes = self.mapped_bytes
        self.chunks_released = 0

    @property
    def mapped_bytes(self):
        return (len(self.header) if self.header is not None else 0) + (len(self.view) if self.view is not None else 0)

    def locate(self, offset, size):
        if offset < 0 or offset + size > self.size:
            raise ValueError('capture mapping offset outside allocated file')
        if self.header is not None and offset + size <= len(self.header):
            return self.header, offset
        base = offset // CHUNK * CHUNK if self.controlled else 0
        if self.base != base or self.view is None:
            if self.view is not None:
                self.flush()
                self.view.close()
                self.view = None
                self.chunks_released += 1
            length = min(CHUNK + mmap.ALLOCATIONGRANULARITY, self.size - base)
            if size > CHUNK or offset + size > base + length:
                raise ValueError('capture operation exceeds bounded view')
            self.view = mmap.mmap(self.file.fileno(), length, offset=base)
            self.base = base
            self.peak_mapped_bytes = max(self.peak_mapped_bytes, self.mapped_bytes)
        return self.view, offset - base

    def pack(self, fmt, offset, *values):
        fmt = struct.Struct(fmt) if isinstance(fmt, str) else fmt
        view, local = self.locate(offset, fmt.size)
        fmt.pack_into(view, local, *values)

    def unpack(self, fmt, offset):
        fmt = struct.Struct(fmt) if isinstance(fmt, str) else fmt
        view, local = self.locate(offset, fmt.size)
        return fmt.unpack_from(view, local)

    def write(self, offset, value):
        value = memoryview(value)
        position = 0
        while position < len(value):
            size = min(len(value) - position, CHUNK - offset % CHUNK)
            view, local = self.locate(offset, size)
            view[local:local + size] = value[position:position + size]
            offset += size
            position += size

    def flush(self):
        if self.view is not None:
            self.view.flush()
        if self.header is not None:
            self.header.flush()

    def resident_bytes(self):
        """Diagnostic only: resident pages of these views, including aliases."""
        import ctypes
        views = [v for v in (self.header, self.view) if v is not None]
        if os.name == 'nt':
            from ctypes import wintypes
            class Page(ctypes.Structure):
                _fields_ = [('address', ctypes.c_void_p), ('attributes', ctypes.c_size_t)]
            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            api = ctypes.WinDLL('psapi', use_last_error=True)
            kernel.GetCurrentProcess.restype = wintypes.HANDLE
            api.QueryWorkingSetEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
            addresses = []
            for view in views:
                start = ctypes.addressof(ctypes.c_char.from_buffer(view))
                addresses.extend(range(start, start + len(view), mmap.PAGESIZE))
            pages = (Page * len(addresses))(*[Page(p, 0) for p in addresses])
            if not api.QueryWorkingSetEx(kernel.GetCurrentProcess(), pages, ctypes.sizeof(pages)):
                raise ctypes.WinError(ctypes.get_last_error())
            return sum(bool(p.attributes & 1) for p in pages) * mmap.PAGESIZE
        # mincore reports residency per view; unmapping is still the hard bound.
        libc = ctypes.CDLL(None, use_errno=True)
        page = os.sysconf('SC_PAGE_SIZE')
        total = 0
        for view in views:
            address = ctypes.addressof(ctypes.c_char.from_buffer(view))
            count = (len(view) + page - 1) // page
            vector = (ctypes.c_ubyte * count)()
            if libc.mincore(ctypes.c_void_p(address), ctypes.c_size_t(len(view)), vector):
                raise OSError(ctypes.get_errno(), 'capture residency inspection failed')
            total += sum(bool(x & 1) for x in vector) * page
        return total

    def close(self):
        self.flush()
        if self.view is not None:
            self.view.close()
            self.view = None
        if self.header is not None:
            self.header.close()
            self.header = None

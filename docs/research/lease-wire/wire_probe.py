"""Throwaway probe for the lease wire ticket. Windows only.

Parent = server: reads a raw length-prefixed value from a byte-mode named pipe
with ctypes ReadFile straight into a VirtualLocked mmap, serves it with WriteFile
from that mmap, zeroes it, and scans its own address space after each step.
Child = client: an ordinary short-lived process that sends and reads back.

The pipe uses the default DACL here: the DACL is not what is under test.
"""
import ctypes, gc, hmac, json, mmap, os, struct, subprocess, sys, time
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateNamedPipeW.restype = w.HANDLE
k32.CreateNamedPipeW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, ctypes.c_void_p]
k32.ConnectNamedPipe.argtypes = [w.HANDLE, ctypes.c_void_p]
k32.ReadFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
k32.WriteFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
k32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQuery.restype = ctypes.c_size_t
k32.GetCurrentProcess.restype = w.HANDLE
k32.ReadProcessMemory.argtypes = [w.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.K32GetProcessMemoryInfo.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD]

PIPE = r"\\.\pipe\cred-wire-probe-%d" % os.getpid()
MASK = 0x5A
MASKED = bytes.fromhex("2e35317799fe99ec99e677aac5cecb772d33283f772a2835383f772c3b362f3f776a6b68696e6f6c6d6263")  # only the client ever unmasks it
if not os.environ.get("PROBE_SHORT"):  # PROBE_SHORT=1 keeps the 43-byte value, to show why it is not used
    MASKED = MASKED + bytes(((i * 37 + 11) % 251) for i in range(300))  # outside the size classes the scan allocates


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", w.DWORD), ("PartitionId", w.WORD),
                ("RegionSize", ctypes.c_size_t), ("State", w.DWORD),
                ("Protect", w.DWORD), ("Type", w.DWORD)]


class PMC(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD)] + [
        (n, ctypes.c_size_t) for n in ("PeakWS", "WS", "a", "b", "c", "d", "Pagefile", "PeakPagefile")]


def read_exact(h, addr, n):
    got = 0
    done = w.DWORD()
    while got < n:
        if not k32.ReadFile(h, addr + got, n - got, ctypes.byref(done), None):
            raise OSError(ctypes.get_last_error(), "ReadFile")
        got += done.value
    return got


def write_all(h, addr, n):
    sent = 0
    done = w.DWORD()
    while sent < n:
        if not k32.WriteFile(h, addr + sent, n - sent, ctypes.byref(done), None):
            raise OSError(ctypes.get_last_error(), "WriteFile")
        sent += done.value


def small_frame(h, hdr, hdr_addr):
    read_exact(h, hdr_addr, 4)
    return struct.unpack(">I", bytes(hdr))[0]


class Scanner:
    """Counts needle matches outside the regions it is told to ignore."""

    def __init__(self, masked, ignore):
        self.buf = mmap.mmap(-1, 64 * 1024 * 1024)
        self.buf_addr = ctypes.addressof(ctypes.c_char.from_buffer(self.buf))
        self.needle = bytearray(len(masked))
        self.tail = bytearray(len(masked) - 8)
        self.needle_addr = ctypes.addressof(ctypes.c_char.from_buffer(self.needle))
        self.tail_addr = ctypes.addressof(ctypes.c_char.from_buffer(self.tail))
        for i, b in enumerate(masked):
            self.needle[i] = b ^ MASK
            if i >= 8:
                self.tail[i - 8] = b ^ MASK
        self.ignore = list(ignore) + [
            (self.needle_addr, len(masked)), (self.tail_addr, len(masked) - 8),
            (self.buf_addr, len(self.buf))]

    def scan(self):
        gc.collect()
        full = tail = 0
        addr = 0
        proc = k32.GetCurrentProcess()
        mbi = MBI()
        got = ctypes.c_size_t()
        while k32.VirtualQuery(addr, ctypes.byref(mbi), ctypes.sizeof(mbi)):
            base = mbi.BaseAddress or 0
            size = mbi.RegionSize
            readable = mbi.State == 0x1000 and not (mbi.Protect & 0x101) and mbi.Protect
            skip = any(s <= base < s + n for s, n in [(self.buf_addr, len(self.buf))])
            if readable and not skip and size <= len(self.buf):
                if k32.ReadProcessMemory(proc, base, self.buf_addr, size, ctypes.byref(got)):
                    full += self._count(self.needle, base, got.value)
                    tail += self._count(self.tail, base, got.value)
            addr = base + size
            if addr >= 0x7FFFFFFFFFFF:
                break
        return full, tail

    def _count(self, needle, base, n):
        c, pos = 0, 0
        while True:
            pos = self.buf.find(needle, pos, n)
            if pos < 0:
                return c
            hit = base + pos
            if not any(s <= hit < s + m for s, m in self.ignore):
                c += 1
            pos += 1


def server():
    masked = MASKED
    h = k32.CreateNamedPipeW(PIPE, 3, 0, 1, 4096, 4096, 0, None)  # DUPLEX; BYTE|READMODE_BYTE|WAIT
    mm = mmap.mmap(-1, 4096)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
    if not k32.VirtualLock(addr, 4096):
        raise OSError(ctypes.get_last_error(), "VirtualLock")
    hdr = bytearray(4)
    hdr_addr = ctypes.addressof(ctypes.c_char.from_buffer(hdr))
    scanner = Scanner(masked, [(addr, 4096)])
    client = subprocess.Popen([sys.executable, "-I", __file__, "client", PIPE])
    k32.ConnectNamedPipe(h, None)

    n_meta = small_frame(h, hdr, hdr_addr)
    meta_buf = bytearray(n_meta)
    read_exact(h, ctypes.addressof(ctypes.c_char.from_buffer(meta_buf)), n_meta)
    meta = json.loads(meta_buf)
    n_val = small_frame(h, hdr, hdr_addr)
    assert n_val == meta["len"] and n_val <= 4096
    read_exact(h, addr, n_val)
    pmc = PMC()
    pmc.cb = ctypes.sizeof(pmc)
    k32.K32GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
    out = {"dev_mode": sys.flags.dev_mode, "len": n_val, "ws_kib_before_scan": pmc.WS // 1024,
           "buffer_holds_value": hmac.compare_digest(memoryview(mm)[:n_val], scanner.needle)}
    out["after_load"] = scanner.scan()

    # serve: length then raw bytes straight from the locked buffer
    reply_hdr = struct.pack(">I", n_val)
    n_reads = 0
    t0 = None
    while True:
        n_req = small_frame(h, hdr, hdr_addr)
        if n_req == 0:
            break
        req_buf = bytearray(n_req)
        read_exact(h, ctypes.addressof(ctypes.c_char.from_buffer(req_buf)), n_req)
        json.loads(req_buf)  # same metadata work a real read would do
        rb = ctypes.create_string_buffer(reply_hdr, 4)
        write_all(h, ctypes.addressof(rb), 4)
        write_all(h, addr, n_val)
        n_reads += 1
        if n_reads == 1:
            t0 = time.perf_counter()
    elapsed = time.perf_counter() - t0
    out["reads"] = n_reads
    out["us_per_read"] = round(elapsed / max(n_reads - 1, 1) * 1e6, 1)
    out["after_serve"] = scanner.scan()

    ctypes.memset(addr, 0, 4096)
    out["after_zero"] = scanner.scan()

    # Positive controls. Rebuild byte by byte so the rebuild itself leaves nothing.
    for i, b in enumerate(masked):
        mm[i] = b ^ MASK
    out["control_rebuilt_in_ignored_buffer"] = scanner.scan()
    live = bytes(memoryview(mm)[:n_val])
    out["control_bytes_live"] = scanner.scan()
    del live
    out["control_bytes_freed"] = scanner.scan()
    ctypes.memset(addr, 0, 4096)
    out["control_after_all_freed_and_zeroed"] = scanner.scan()

    client.wait()
    out["client_rc"] = client.returncode
    print(json.dumps(out))


def client(pipe):
    import time as t
    SECRET = bytes(b ^ MASK for b in MASKED)
    for _ in range(200):
        try:
            f = open(pipe, "r+b", buffering=0)
            break
        except OSError:
            t.sleep(0.02)
    meta = json.dumps({"op": "fill", "len": len(SECRET)}).encode()
    f.write(struct.pack(">I", len(meta)) + meta)
    f.write(struct.pack(">I", len(SECRET)) + SECRET)
    req = json.dumps({"op": "read", "handle": "credlease_xxxxxxxxxxxxxxxxxxxxxx", "name": "acme/db"}).encode()
    framed = struct.pack(">I", len(req)) + req
    N = int(os.environ.get("PROBE_READS", "2000"))
    ok = True
    for _ in range(N):
        f.write(framed)
        n = struct.unpack(">I", f.read(4))[0]
        got = b""
        while len(got) < n:
            got += f.read(n - len(got))
        ok = ok and got == SECRET
    f.write(struct.pack(">I", 0))
    f.close()
    sys.exit(0 if ok else 3)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "client":
        client(sys.argv[2])
    else:
        server()

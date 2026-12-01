"""Throwaway Linux counterpart of wire_probe.py and cancel_probe.py.

scan:   recv_into a locked mmap over AF_UNIX from a separate client process,
        serve with sendall(memoryview), zero, scan /proc/self/mem after each step.
cancel: can shutdown() interrupt a thread blocked in sendall / recv_into?
"""
import collections, ctypes, gc, hmac, json, mmap, os, random, socket, statistics, struct, subprocess, sys, tempfile, threading, time

MASK = 0x5A
MASKED = bytes(((i * 37 + 11) % 251) for i in range(343))  # only the client ever unmasks it


def recv_exact(s, view):
    got = 0
    while got < len(view):
        n = s.recv_into(view[got:])
        if n == 0:
            raise EOFError
        got += n


class Scanner:
    def __init__(self, ignore):
        self.buf = mmap.mmap(-1, 128 * 1024 * 1024)
        self.buf_addr = ctypes.addressof(ctypes.c_char.from_buffer(self.buf))
        self.needle = bytearray(len(MASKED))
        self.tail = bytearray(len(MASKED) - 8)
        na = ctypes.addressof(ctypes.c_char.from_buffer(self.needle))
        ta = ctypes.addressof(ctypes.c_char.from_buffer(self.tail))
        for i, b in enumerate(MASKED):
            self.needle[i] = b ^ MASK
            if i >= 8:
                self.tail[i - 8] = b ^ MASK
        self.ignore = list(ignore) + [(na, len(self.needle)), (ta, len(self.tail)), (self.buf_addr, len(self.buf))]
        self.mem = os.open("/proc/self/mem", os.O_RDONLY)

    def scan(self):
        gc.collect()
        full = tail = 0
        with open("/proc/self/maps") as f:
            maps = f.read().splitlines()
        for line in maps:
            parts = line.split()
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
            if "r" not in parts[1] or hi - lo > len(self.buf) or lo == self.buf_addr:
                continue
            if len(parts) > 5 and parts[5] in ("[vvar]", "[vvar_vclock]", "[vsyscall]"):
                continue
            try:
                n = os.preadv(self.mem, [memoryview(self.buf)[: hi - lo]], lo)
            except OSError:
                continue
            full += self._count(self.needle, lo, n)
            tail += self._count(self.tail, lo, n)
        return full, tail

    def _count(self, needle, base, n):
        c, pos = 0, 0
        while True:
            pos = self.buf.find(needle, pos, n)
            if pos < 0:
                return c
            if not any(s <= base + pos < s + m for s, m in self.ignore):
                c += 1
            pos += 1


def scan_mode():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    d = tempfile.mkdtemp()
    path = os.path.join(d, "s")
    ls = socket.socket(socket.AF_UNIX)
    ls.bind(path)
    ls.listen(1)
    mm = mmap.mmap(-1, 4096)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
    if libc.mlock(addr, 4096) != 0:
        raise OSError(ctypes.get_errno(), "mlock")
    scanner = Scanner([(addr, 4096)])
    client = subprocess.Popen([sys.executable, "-I", __file__, "client", path])
    s, _ = ls.accept()
    view = memoryview(mm)
    hdr = bytearray(4)
    recv_exact(s, memoryview(hdr))
    meta_buf = bytearray(struct.unpack(">I", hdr)[0])
    recv_exact(s, memoryview(meta_buf))
    n = json.loads(meta_buf)["len"]
    recv_exact(s, view[:n])
    out = {"dev_mode": sys.flags.dev_mode, "len": n, "holds": hmac.compare_digest(view[:n], scanner.needle)}
    out["after_load"] = scanner.scan()
    reads = 0
    t0 = time.perf_counter()
    reply = struct.pack(">I", n)
    while True:
        recv_exact(s, memoryview(hdr))
        m = struct.unpack(">I", hdr)[0]
        if m == 0:
            break
        req = bytearray(m)
        recv_exact(s, memoryview(req))
        json.loads(req)
        s.sendall(reply)
        s.sendall(view[:n])
        reads += 1
    out["reads"] = reads
    out["us_per_read"] = round((time.perf_counter() - t0) / reads * 1e6, 1)
    out["after_serve"] = scanner.scan()
    ctypes.memset(addr, 0, 4096)
    out["after_zero"] = scanner.scan()
    for i, b in enumerate(MASKED):
        mm[i] = b ^ MASK
    live = bytes(view[:n])
    out["control_bytes_live"] = scanner.scan()
    del live
    out["control_bytes_freed"] = scanner.scan()
    ctypes.memset(addr, 0, 4096)
    client.wait()
    out["client_rc"] = client.returncode
    print(json.dumps(out))


def client_mode(path):
    secret = bytes(b ^ MASK for b in MASKED)
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    meta = json.dumps({"op": "fill", "len": len(secret)}).encode()
    s.sendall(struct.pack(">I", len(meta)) + meta + secret)
    req = json.dumps({"op": "read", "handle": "credlease_x", "name": "acme/db"}).encode()
    framed = struct.pack(">I", len(req)) + req
    ok = True
    for _ in range(2000):
        s.sendall(framed)
        n = struct.unpack(">I", s.recv(4, socket.MSG_WAITALL))[0]
        ok = ok and s.recv(n, socket.MSG_WAITALL) == secret
    s.sendall(struct.pack(">I", 0))
    s.close()
    sys.exit(0 if ok else 3)


SIZE = 4 * 1024 * 1024  # well past the socket buffer, so sendall really blocks
EXPECT = bytes(1 + i % 251 for i in range(SIZE))


PREFETCH = 65536


def cancel_once(kind, delay, order="right"):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    mm = mmap.mmap(-1, SIZE)
    view = memoryview(mm)
    if kind == "write":
        mm[:SIZE] = EXPECT
    r = {}
    release = threading.Event()

    def worker():
        try:
            if kind == "write":
                a.sendall(view)
            else:
                b_sent.wait()
                recv_exact(a, view)
            r["err"] = "none"
        except (OSError, EOFError) as e:
            r["err"] = type(e).__name__

    b_sent = threading.Event()

    def client():
        if kind == "read":
            b.sendall(EXPECT[: SIZE // 1024])
        got = bytearray()
        if kind == "write":
            while len(got) < PREFETCH:  # take some before stalling
                got += b.recv(PREFETCH - len(got))
        b_sent.set()
        release.wait()
        if kind == "write":
            while True:
                c = b.recv(65536)
                if not c:
                    break
                got += c
        r["got"] = len(got)
        r["prefix_ok"] = bytes(got) == EXPECT[: len(got)]
        r["zero_bytes"] = got.count(0)

    wt = threading.Thread(target=worker, daemon=True)
    ct = threading.Thread(target=client, daemon=True)
    wt.start()
    ct.start()
    time.sleep(delay)
    if order == "wrong":  # negative control: zero first, release the client, cancel later
        ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(mm)), 0, SIZE)
        release.set()
        time.sleep(0.05)
    t0 = time.perf_counter()
    a.shutdown(socket.SHUT_RDWR)
    wt.join(2)
    r["stuck"] = wt.is_alive()
    r["ms"] = (time.perf_counter() - t0) * 1000
    ctypes.memset(ctypes.addressof(ctypes.c_char.from_buffer(mm)), 0, SIZE)
    release.set()
    ct.join(3)
    a.close()
    b.close()
    return r


def cancel_mode():
    random.seed(7)
    for label, kind, delays in (
            ("write-blocked", "write", [0.05] * 5), ("read-blocked", "read", [0.05] * 5),
            ("write-race", "write", [random.random() * 0.001 for _ in range(200)]),
            ("read-race", "read", [random.random() * 0.001 for _ in range(200)]),
            ("write-blocked-WRONG-ORDER", "write", [0.05] * 5)):
        order = "wrong" if "WRONG" in label else "right"
        rs = [cancel_once(kind, d, order) for d in delays]
        print(json.dumps({
            "case": label, "n": len(rs), "stuck": sum(x["stuck"] for x in rs),
            "client_zero_bytes_total": sum(x.get("zero_bytes", 0) for x in rs),
            "errors": dict(collections.Counter(x.get("err") for x in rs)),
            "ms_median": round(statistics.median(x["ms"] for x in rs), 2), "ms_max": round(max(x["ms"] for x in rs), 2),
            "got_max": max(x.get("got", 0) for x in rs), "all_prefix_ok": all(x.get("prefix_ok", False) for x in rs)}))


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "client":
        client_mode(sys.argv[2])
    elif mode == "scan":
        scan_mode()
    else:
        cancel_mode()

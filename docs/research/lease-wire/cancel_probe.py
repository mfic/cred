"""Throwaway probe: can expiry interrupt a thread blocked in synchronous pipe I/O?

Order under test: cancel in-flight I/O, wait for the worker to return, zero.
A client that stalled until after the zero must see a correct prefix of the
value then an end, and never a zero byte. Windows only.

Modes: (none) the measured matrix; "disconnect" runs one DisconnectNamedPipe
case under a 10 s faulthandler timeout, to show whether it hangs.
Order "wrong" is the negative control: zero first, release the client, cancel later.
"""
import collections, ctypes, faulthandler, json, mmap, os, platform, random, statistics, sys, threading, time
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateNamedPipeW.restype = w.HANDLE
k32.CreateNamedPipeW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, ctypes.c_void_p]
k32.ConnectNamedPipe.argtypes = [w.HANDLE, ctypes.c_void_p]
k32.ReadFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
k32.WriteFile.argtypes = [w.HANDLE, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
k32.CancelIoEx.argtypes = [w.HANDLE, ctypes.c_void_p]
k32.CancelSynchronousIo.argtypes = [w.HANDLE]
k32.DisconnectNamedPipe.argtypes = [w.HANDLE]
k32.CloseHandle.argtypes = [w.HANDLE]
k32.OpenThread.restype = w.HANDLE
k32.OpenThread.argtypes = [w.DWORD, w.BOOL, w.DWORD]

SIZE = 256 * 1024
EXPECT = bytes(1 + i % 251 for i in range(SIZE))  # no zero byte, so a zeroed read is visible
counter = 0


PREFETCH = 65536


def run(kind, method, delay, order="right"):
    global counter
    counter += 1
    name = r"\\.\pipe\cred-cancel-probe-%d-%d" % (os.getpid(), counter)
    h = k32.CreateNamedPipeW(name, 3, 0, 1, 4096, 4096, 0, None)
    mm = mmap.mmap(-1, SIZE)
    addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
    if kind == "write":
        mm[:SIZE] = EXPECT
    connected = threading.Event()
    release = threading.Event()
    r = {}

    def worker():
        r["tid"] = threading.get_native_id()
        k32.ConnectNamedPipe(h, None)
        connected.set()
        call = k32.WriteFile if kind == "write" else k32.ReadFile
        done = w.DWORD()
        total = 0
        while total < SIZE:
            if not call(h, addr + total, SIZE - total, ctypes.byref(done), None):
                r["err"] = ctypes.get_last_error()
                break
            total += done.value
            if done.value == 0:
                break
        r["transferred"] = total

    def client():
        for _ in range(500):
            try:
                f = open(name, "r+b", buffering=0)
                break
            except OSError:
                time.sleep(0.002)
        got = bytearray()
        if kind == "read":
            f.write(EXPECT[:SIZE // 8])
        else:
            while len(got) < PREFETCH:  # take some before stalling, so the end of the transfer is seen
                got += f.read(PREFETCH - len(got))
        release.wait()
        end = "eof"
        if kind == "write":
            try:
                while True:
                    c = f.read(65536)
                    if not c:
                        break
                    got += c
            except OSError as e:
                end = "oserror-%s" % e.winerror
        r["client_got"] = len(got)
        r["client_end"] = end
        r["client_prefix_ok"] = bytes(got) == EXPECT[:len(got)]
        r["client_zero_bytes"] = got.count(0)
        try:
            f.close()
        except OSError:
            pass

    wt = threading.Thread(target=worker, daemon=True)
    ct = threading.Thread(target=client, daemon=True)
    wt.start()
    ct.start()
    connected.wait(5)
    time.sleep(delay)

    if order == "wrong":
        ctypes.memset(addr, 0, SIZE)
        release.set()
        time.sleep(0.05)
    t0 = time.perf_counter()
    attempts = 0
    log = []
    th = k32.OpenThread(0x0001, False, r["tid"])  # THREAD_TERMINATE
    while wt.is_alive() and time.perf_counter() - t0 < 2.0:
        attempts += 1
        if method == "CancelSynchronousIo":
            ok = k32.CancelSynchronousIo(th)
        elif method == "CancelIoEx":
            ok = k32.CancelIoEx(h, None)
        elif method == "DisconnectNamedPipe":
            print("# calling DisconnectNamedPipe with the worker blocked in WriteFile", flush=True)
            ok = k32.DisconnectNamedPipe(h)
        log.append((round((time.perf_counter() - t0) * 1000, 2), bool(ok), 0 if ok else ctypes.get_last_error()))
        wt.join(0.005)
    r["log"] = log
    r["stuck"] = wt.is_alive()
    r["ms"] = (time.perf_counter() - t0) * 1000
    r["attempts"] = attempts
    k32.CloseHandle(th)
    if not r["stuck"]:
        k32.CloseHandle(h)  # client sees the end only once the worker has returned
    ctypes.memset(addr, 0, SIZE)  # zero only now
    release.set()
    ct.join(3)
    wt.join(3)
    return r


def summarise(kind, method, delays, order="right"):
    rs = [run(kind, method, d, order) for d in delays]
    ok = [x for x in rs if not x["stuck"]]
    multi = [x["log"] for x in rs if x["attempts"] > 1]
    print(json.dumps({
        "kind": kind, "method": method, "order": order, "n": len(rs), "stuck": len(rs) - len(ok),
        "runs_needing_more_than_one_cancel": len(multi),
        "first_logs_of_those_ms_ok_err": multi[:5],
        "client_zero_bytes_total": sum(x.get("client_zero_bytes", 0) for x in rs),
        "errors": dict(collections.Counter(str(x.get("err")) for x in rs)),
        "ms_median": round(statistics.median(x["ms"] for x in ok), 2) if ok else None,
        "ms_max": round(max(x["ms"] for x in ok), 2) if ok else None,
        "attempts_max": max((x["attempts"] for x in ok), default=None),
        "client_end": dict(collections.Counter(x.get("client_end") for x in rs)),
        "client_got_max": max(x.get("client_got", 0) for x in rs),
        "all_prefix_ok": all(x.get("client_prefix_ok", False) for x in rs),
    }))


adm = ctypes.windll.shell32.IsUserAnAdmin()
w5 = []
for _ in range(50):
    t = time.perf_counter()
    threading.Event().wait(0.005)
    w5.append((time.perf_counter() - t) * 1000)
print("# %s Python %s %s on Windows %s, IsUserAnAdmin=%d; Event.wait(0.005) median %.2f ms, max %.2f ms" % (
    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), platform.python_version(), platform.machine(),
    platform.version(), adm, statistics.median(w5), max(w5)), flush=True)
if sys.argv[1:] == ["disconnect"]:
    faulthandler.dump_traceback_later(10, exit=True)
    summarise("write", "DisconnectNamedPipe", [0.05])
    sys.exit(0)
faulthandler.dump_traceback_later(170, exit=True)
random.seed(7)
for kind in ("write", "read"):
    for method in ("CancelSynchronousIo", "CancelIoEx"):
        summarise(kind, method, [0.05] * 5)
for kind in ("write", "read"):  # the race: cancel may land before the call has blocked
    for method in ("CancelSynchronousIo", "CancelIoEx"):
        summarise(kind, method, [random.random() * 0.001 for _ in range(200)])
summarise("write", "CancelIoEx", [0.05] * 5, order="wrong")  # negative control

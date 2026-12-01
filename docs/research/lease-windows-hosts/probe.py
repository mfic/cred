"""Probe job-object state and detached-spawn survival on Windows hosts.

Throwaway research script for mfic/cred#23. Stdlib + ctypes only.

  probe.py self                         job state of this process (+ ancestry)
  probe.py jobs PID [PID ...]           job state of other processes, found by
                                        enumerating job handles system-wide
  probe.py launch --out DIR --tag T [--stay S]
                                        report own job, spawn two detached
                                        children (#16 flags, with and without
                                        CREATE_BREAKAWAY_FROM_JOB), then exit
                                        (or stay S seconds, to be killed)
  probe.py check --out DIR              which recorded children are still alive
  probe.py cleanup --out DIR            stop file + terminate surviving children

Children sleep until DIR/STOP exists or --life seconds (default 900) pass, so
nothing outlives the experiment for long even if cleanup is forgotten.
"""
import argparse
import ctypes
import ctypes.wintypes as w
import json
import os
import subprocess
import sys
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
kb = ctypes.WinDLL("kernelbase")

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_DUP_HANDLE = 0x0040
PROCESS_TERMINATE = 0x0001
SYNCHRONIZE = 0x00100000
JOB_OBJECT_QUERY = 0x0004
STILL_ACTIVE = 259

DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000

LIMIT_FLAGS = {
    0x00000001: "WORKINGSET",
    0x00000002: "PROCESS_TIME",
    0x00000004: "JOB_TIME",
    0x00000008: "ACTIVE_PROCESS",
    0x00000010: "AFFINITY",
    0x00000020: "PRIORITY_CLASS",
    0x00000040: "PRESERVE_JOB_TIME",
    0x00000080: "SCHEDULING_CLASS",
    0x00000100: "PROCESS_MEMORY",
    0x00000200: "JOB_MEMORY",
    0x00000400: "DIE_ON_UNHANDLED_EXCEPTION",
    0x00000800: "BREAKAWAY_OK",
    0x00001000: "SILENT_BREAKAWAY_OK",
    0x00002000: "KILL_ON_JOB_CLOSE",
    0x00004000: "SUBSET_AFFINITY",
    0x00008000: "JOB_MEMORY_LOW",
}


class BASIC_LIMIT(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", w.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", w.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", w.DWORD),
        ("SchedulingClass", w.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class EXTENDED_LIMIT(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", BASIC_LIMIT),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class HANDLE_ENTRY_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_size_t),
        ("HandleValue", ctypes.c_size_t),
        ("GrantedAccess", w.ULONG),
        ("CreatorBackTraceIndex", w.USHORT),
        ("ObjectTypeIndex", w.USHORT),
        ("HandleAttributes", w.ULONG),
        ("Reserved", w.ULONG),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("th32ProcessID", w.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", w.DWORD),
        ("cntThreads", w.DWORD), ("th32ParentProcessID", w.DWORD),
        ("pcPriClassBase", ctypes.c_long), ("dwFlags", w.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


k32.OpenProcess.restype = w.HANDLE
k32.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]
k32.GetCurrentProcess.restype = w.HANDLE
k32.CloseHandle.argtypes = [w.HANDLE]
k32.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]
k32.QueryInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                          w.DWORD, ctypes.POINTER(w.DWORD)]
k32.DuplicateHandle.argtypes = [w.HANDLE, w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE),
                                w.DWORD, w.BOOL, w.DWORD]
k32.CreateJobObjectW.restype = w.HANDLE
k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, w.LPCWSTR]
k32.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
k32.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
k32.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
k32.CreateToolhelp32Snapshot.restype = w.HANDLE
k32.Process32FirstW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.argtypes = [w.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
k32.ProcessIdToSessionId.argtypes = [w.DWORD, ctypes.POINTER(w.DWORD)]
kb.CompareObjectHandles.argtypes = [w.HANDLE, w.HANDLE]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long
ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, w.ULONG,
                                           ctypes.POINTER(w.ULONG)]


def decode(flags):
    return [n for b, n in LIMIT_FLAGS.items() if flags & b]


def snapshot():
    """pid -> (ppid, exe) for every process."""
    h = k32.CreateToolhelp32Snapshot(0x2, 0)
    e = PROCESSENTRY32W()
    e.dwSize = ctypes.sizeof(e)
    out = {}
    ok = k32.Process32FirstW(h, ctypes.byref(e))
    while ok:
        out[e.th32ProcessID] = (e.th32ParentProcessID, e.szExeFile)
        ok = k32.Process32NextW(h, ctypes.byref(e))
    k32.CloseHandle(h)
    return out


def ancestry(pid, snap):
    chain, seen = [], set()
    while pid in snap and pid not in seen:
        seen.add(pid)
        ppid, exe = snap[pid]
        chain.append(f"{exe}({pid})")
        pid = ppid
    if pid not in snap and pid not in seen:
        chain.append(f"<exited>({pid})")
    return " <- ".join(chain)


def creation_time(pid):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    t = [w.FILETIME() for _ in range(4)]
    k32.GetProcessTimes(h, *[ctypes.byref(x) for x in t])
    k32.CloseHandle(h)
    return (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime


def alive(pid, ctime):
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    code = w.DWORD()
    k32.GetExitCodeProcess(h, ctypes.byref(code))
    t = [w.FILETIME() for _ in range(4)]
    k32.GetProcessTimes(h, *[ctypes.byref(x) for x in t])
    k32.CloseHandle(h)
    ct = (t[0].dwHighDateTime << 32) | t[0].dwLowDateTime
    return code.value == STILL_ACTIVE and ct == ctime


def query_job(hjob):
    """Limit flags + member pids of a job handle (None = caller's own job)."""
    info = EXTENDED_LIMIT()
    ok = k32.QueryInformationJobObject(hjob, 9, ctypes.byref(info), ctypes.sizeof(info), None)
    if not ok:
        return {"error": f"QueryInformationJobObject(Extended) winerror {ctypes.get_last_error()}"}
    flags = info.BasicLimitInformation.LimitFlags
    res = {"LimitFlags": hex(flags), "flags": decode(flags)}
    buf = (ctypes.c_size_t * 4098)()
    if k32.QueryInformationJobObject(hjob, 3, buf, ctypes.sizeof(buf), None):
        # struct: DWORD assigned, DWORD inlist, ULONG_PTR ids[]
        raw = ctypes.cast(buf, ctypes.POINTER(w.DWORD))
        n = raw[1]
        res["members"] = [int(buf[1 + i]) for i in range(n)]
        res["assigned"] = int(raw[0])
    else:
        res["members_error"] = ctypes.get_last_error()
    return res


def in_job(pid=None):
    h = k32.GetCurrentProcess() if pid is None else \
        k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return f"OpenProcess winerror {ctypes.get_last_error()}"
    r = w.BOOL()
    ok = k32.IsProcessInJob(h, None, ctypes.byref(r))
    err = ctypes.get_last_error()
    if pid is not None:
        k32.CloseHandle(h)
    return bool(r.value) if ok else f"IsProcessInJob winerror {err}"


def self_report():
    snap = snapshot()
    pid = os.getpid()
    rep = {"pid": pid, "ppid": os.getppid(), "ctime": creation_time(pid),
           "ancestry": ancestry(pid, snap), "in_job": in_job()}
    sid = w.DWORD()
    k32.ProcessIdToSessionId(pid, ctypes.byref(sid))
    rep["session"] = sid.value
    if rep["in_job"] is True:
        j = query_job(None)
        members = j.get("members", [])
        rep["own_job"] = summarise(j, snap)
        rep["own_job"]["self_is_member"] = pid in members
        rep["own_job"]["explorer_is_member"] = any(
            snap.get(m, (0, ""))[1].lower() == "explorer.exe" for m in members)
    return rep


def summarise(j, snap):
    """Replace the member pid list by a count and the distinct exe names."""
    j = dict(j)
    m = j.pop("members", None)
    if m is not None:
        j["member_count"] = len(m)
        names = sorted({snap.get(x, (0, "?"))[1] for x in m})
        j["member_exes"] = names if len(names) <= 25 else names[:25] + [f"... +{len(names) - 25}"]
    return j


def all_jobs():
    """Every job handle we can duplicate: list of dicts with holder, flags, members."""
    # find the type index of "Job" by creating one and locating our own handle
    mine = k32.CreateJobObjectW(None, None)
    size = 1 << 22
    while True:
        buf = ctypes.create_string_buffer(size)
        need = w.ULONG()
        st = ntdll.NtQuerySystemInformation(64, buf, size, ctypes.byref(need))
        if st == 0:
            break
        if st & 0xFFFFFFFF != 0xC0000004:  # STATUS_INFO_LENGTH_MISMATCH
            raise OSError(f"NtQuerySystemInformation status {st & 0xFFFFFFFF:#x}")
        size = max(size * 2, need.value + (1 << 20))
    count = ctypes.c_size_t.from_buffer(buf, 0).value
    arr = (HANDLE_ENTRY_EX * count).from_buffer(buf, 2 * ctypes.sizeof(ctypes.c_size_t))
    me = os.getpid()
    job_type = next(e.ObjectTypeIndex for e in arr
                    if e.UniqueProcessId == me and e.HandleValue == mine)
    k32.CloseHandle(mine)
    snap = snapshot()
    jobs, procs = [], {}
    for e in arr:
        if e.ObjectTypeIndex != job_type or e.UniqueProcessId == me:
            continue
        pid = e.UniqueProcessId
        if pid not in procs:
            procs[pid] = k32.OpenProcess(PROCESS_DUP_HANDLE, False, pid)
        hp = procs[pid]
        if not hp:
            continue
        dup = w.HANDLE()
        if not k32.DuplicateHandle(hp, e.HandleValue, k32.GetCurrentProcess(),
                                   ctypes.byref(dup), JOB_OBJECT_QUERY, False, 0):
            continue
        holder = f"{snap.get(pid, (0, '?'))[1]}({pid})"
        # Kernel object addresses (e.Object) are hidden from non-admin callers
        # on this Windows build, so dedupe with CompareObjectHandles instead.
        same = next((j for j in jobs if kb.CompareObjectHandles(j["_h"], dup)), None)
        if same:
            if holder not in same["holders"]:
                same["holders"].append(holder)
            k32.CloseHandle(dup)
            continue
        j = query_job(dup)
        j["holders"] = [holder]
        j["_h"] = dup
        jobs.append(j)
    for hp in procs.values():
        if hp:
            k32.CloseHandle(hp)
    return jobs, snap


def jobs_report(pids):
    jobs, snap = all_jobs()
    out = []
    for pid in pids:
        rep = {"pid": pid, "exe": snap.get(pid, (0, "?"))[1],
               "ancestry": ancestry(pid, snap), "in_job": in_job(pid), "jobs": []}
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        for j in jobs:
            r = w.BOOL()
            if h and k32.IsProcessInJob(h, j["_h"], ctypes.byref(r)) and r.value:
                rep["jobs"].append(summarise({k: v for k, v in j.items() if k != "_h"}, snap))
        if h:
            k32.CloseHandle(h)
        out.append(rep)
    for j in jobs:
        k32.CloseHandle(j["_h"])
    return out


def alljobs_report():
    jobs, snap = all_jobs()
    out = [summarise({k: v for k, v in j.items() if k != "_h"}, snap) for j in jobs]
    for j in jobs:
        k32.CloseHandle(j["_h"])
    return out


SPAWNS = [
    ("detached", DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP),
    ("breakaway", DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB),
]


def launch(out, tag, stay, life):
    os.makedirs(out, exist_ok=True)
    rep = {"tag": tag, "launcher": self_report(), "spawns": {}}
    # The launcher may run as pythonw.exe (no console window under Task
    # Scheduler); the agent is always the console python.exe, as in #16.
    exe = os.path.join(os.path.dirname(sys.executable), "python.exe")
    for name, flags in SPAWNS:
        try:
            p = subprocess.Popen(
                [exe, os.path.abspath(__file__), "child", "--out", out,
                 "--tag", f"{tag}-{name}", "--life", str(life)],
                creationflags=flags, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
            rep["spawns"][name] = {"ok": True, "pid": p.pid, "flags": hex(flags)}
        except OSError as ex:
            rep["spawns"][name] = {"ok": False, "flags": hex(flags),
                                   "error": f"{type(ex).__name__}: winerror {getattr(ex, 'winerror', None)} {ex}"}
    # wait for the children to write their own report
    deadline = time.time() + 10
    for name, s in rep["spawns"].items():
        if s["ok"]:
            f = os.path.join(out, f"{tag}-{name}.child.json")
            while not os.path.exists(f) and time.time() < deadline:
                time.sleep(0.1)
    with open(os.path.join(out, f"{tag}.launch.json"), "w") as fh:
        json.dump(rep, fh, indent=1)
    if sys.stdout:  # None under pythonw.exe
        print(json.dumps(rep, indent=1), flush=True)
    if stay:
        time.sleep(stay)


def child(out, tag, life):
    rep = self_report()
    rep["tag"] = tag
    tmp = os.path.join(out, f"{tag}.child.json.tmp")
    with open(tmp, "w") as fh:
        json.dump(rep, fh, indent=1)
    os.replace(tmp, os.path.join(out, f"{tag}.child.json"))
    stop = os.path.join(out, "STOP")
    end = time.time() + life
    while time.time() < end and not os.path.exists(stop):
        time.sleep(0.5)


def children(out):
    for f in sorted(os.listdir(out)):
        if f.endswith(".child.json"):
            with open(os.path.join(out, f)) as fh:
                yield json.load(fh)


def check(out):
    for c in children(out):
        print(f"{c['tag']:<40} pid={c['pid']:<6} alive={alive(c['pid'], c['ctime'])}"
              f"  in_job={c['in_job']}  flags={c.get('own_job', {}).get('flags')}")


def cleanup(out):
    open(os.path.join(out, "STOP"), "w").close()
    time.sleep(1.5)
    for c in children(out):
        if alive(c["pid"], c["ctime"]):
            h = k32.OpenProcess(PROCESS_TERMINATE, False, c["pid"])
            k32.TerminateProcess(h, 1)
            k32.CloseHandle(h)
            print(f"terminated {c['tag']} pid={c['pid']}")
    check(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode")
    ap.add_argument("pids", nargs="*", type=int)
    ap.add_argument("--out")
    ap.add_argument("--tag")
    ap.add_argument("--stay", type=float, default=0)
    ap.add_argument("--life", type=float, default=900)
    a = ap.parse_args()
    if a.mode == "self":
        print(json.dumps(self_report(), indent=1))
    elif a.mode == "tree":  # process trees under top-level WindowsTerminal / Code
        snap = snapshot()
        kids = {}
        for pid, (pp, _) in snap.items():
            kids.setdefault(pp, []).append(pid)

        def tree(pid, d=0):
            print("  " * d + f"{snap[pid][1]}({pid})")
            if d < 5:
                for c in sorted(kids.get(pid, [])):
                    tree(c, d + 1)
        for pid, (pp, exe) in sorted(snap.items()):
            parent = snap.get(pp, (0, ""))[1].lower()
            if exe.lower() in ("windowsterminal.exe", "code.exe") and parent != exe.lower():
                tree(pid)
    elif a.mode == "alljobs":
        print(json.dumps(alljobs_report(), indent=1))
    elif a.mode == "jobs":
        for r in jobs_report(a.pids):
            print(f"{r['exe']}({r['pid']}) IsProcessInJob(any)={r['in_job']}")
            print(f"  ancestry: {r['ancestry']}")
            for j in r["jobs"]:
                print(f"  job {j['LimitFlags']} {'|'.join(j['flags'])} holders={j['holders']}"
                      f" members={j.get('member_count')} {j.get('member_exes')}")
            if not r["jobs"]:
                print("  (no job whose handle this user can duplicate contains it)")
    elif a.mode == "launch":
        launch(a.out, a.tag, a.stay, a.life)
    elif a.mode == "child":
        child(a.out, a.tag, a.life)
    elif a.mode == "check":
        check(a.out)
    elif a.mode == "cleanup":
        cleanup(a.out)


if __name__ == "__main__":
    main()

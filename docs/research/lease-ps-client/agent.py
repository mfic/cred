"""Test lease agent for the PowerShell interop check (Windows only, stdlib + ctypes).

Byte-mode named pipe with the restricted user-only DACL from #16
(O:<sid>D:P(A;;GA;;;<sid>)), PIPE_REJECT_REMOTE_CLIENTS, FIRST_PIPE_INSTANCE.
Framing from #25: 4-byte big-endian length, UTF-8 JSON header with "v":1; if the
header declares "fields":[{"field":..,"len":n}], exactly sum(n) raw bytes follow.
One request per connection. Each connection is logged as one JSON line on stdout,
including the impersonation level, user, elevation and integrity of the client
token as seen through ImpersonateNamedPipeClient.

Usage: python -I agent.py PIPENAME N   (serve N connections, then exit)
Test values are synthetic, defined identically in client.ps1.
"""
import ctypes, hashlib, json, struct, sys, time
from ctypes import wintypes as w

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
adv = ctypes.WinDLL("advapi32", use_last_error=True)
HANDLE, DWORD, BOOL = w.HANDLE, w.DWORD, w.BOOL
INVALID = HANDLE(-1).value

k32.CreateNamedPipeW.restype = HANDLE
k32.CreateNamedPipeW.argtypes = [w.LPCWSTR, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, ctypes.c_void_p]
k32.ConnectNamedPipe.argtypes = [HANDLE, ctypes.c_void_p]
k32.DisconnectNamedPipe.argtypes = [HANDLE]
k32.FlushFileBuffers.argtypes = [HANDLE]
k32.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD), ctypes.c_void_p]
k32.WriteFile.argtypes = [HANDLE, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD), ctypes.c_void_p]
k32.GetCurrentThread.restype = HANDLE
k32.GetCurrentProcess.restype = HANDLE
k32.GetNamedPipeClientProcessId.argtypes = [HANDLE, ctypes.POINTER(w.ULONG)]
k32.CloseHandle.argtypes = [HANDLE]
adv.ImpersonateNamedPipeClient.argtypes = [HANDLE]
adv.OpenThreadToken.argtypes = [HANDLE, DWORD, BOOL, ctypes.POINTER(HANDLE)]
adv.OpenProcessToken.argtypes = [HANDLE, DWORD, ctypes.POINTER(HANDLE)]
adv.GetTokenInformation.argtypes = [HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD)]
adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)]
adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    w.LPCWSTR, DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(w.ULONG)]
adv.GetSecurityInfo.argtypes = [HANDLE, ctypes.c_int, DWORD, ctypes.POINTER(ctypes.c_void_p),
                                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
    ctypes.c_void_p, DWORD, DWORD, ctypes.POINTER(w.LPWSTR), ctypes.POINTER(w.ULONG)]


class SA(ctypes.Structure):
    _fields_ = [("nLength", DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", BOOL)]


def tokinfo(tok, cls):
    n = DWORD()
    adv.GetTokenInformation(tok, cls, None, 0, ctypes.byref(n))
    buf = ctypes.create_string_buffer(n.value)
    if not adv.GetTokenInformation(tok, cls, buf, n, ctypes.byref(n)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buf


def sid_str(p):
    s = w.LPWSTR()
    adv.ConvertSidToStringSidW(p, ctypes.byref(s))
    return s.value


def token_facts(tok):
    user = tokinfo(tok, 1)  # TokenUser: SID_AND_ATTRIBUTES, SID pointer first
    elev = tokinfo(tok, 20)  # TokenElevation
    integ = tokinfo(tok, 25)  # TokenIntegrityLevel
    return {
        "user": sid_str(ctypes.c_void_p.from_buffer(user).value),
        "elevated": struct.unpack("<I", elev.raw[:4])[0],
        "integrity": sid_str(ctypes.c_void_p.from_buffer(integ).value),
    }


def my_facts():
    tok = HANDLE()
    adv.OpenProcessToken(k32.GetCurrentProcess(), 8, ctypes.byref(tok))
    try:
        return token_facts(tok)
    finally:
        k32.CloseHandle(tok)


LEVELS = {0: "Anonymous", 1: "Identification", 2: "Impersonation", 3: "Delegation"}


def client_facts(h):
    out = {}
    pid = w.ULONG()
    if k32.GetNamedPipeClientProcessId(h, ctypes.byref(pid)):
        out["client_pid"] = pid.value
    if not adv.ImpersonateNamedPipeClient(h):
        out["impersonate_error"] = ctypes.get_last_error()
        return out
    try:
        tok = HANDLE()
        if not adv.OpenThreadToken(k32.GetCurrentThread(), 8, True, ctypes.byref(tok)):
            out["open_thread_token_error"] = ctypes.get_last_error()
            return out
        try:
            lvl = tokinfo(tok, 9)  # TokenImpersonationLevel
            out["level"] = LEVELS.get(struct.unpack("<I", lvl.raw[:4])[0])
            out.update(token_facts(tok))
        finally:
            k32.CloseHandle(tok)
    finally:
        if not adv.RevertToSelf():
            raise SystemExit("RevertToSelf failed")
    return out


def read_exact(h, n):
    buf = ctypes.create_string_buffer(n)
    got = 0
    while got < n:
        r = DWORD()
        ok = k32.ReadFile(h, ctypes.byref(buf, got), n - got, ctypes.byref(r), None)
        if not ok or r.value == 0:
            raise EOFError("short read: %d of %d (err %d)" % (got, n, ctypes.get_last_error()))
        got += r.value
    return buf.raw


def write_all(h, data):
    buf = ctypes.create_string_buffer(data, len(data))
    sent = 0
    while sent < len(data):
        r = DWORD()
        if not k32.WriteFile(h, ctypes.byref(buf, sent), len(data) - sent, ctypes.byref(r), None):
            raise OSError("write failed err %d" % ctypes.get_last_error())
        sent += r.value


def send_msg(h, header, raw=b""):
    j = json.dumps(header, ensure_ascii=False).encode("utf-8")
    write_all(h, struct.pack(">I", len(j)) + j + raw)


# --- synthetic test values, identical in client.ps1
VALUES = {
    "tok": "tok-äöü-\U0001F511".encode("utf-8"),
    "bin": bytes(range(256)) + b"\xff\xfe\x00\xc3\x28",  # not valid UTF-8
    "big": bytes((i * 37 + 11) % 251 for i in range(700_000)),  # > 64 KiB pipe buffer
}
HEADER_CAP = 64 * 1024


def serve_one(h, me):
    rec = {"t": time.strftime("%H:%M:%S")}
    (n,) = struct.unpack(">I", read_exact(h, 4))
    if n > HEADER_CAP:
        send_msg(h, {"v": 1, "ok": False, "error": "header too large"})
        rec["refused"] = "header %d" % n
        return rec
    req = json.loads(read_exact(h, n).decode("utf-8"))
    rec.update(client_facts(h))  # after the first read, as ImpersonateNamedPipeClient requires
    rec["same_user"] = rec.get("user") == me["user"]
    rec["op"] = req.get("op")
    if req.get("v") != 1:
        send_msg(h, {"v": 1, "ok": False, "error": "protocol version %r not supported; end or revoke the lease and create a new one" % req.get("v")})
        rec["refused"] = "version %r" % req.get("v")
        return rec
    if not rec["same_user"] or rec.get("level") is None:
        send_msg(h, {"v": 1, "ok": False, "error": "not the agent's user"})
        rec["refused"] = "identity"
        return rec
    if req["op"] == "read":
        names = req["names"]
        if any(x not in VALUES for x in names):
            send_msg(h, {"v": 1, "ok": False, "error": "no such name"})
            rec["refused"] = "names"
            return rec
        raw = b"".join(VALUES[x] for x in names)
        fields = [{"field": x, "len": len(VALUES[x])} for x in names]
        if req.get("test") == "short":  # negative control: declare everything, send less, close
            raw = raw[: len(raw) - 1000]
            rec["short_by"] = 1000
        if req.get("test") == "slow":  # positive control for the client's read loop: raw in 100 kB chunks, 20 ms apart
            send_msg(h, {"v": 1, "ok": True, "fields": fields})
            for i in range(0, len(raw), 100_000):
                time.sleep(0.02)
                write_all(h, raw[i:i + 100_000])
            rec["chunked"] = 100_000
        else:
            send_msg(h, {"v": 1, "ok": True, "fields": fields}, raw)
        rec["sent_raw"] = len(raw)
    elif req["op"] == "create":
        got = {}
        for f in req["fields"]:
            got[f["field"]] = hashlib.sha256(read_exact(h, f["len"])).hexdigest()
        rec["received_match"] = {k: v == hashlib.sha256(VALUES[k]).hexdigest() for k, v in got.items()}
        send_msg(h, {"v": 1, "ok": True, "sha256": got})
    return rec


def main():
    name, count = sys.argv[1], int(sys.argv[2])
    me = my_facts()
    sddl = "O:%sD:P(A;;GA;;;%s)" % (me["user"], me["user"])
    psd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(psd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    sa = SA(ctypes.sizeof(SA), psd, False)
    h = k32.CreateNamedPipeW("\\\\.\\pipe\\" + name, 0x3 | 0x80000, 0x8, 1, 65536, 65536, 0, ctypes.byref(sa))
    if h == INVALID:
        raise ctypes.WinError(ctypes.get_last_error())
    # read back what the pipe actually carries (owner + DACL)
    sd, sds = ctypes.c_void_p(), w.LPWSTR()
    adv.GetSecurityInfo(h, 1, 0x1 | 0x4, None, None, None, None, ctypes.byref(sd))  # SE_FILE_OBJECT, OWNER|DACL
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x1 | 0x4, ctypes.byref(sds), None)
    print(json.dumps({"agent": me, "pipe": name, "sddl_readback": sds.value,
                      "python": sys.version.split()[0]}), flush=True)
    for _ in range(count):
        if not k32.ConnectNamedPipe(h, None) and ctypes.get_last_error() != 535:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            rec = serve_one(h, me)
        except Exception as e:  # noqa: BLE001 -- logged, next connection
            rec = {"error": repr(e)}
        k32.FlushFileBuffers(h)  # no I/O pending here, so Disconnect is safe (#25)
        k32.DisconnectNamedPipe(h)
        print(json.dumps(rec), flush=True)
    k32.CloseHandle(h)


if __name__ == "__main__":
    main()

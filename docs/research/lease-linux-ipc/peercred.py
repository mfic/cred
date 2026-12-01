"""SO_PEERCRED on an AF_UNIX socket in $XDG_RUNTIME_DIR, stdlib only.

Run as the user under test, inside a login session:

    python3 peercred.py            # same-user round trip, both directions
    python3 peercred.py connect P  # try to connect to someone else's socket P

The same-user run binds $XDG_RUNTIME_DIR/cred-peercred/agent.sock (directory
0700), forks a client, and prints what each side reads with
getsockopt(SO_PEERCRED) next to what the other side says about itself. It does
this twice: once with a plain socket, once with multiprocessing.connection.
"""

import ast
import multiprocessing.connection as mpc
import os
import socket
import struct
import sys
import time

FMT = "3i"  # struct ucred { pid_t pid; uid_t uid; gid_t gid; }


def peercred(sock):
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(FMT))
    return struct.unpack(FMT, raw)


def me():
    return (os.getpid(), os.getuid(), os.getgid())


def sockdir():
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base:
        sys.exit("XDG_RUNTIME_DIR is not set")
    path = os.path.join(base, "cred-peercred")
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def plain(path):
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    st = os.stat(os.path.dirname(path))
    print(f"[plain] dir mode={oct(st.st_mode & 0o777)} owner uid={st.st_uid}")
    print(f"[plain] socket mode={oct(os.stat(path).st_mode & 0o777)}")
    child = os.fork()
    if child == 0:
        srv.close()
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(path)
        server_seen = peercred(c)
        c.sendall(repr((me(), server_seen)).encode())
        c.close()
        os._exit(0)
    conn, _ = srv.accept()
    client_seen = peercred(conn)
    data = b""
    while chunk := conn.recv(4096):
        data += chunk
    client_self, server_seen = ast.literal_eval(data.decode())
    conn.close()
    os.waitpid(child, 0)
    srv.close()
    os.unlink(path)
    print(f"[plain] server self          pid,uid,gid = {me()}")
    print(f"[plain] server reads client  pid,uid,gid = {client_seen}")
    print(f"[plain] client says it is    pid,uid,gid = {client_self}")
    print(f"[plain] client reads server  pid,uid,gid = {server_seen}")
    print(f"[plain] fork() returned child pid       = {child}")
    ok = client_seen == client_self and server_seen == me() and child == client_seen[0]
    print(f"[plain] MATCH = {ok}")
    return ok


def mp(path):
    if os.path.exists(path):
        os.unlink(path)
    lst = mpc.Listener(path, family="AF_UNIX")
    child = os.fork()
    if child == 0:
        c = mpc.Client(path, family="AF_UNIX")
        s = socket.socket(fileno=os.dup(c.fileno()))
        c.send((me(), peercred(s)))
        s.close()
        c.close()
        os._exit(0)
    conn = lst.accept()
    s = socket.socket(fileno=os.dup(conn.fileno()))
    client_seen = peercred(s)
    s.close()
    client_self, server_seen = conn.recv()
    conn.close()
    os.waitpid(child, 0)
    lst.close()
    print(f"[mpc]   server reads client  pid,uid,gid = {client_seen}")
    print(f"[mpc]   client says it is    pid,uid,gid = {client_self}")
    print(f"[mpc]   client reads server  pid,uid,gid = {server_seen} (server is {me()})")
    ok = client_seen == client_self and server_seen == me()
    print(f"[mpc]   MATCH = {ok}")
    print(f"[mpc]   socket left behind after close: {os.path.exists(path)}")
    return ok


def connect_other(path):
    print(f"[cross] I am uid={os.getuid()}; connecting to {path}")
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        c.connect(path)
        print(f"[cross] CONNECTED; server is {peercred(c)}")
    except OSError as e:
        print(f"[cross] {type(e).__name__}: errno={e.errno} {e.strerror}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "connect":
        connect_other(sys.argv[2])
        sys.exit(0)
    if len(sys.argv) == 2 and sys.argv[1] == "serve":
        # Hold a socket open for the cross-user test, then clean up.
        d = sockdir()
        p = os.path.join(d, "agent.sock")
        if os.path.exists(p):
            os.unlink(p)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(p)
        srv.listen(1)
        print(f"[serve] listening on {p}", flush=True)
        time.sleep(float(os.environ.get("SERVE_SECONDS", "8")))
        srv.close()
        os.unlink(p)
        sys.exit(0)
    print(f"python {sys.version.split()[0]}, SO_PEERCRED={socket.SO_PEERCRED}")
    d = sockdir()
    a = plain(os.path.join(d, "agent.sock"))
    b = mp(os.path.join(d, "agent-mp.sock"))
    os.rmdir(d)
    sys.exit(0 if a and b else 1)

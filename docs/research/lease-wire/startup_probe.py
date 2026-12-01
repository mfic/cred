"""Startup cost of -X dev: 10 cold starts each, importing what the agent would."""
import subprocess, sys, time

IMPORTS = "import ctypes, json, mmap, socket, threading"
for label, args in (("default", ["-I"]), ("-X dev", ["-I", "-X", "dev"])):
    ts = []
    for _ in range(10):
        t = time.perf_counter()
        subprocess.run([sys.executable, *args, "-c", IMPORTS], check=True)
        ts.append(round((time.perf_counter() - t) * 1000, 1))
    print(label, "median", sorted(ts)[5], "samples_ms", ts)

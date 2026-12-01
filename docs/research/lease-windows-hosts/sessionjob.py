"""Members of the caller's own (innermost) job, grouped by exe name.

  sessionjob.py

Also lists host processes (terminals, editors, shells under Windows
Terminal) that are *not* members of that job.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe as p  # noqa: E402

snap = p.snapshot()
j = p.query_job(None)
print("caller:", p.ancestry(os.getpid(), snap))
print("caller's own job (QueryInformationJobObject(NULL)):", j["LimitFlags"],
      p.decode(int(j["LimitFlags"], 16)), "members", len(j["members"]))
names = {}
for m in j["members"]:
    names.setdefault(snap.get(m, (0, "?"))[1], []).append(m)
for k in sorted(names, key=str.lower):
    print(f"  {k}: {sorted(names[k])}")
hosts = ("windowsterminal.exe", "openconsole.exe", "code.exe", "explorer.exe",
         "claude.exe", "wezterm-gui.exe")
interest = [pid for pid, (pp, exe) in snap.items()
            if exe.lower() in hosts
            or (exe.lower() in ("pwsh.exe", "powershell.exe")
                and snap.get(pp, (0, ""))[1].lower() == "windowsterminal.exe")]
print("host processes NOT in this job:",
      [f"{snap[x][1]}({x})" for x in interest if x not in j["members"]])

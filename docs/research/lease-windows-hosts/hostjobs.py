"""Print the job objects held by terminal / editor / agent host processes.

  hostjobs.py

Lists every job whose handle this (non-admin) user can duplicate and whose
holder is one of the host executables below, plus the set of all holders.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import probe as p  # noqa: E402

KEEP = ("claude.exe", "code.exe", "windowsterminal.exe", "openconsole.exe",
        "wezterm-gui.exe", "pwsh.exe", "powershell.exe", "explorer.exe", "sshd.exe")

print("caller:", p.ancestry(os.getpid(), p.snapshot()))
jobs = p.alljobs_report()
print(f"{len(jobs)} distinct duplicable job objects; those held by {', '.join(KEEP)}:")
for j in jobs:
    if any(h.split("(")[0].lower() in KEEP for h in j["holders"]):
        print(f"  {j['LimitFlags']} {'|'.join(j['flags'])} holders={j['holders']}"
              f" members={j.get('member_count')} {j.get('member_exes')}")
print("all holder exes among duplicable jobs:",
      sorted({h.split("(")[0] for j in jobs for h in j["holders"]}))

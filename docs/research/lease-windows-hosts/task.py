"""Write a one-shot Task Scheduler XML that runs probe.py launch.

  task.py OUT_XML RUN_DIR TAG [STAY_SECONDS]

Runs as the current user, interactive token, least privilege, hidden, under
pythonw.exe so no console window appears. Register with
  schtasks /Create /TN NAME /XML OUT_XML /F
"""
import os
import sys
from xml.sax.saxutils import escape

out_xml, run_dir, tag = sys.argv[1:4]
stay = sys.argv[4] if len(sys.argv) > 4 else "0"
pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
probe = os.path.join(os.path.dirname(os.path.abspath(__file__)), "probe.py")
args = f'"{probe}" launch --out "{run_dir}" --tag {tag} --stay {stay}'
user = os.environ["USERDOMAIN"] + "\\" + os.environ["USERNAME"]
xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><TimeTrigger><StartBoundary>2099-01-01T00:00:00</StartBoundary><Enabled>false</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>{escape(pyw)}</Command><Arguments>{escape(args)}</Arguments></Exec></Actions>
</Task>
"""
with open(out_xml, "w", encoding="utf-16") as fh:
    fh.write(xml)
print(out_xml)

# usage: bash run.sh  (cwd = this folder) -> agent-out.txt, client-out.txt
P=cred-agent-pstest-$RANDOM
python -I agent.py $P 23 > agent-out.txt 2>&1 &
AG=$!
sleep 1
powershell.exe -NoProfile -c '"# " + (Get-Date).ToUniversalTime().ToString("u") + " " + [Environment]::OSVersion.VersionString + " " + (Get-CimInstance Win32_OperatingSystem).Caption + " UICulture=" + (Get-UICulture).Name' | tr -d '' > client-out.txt
run(){ "$@" 2>&1 | tr -d '' >> client-out.txt; }
for exe in powershell.exe pwsh.exe; do
  for c in read create slow short version; do run $exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $P -Case $c; done
  for l in Default None Anonymous Impersonation; do run $exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $P -Level $l; done
  for c in read slow; do run $exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $P -Case $c -Naive; done
done
run pwsh.exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $P -CurrentUserOnly
wait $AG
# owner-check negative controls: pipes owned by Administrators and by SYSTEM
for exe in powershell.exe pwsh.exe; do for f in InitShutdown srvsvc; do run $exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $f -Case foreign; done; done
for f in InitShutdown srvsvc; do run pwsh.exe -NoProfile -ExecutionPolicy Bypass -File client.ps1 -Pipe $f -Case foreign -CurrentUserOnly; done

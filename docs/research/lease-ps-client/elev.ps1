# Agent side (non-elevated, started first): python -I agent.py cred-agent-pstest-elev 3 > agent-elev-out.txt
# Run from an ELEVATED prompt. Runs the read case against the non-elevated agent
# from elevated PS 5.1 and PS 7, with and without CurrentUserOnly, into elev-out-<time>.txt.
param([string]$Pipe = 'cred-agent-pstest-elev')
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $here ('elev-out-' + (Get-Date -Format 'HHmmss') + '.txt')  # one file per run, never overwritten
$c = Join-Path $here 'client.ps1'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $c -Pipe $Pipe | Add-Content $out
& pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $c -Pipe $Pipe | Add-Content $out
& pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $c -Pipe $Pipe -CurrentUserOnly | Add-Content $out
Get-Content $out

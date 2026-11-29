# Prepara o runner Windows (DESCARTÁVEL) para o acesso sem agente: administrador local com palavra-passe conhecida, WMI e SMB acessíveis.
$ErrorActionPreference = 'Continue'
$pw = ConvertTo-SecureString 'Omx-Ci-Pass-1!' -AsPlainText -Force
if (-not (Get-LocalUser -Name omxci -ErrorAction SilentlyContinue)) { New-LocalUser -Name omxci -Password $pw -PasswordNeverExpires | Out-Null }
Add-LocalGroupMember -Group Administrators -Member omxci -ErrorAction SilentlyContinue
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f | Out-Null
Enable-NetFirewallRule -DisplayGroup 'Windows Management Instrumentation (WMI)' -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue
Set-NetFirewallRule -Name 'FPS-SMB-In-TCP' -Enabled True -Profile Any -ErrorAction SilentlyContinue
foreach ($s in 'winmgmt','LanmanServer','RpcSs') { Set-Service $s -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $s -ErrorAction SilentlyContinue }
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
"WIN_IP=$ip" | Out-File -Append -Encoding utf8 $env:GITHUB_ENV
"Runner Windows pronto: $ip"
foreach ($p in 135,445) { $r = Test-NetConnection -ComputerName $ip -Port $p -WarningAction SilentlyContinue; "porta $p -> $($r.TcpTestSucceeded)" }

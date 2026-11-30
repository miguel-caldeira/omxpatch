"""Inventário SEM agente e SEM Ansible: corre um pequeno script no equipamento através dos transportes nativos (SSH em Linux/macOS, WMI/DCOM + SMB em
Windows) e devolve o mesmo relatório que o agente (software, SO, IP, portas à escuta, reinício pendente, hotfixes).

É o caminho por omissão do botão «Inventário» dos ativos «Sem agente»: não depende de o Ansible estar instalado, ativo ou com as coleções certas."""
from __future__ import annotations

import json
import os
import re
import tempfile
import uuid

from ..extensions import db
from ..models import Task
from ..transports import AuthError, ConnectError, TransportError

NATIVE_TYPES = ("inventory", "update_scan")

# --------------------------------------------------------------------------- scripts remotos

_SH = r"""
echo '@@os'; cat /etc/os-release 2>/dev/null || true; sw_vers 2>/dev/null || true
echo '@@host'; (hostname -f 2>/dev/null || hostname) 2>/dev/null
echo '@@arch'; uname -m 2>/dev/null
echo '@@cpu'; (nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null) || true
echo '@@mem'; (grep -i '^MemTotal' /proc/meminfo 2>/dev/null || sysctl -n hw.memsize 2>/dev/null) || true
echo '@@net'; (ip -4 route get 1.1.1.1 2>/dev/null | head -1) || true; (ip -o link 2>/dev/null | head -5) || true; (ifconfig 2>/dev/null | head -20) || true
echo '@@reboot'; [ -f /var/run/reboot-required ] && echo yes || true
echo '@@boot'; (uptime -s 2>/dev/null) || true
echo '@@ports'; (ss -H -tln 2>/dev/null || netstat -tln 2>/dev/null || lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null) | head -300
echo '@@sw'
if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null
elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null
elif command -v apk >/dev/null 2>&1; then apk info -v 2>/dev/null | sed 's/-\([0-9]\)/\t\1/'
elif [ -d /Applications ]; then
  for a in /Applications/*.app; do v=$(defaults read "$a/Contents/Info" CFBundleShortVersionString 2>/dev/null); printf '%s\t%s\n' "$(basename "$a" .app)" "$v"; done
  (command -v brew >/dev/null 2>&1 && brew list --versions 2>/dev/null | awk '{print $1"\t"$2}') || true
fi
echo '@@end'
"""

_PS1 = r"""
$ErrorActionPreference = 'SilentlyContinue'
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$sw = @(Get-ItemProperty $paths | Where-Object { $_.DisplayName } | ForEach-Object { @{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; vendor = [string]$_.Publisher } })
$hf = @(Get-HotFix | ForEach-Object { [string]$_.HotFixID })
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$nic = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -and $_.IPAddress } | Select-Object -First 1
$ports = @(Get-NetTCPConnection -State Listen | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\PendingFileRenameOperations') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$fq = [string]$cs.Name; if ($cs.PartOfDomain -and $cs.Domain) { $fq = ([string]$cs.Name + '.' + [string]$cs.Domain).ToLower() }
$out = @{
  status = 'succeeded'; os_name = [string]$os.Caption; os_version = [string]$os.Version; fqdn = $fq
  ip = $(if ($nic) { [string]$nic.IPAddress[0] } else { '' }); mac = $(if ($nic) { [string]$nic.MACAddress } else { '' })
  reboot_pending = [bool]$rb; hotfixes = $hf; software = $sw; open_ports = $ports
  last_boot = $(if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('s') } else { '' })
  hardware = @{ cpu_count = [int]$cs.NumberOfLogicalProcessors; ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1); arch = [string]$os.OSArchitecture }
}
$json = $out | ConvertTo-Json -Depth 6 -Compress
[IO.File]::WriteAllText('@@OUT@@', $json, (New-Object Text.UTF8Encoding $false))
"""

# --------------------------------------------------------------------------- análise


def _sections(text: str) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    cur = None
    for line in text.splitlines():
        m = re.fullmatch(r"@@(\w+)", line.strip())
        if m:
            cur = m.group(1)
            out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v).strip("\n") for k, v in out.items()}


def parse_posix(text: str) -> dict:
    """Converte a saída do script POSIX no relatório de inventário do agente."""
    s = _sections(text)
    osr = {}
    for line in s.get("os", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            osr[k.strip()] = v.strip().strip('"')
        elif ":" in line:
            k, v = line.split(":", 1)
            osr["sw_" + k.strip()] = v.strip()
    if osr.get("sw_ProductName"):                               # macOS (sw_vers)
        name, ver = osr["sw_ProductName"], osr.get("sw_ProductVersion", "")
        fam = "macos"
    else:
        name, ver = osr.get("NAME", "Linux"), osr.get("VERSION_ID", "")
        fam = "linux"
    ip = mac = ""
    net = s.get("net", "")
    m = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", net)
    if m:
        ip = m.group(1)
    m = re.search(r"link/ether ([0-9a-f:]{17})", net, re.I) or re.search(r"ether ([0-9a-f:]{17})", net, re.I)
    if m:
        mac = m.group(1).lower()
    ports = sorted({int(p) for p in re.findall(r"[:.](\d{1,5})\s", " ".join(l + " " for l in s.get("ports", "").splitlines())) if 0 < int(p) < 65536})
    sw = []
    for line in s.get("sw", "").splitlines():
        if "\t" in line:
            n, v = line.split("\t", 1)
            if n.strip():
                sw.append({"name": n.strip()[:255], "version": v.strip()[:120]})
    mem = re.search(r"(\d+)", s.get("mem", ""))
    gb = 0.0
    if mem:
        val = int(mem.group(1))
        gb = round((val * 1024 if "MemTotal" in s.get("mem", "") else val) / 1024 ** 3, 1)
    cpu = re.search(r"\d+", s.get("cpu", ""))
    rep = {"status": "succeeded", "os_name": f"{name} {ver}".strip(), "os_version": ver, "os_family": fam, "fqdn": s.get("host", "").splitlines()[0].strip() if s.get("host") else "",
           "ip": ip, "mac": mac, "reboot_pending": "yes" in s.get("reboot", ""), "open_ports": ports, "software": sw,
           "hardware": {"cpu_count": int(cpu.group(0)) if cpu else 0, "ram_gb": gb, "arch": s.get("arch", "").strip()}}
    if s.get("boot", "").strip():
        rep["last_boot"] = s["boot"].strip().replace(" ", "T")
    return rep


def parse_windows(raw: bytes) -> dict:
    data = json.loads(raw.decode("utf-8-sig", "replace"))

    def lst(v):
        return v if isinstance(v, list) else ([] if v in (None, "") else [v])
    data["software"] = [x for x in lst(data.get("software")) if isinstance(x, dict) and x.get("name")]
    data["hotfixes"] = [str(x) for x in lst(data.get("hotfixes"))]
    data["open_ports"] = [int(p) for p in lst(data.get("open_ports")) if str(p).isdigit()]
    data["os_family"] = "windows"
    return data


# --------------------------------------------------------------------------- execução


def _explain(exc: Exception, kind: str) -> str:
    if isinstance(exc, AuthError):
        return ("Autenticação recusada: confirme o utilizador e a palavra-passe/chave na credencial" +
                (" (conta de administrador; DOMINIO\\utilizador; LocalAccountTokenFilterPolicy em contas locais)." if kind == "wmi" else " (e o sudo, se necessário)."))
    if isinstance(exc, ConnectError):
        return f"Sem ligação ({kind.upper()}): {exc}. Abra as portas {'135 e 445' if kind == 'wmi' else '22'} entre o servidor OMXPatch e o ativo."
    return str(exc)


def collect_inventory(t, kind: str) -> dict:
    """Inventário por um transporte já aberto (sem base de dados): relatório do agente, ou ``status: failed`` com a causa."""
    if kind == "wmi":
        return _windows(t)
    r = t.run(_SH, timeout=180)
    if r.rc != 0 and not r.out.strip():
        return {"status": "failed", "output": f"O script de inventário falhou (código {r.rc}): {(r.err or '').strip()[:500]}"}
    rep = parse_posix(r.out)
    if not rep["software"] and not rep["os_name"].strip():
        return {"status": "failed", "output": "O equipamento não devolveu dados de inventário (shell inesperada?): " + r.out[:300]}
    return rep


def collect_updates(t, kind: str):
    """Descoberta de atualizações por um transporte aberto: (itens, origem, nota). Levanta ``RuntimeError`` com a causa."""
    if kind == "wmi":
        return _wua_scan(t)
    from omxpatch_agent.updates import linux as lx
    rem = _Remote(t)
    for name, fn in (("apt", lx.scan_apt), ("dnf", lx.scan_dnf), ("zypper", lx.scan_zypper)):
        res = fn(refresh=rem.sudo, _run=rem.run, _which=rem.which)
        if res is not None:
            items, note = res
            if name == "dnf":
                name = "dnf" if rem.which("dnf") else "yum"
                if items and not any(i.get("category") == "security" for i in items):
                    note += " (nenhuma classificada como de segurança: o sistema pode não publicar metadados de erratas — ex. CentOS 7, fim de suporte)"
            if not rem.sudo:
                note += " (sem root nem sudo: lista de pacotes não atualizada com `apt-get update`/`dnf --refresh`; dados da última atualização local)"
            return items, name, note
    raise RuntimeError("Nenhum gestor de pacotes suportado no equipamento (apt, dnf/yum, zypper).")


def run(task: Task) -> dict:
    """Executa a tarefa nativa (inventário ou descoberta de atualizações). Devolve o relatório (ou ``status: failed`` com a causa e o remédio)."""
    from . import agent_deploy
    asset = task.asset
    try:
        kind, v = agent_deploy._conn(asset)
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Configuração de ligação inválida: {exc}\nDefina a credencial e o utilizador do ativo (Ativos → editar)."}
    try:
        t = agent_deploy._transport(kind, v)
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Não foi possível preparar a ligação {kind.upper()}: {exc}. Execute: sudo /opt/omxpatch/venv/bin/omxpatch ansible-doctor --fix"}
    try:
        with t:
            if task.type == "update_scan":
                return _update_scan(task, t, kind)
            rep = collect_inventory(t, kind)
            if rep.get("status") == "failed":
                return rep
    except (AuthError, ConnectError, TransportError) as exc:
        return {"status": "failed", "output": _explain(exc, kind)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"{'Descoberta de atualizações' if task.type == 'update_scan' else 'Inventário'} sem agente falhou ({kind.upper()}): {exc}"}
    rep["output"] = f"Inventário recolhido por {kind.upper()} sem agente: {len(rep.get('software', []))} itens de software."
    return rep


class _Remote:
    """Adapta um transporte (SSH) ao «runner» dos analisadores do agente, para reutilizar a mesma lógica de descoberta no equipamento remoto."""

    def __init__(self, t):
        import shlex
        self.t, self.q = t, shlex.quote
        self.root = t.run("id -u", timeout=30).out.strip() == "0"
        self.sudo = self.root or t.run("sudo -n true", timeout=30).rc == 0
        self._which: dict[str, bool] = {}

    def run(self, cmd, timeout=3600, input_text=None, env=None):
        from omxpatch_agent.runner import Result
        line = " ".join(self.q(str(c)) for c in cmd)
        pre = "".join(f"{k}={self.q(v)} " for k, v in (env or {}).items())
        sudo = "" if self.root or not self.sudo else "sudo -n "
        r = self.t.run(f"{sudo}env {pre}{line} 2>&1" if (sudo or pre) else f"{line} 2>&1", timeout=min(int(timeout), 1800))
        return Result(r.rc, r.out)

    def which(self, name):
        if name not in self._which:
            self._which[name] = self.t.run(f"command -v {self.q(name)}", timeout=30).rc == 0
        return self._which[name]


def _update_scan(task: Task, t, kind: str) -> dict:
    """Descobre as atualizações pendentes e grava-as em «Atualizações» (como o agente faria)."""
    try:
        items, src, note = collect_updates(t, kind)
    except RuntimeError as exc:
        return {"status": "failed", "output": str(exc)}
    return ingest_scan(task, items, src, f"Descoberta por {kind.upper()} sem agente: {note}")


def ingest_scan(task: Task, items: list, src: str, note: str) -> dict:
    """Grava a descoberta de atualizações de um ativo sem agente (qualquer motor) e devolve o relatório da tarefa."""
    import time

    from ..models import Tenant
    from . import updates
    for it in items:
        it["source"], it["installer"] = src, "ansible"                  # aplica-se pelo motor sem agente
        it.setdefault("package", it.get("name", ""))
    scan = {"scan_id": f"native-{task.id}-{int(time.time())}", "scanned_at": time.time(), "updates": items, "sources": {src: {"ok": True, "count": len(items)}}}
    tenant = db.session.get(Tenant, task.tenant_id)
    try:
        updates.ingest(tenant, None, task.asset, scan)
    except updates.ScanError as exc:
        return {"status": "failed", "output": f"A consola recusou a descoberta: {exc}"}
    return {"status": "succeeded", "output": note, "updates": len(items)}


def _wua_scan(t):
    import uuid as _uuid

    from omxpatch_agent.updates import windows as wu
    ident = _uuid.uuid4().hex[:10]
    ps, out = rf"C:\Windows\Temp\omx-wua-{ident}.ps1", rf"C:\Windows\Temp\omx-wua-{ident}.json"
    fd, local = tempfile.mkstemp(prefix="omx-wua-")
    try:
        os.write(fd, ("\ufeff" + f"$OutFile = '{out}'\n" + wu.WUA_SCRIPT).encode("utf-8"))
        os.close(fd)
        t.put(local, ps)
    finally:
        try:
            os.unlink(local)
        except OSError:
            pass
    try:
        r = t.run(f'powershell -NoProfile -ExecutionPolicy Bypass -File "{ps}"', timeout=1800)
        if r.rc != 0:
            raise RuntimeError("Windows Update: " + wu._wua_hint(r.out + r.err))
        try:
            raw = t.get(out).decode("utf-8-sig", "replace")
        except TransportError:
            raise RuntimeError("Windows Update: o PowerShell não devolveu resultado. Saída: " + repr((r.out + r.err).strip()[:300])) from None
        if not raw.strip():
            raise RuntimeError("Windows Update: o PowerShell não devolveu resultado (ficheiro vazio). Saída: " + repr((r.out + r.err).strip()[:300]))
        items = wu.parse_wua_json(raw)
        return items, "wua", f"{len(items)} atualização(ões) do Windows Update"
    finally:
        try:
            t.run(f'del /f /q "{ps}" "{out}"', timeout=30)
        except TransportError:
            pass


def _windows(t) -> dict:
    ident = uuid.uuid4().hex[:10]
    ps, out = rf"C:\Windows\Temp\omx-inv-{ident}.ps1", rf"C:\Windows\Temp\omx-inv-{ident}.json"
    script = ("\ufeff" + _PS1.replace("@@OUT@@", out)).encode("utf-8")
    fd, local = tempfile.mkstemp(prefix="omx-inv-")
    try:
        os.write(fd, script)
        os.close(fd)
        t.put(local, ps)
    finally:
        try:
            os.unlink(local)
        except OSError:
            pass
    try:
        r = t.run(f'powershell -NoProfile -ExecutionPolicy Bypass -File "{ps}"', timeout=300)
        try:
            raw = t.get(out)
        except TransportError:
            return {"status": "failed", "output": f"O PowerShell não produziu resultado (código {r.rc}): {(r.out + r.err).strip()[:500]}"}
        return parse_windows(raw)
    finally:
        try:
            t.run(f'del /f /q "{ps}" "{out}"', timeout=30)
        except TransportError:
            pass

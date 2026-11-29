"""Aplicar patches, validar e atualizar o sistema SEM agente e SEM Ansible: Linux por SSH (apt, dnf/yum, zypper) e Windows por WMI (Windows Update
como SYSTEM através de uma tarefa agendada — o Windows Update recusa instalar a partir de uma sessão remota —, MSI e EXE do repositório).

Devolve os mesmos relatórios que os playbooks/agente (``patch``, ``validate``, ``os_update``/``sw_update``). O que não cobre (winget/Chocolatey/Homebrew,
CyberArk, equipamentos de rede) continua a exigir o Ansible ou o agente — ``supports`` diz quando."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import uuid

from ..models import Task
from ..transports import AuthError, ConnectError, TransportError

SAFE_PKG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+:@=~-]{0,200}$")
KB_RE = re.compile(r"(?i)^KB\d{6,8}$")
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
WIN_TIMEOUT_S = 2 * 3600
POLL_S = 10.0


def supports(task: Task) -> bool:
    """A tarefa tem implementação nativa (SSH/WMI)? Se não, usa-se o Ansible (ou o agente)."""
    a, p = task.asset, task.payload_data
    win = a.os_family == "windows"
    if task.type == "validate":
        return a.os_family in ("windows", "linux")
    if task.type == "patch":
        inst = str(p.get("installer") or "").lower()
        return a.os_family == "linux" or (win and inst in ("wua", "msi", "exe", ""))
    if task.type in ("os_update", "sw_update"):
        scope = str(p.get("omx_scope") or "os")
        if a.os_family == "linux":
            return True
        return win and scope == "os" and task.type == "os_update"
    return False


# --------------------------------------------------------------------------- Linux


def _mgr(rem) -> str:
    for m in ("apt-get", "dnf", "yum", "zypper"):
        if rem.which(m):
            return m
    return ""


def _version(rem, mgr: str, pkg: str) -> str:
    if mgr == "apt-get":
        r = rem.run(["dpkg-query", "-W", "-f", "${Version}", pkg], 60)
    else:
        r = rem.run(["rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg], 60)
    return r.out.strip() if r.rc == 0 and "not installed" not in r.out and "não está instalado" not in r.out else ""


def _install_cmd(mgr: str, pkgs: list[str]) -> tuple[list[str], dict]:
    if mgr == "apt-get":
        return ["apt-get", "install", "-y", "-q", "--only-upgrade", *pkgs], APT_ENV
    if mgr in ("dnf", "yum"):
        return [mgr, "upgrade", "-y", *pkgs], {}
    return ["zypper", "--non-interactive", "update", *pkgs], {}


def _reboot_needed(t) -> bool:
    return t.run("test -f /var/run/reboot-required", timeout=30).rc == 0


def _reboot(rem, p: dict, ok: bool, needed: bool) -> str:
    policy = p.get("reboot_policy", "if_needed")
    if ok and (policy == "force" or (policy == "if_needed" and needed)):
        from omxpatch_agent import reboot
        n = reboot.clamp(p.get("reboot_notice_min", 2))
        rem.run(["shutdown", "-r", f"+{n}", reboot.MSG], 30)
        return f"\nReinício agendado para daqui a {n} minuto(s)."
    return ""


def _need_root(rem) -> str:
    return "" if rem.sudo else ("O utilizador não é root e o sudo pede palavra-passe: aplicar atualizações exige root. Adicione «NOPASSWD» ao sudoers do utilizador, "
                                "ou use uma conta root/administrador na credencial.")


def linux_patch(t, p: dict) -> dict:
    from .native_exec import _Remote
    rem = _Remote(t)
    if why := _need_root(rem):
        return {"status": "failed", "output": why}
    pkg = str(p.get("package") or p.get("uid") or "")
    if not SAFE_PKG.match(pkg):
        return {"status": "failed", "output": f"Nome de pacote inválido: {pkg[:80]!r}"}
    mgr = _mgr(rem)
    if not mgr:
        return {"status": "failed", "output": "Nenhum gestor de pacotes suportado no equipamento (apt, dnf/yum, zypper)."}
    before = _version(rem, mgr, pkg)
    if mgr == "apt-get":
        rem.run(["apt-get", "update", "-q"], 900, env=APT_ENV)
    cmd, env = _install_cmd(mgr, [pkg])
    r = rem.run(cmd, 3600, env=env)
    after = _version(rem, mgr, pkg)
    ok = r.rc == 0 and bool(after)
    note = _reboot(rem, p, ok, _reboot_needed(t))
    out = r.out[-8000:] + f"\n\nVersão: {before or '—'} → {after or '—'}" + note
    if not ok:
        out = (f"Falhou ({mgr}, código {r.rc}). " if r.rc else "Pacote não ficou instalado. ") + out
    return {"status": "succeeded" if ok else "failed", "installed_version": after, "previous_version": before, "reboot_pending": False, "output": out}


def linux_validate(t, p: dict) -> dict:
    from . import patches
    from .native_exec import _Remote, _sections
    rem = _Remote(t)
    patch = p.get("patch") or {}
    pkg, fixed = str(patch.get("package") or ""), str(patch.get("version_fixed") or "")
    sw_name = str(p.get("software") or "")
    token = re.sub(r"[^a-z0-9._+-]", "", (sw_name.lower().split(" ")[0] if sw_name else ""))
    mgr = _mgr(rem)
    ver = _version(rem, mgr, pkg) if (pkg and SAFE_PKG.match(pkg) and mgr) else ""
    script = ("echo '@@ports'; (ss -Hltn 2>/dev/null | awk '{n=split($4,a,\":\"); print a[n]}' | sort -un) || true\n"
              "echo '@@ages'; " + (f"ps -eo etimes=,comm= | grep -i -F -- {rem.q(token)} | awk '{{print $1}}' || true\n" if token else "true\n") +
              "echo '@@sw'; " + ("dpkg-query -W -f='${Package}\\t${Version}\\n' 2>/dev/null || rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null\n" if token else "true\n") + "echo '@@end'\n")
    r = t.run(script, timeout=120)
    s = _sections(r.out)
    sw = []
    for line in s.get("sw", "").splitlines():
        if "\t" in line and token in line.split("\t")[0].lower():
            n, v = line.split("\t", 1)
            sw.append({"name": n, "version": v})
    ages = [int(x) for x in s.get("ages", "").split() if x.isdigit()]
    since = int(time.time()) - int(p.get("patched_at_epoch") or 0)
    restarted = (all(a <= since for a in ages)) if ages else None
    installed = (bool(ver) and patches.compare(ver, fixed) >= 0) if (pkg and fixed) else None
    return {"status": "succeeded", "checks": {"patch_installed": installed, "service_restarted": restarted}, "software": sw[:200],
            "ports_open": [x for x in s.get("ports", "").split() if x.isdigit()], "output": f"Validação por SSH sem agente: pacote {pkg or '—'} = {ver or 'não instalado'}"}


def linux_os_update(t, p: dict) -> dict:
    """Avaliar ou aplicar as atualizações do sistema (e snap/flatpak em «all»). Reutiliza os analisadores do agente."""
    from omxpatch_agent.updates import linux as lx

    from .native_exec import _Remote
    rem = _Remote(t)
    mode, scope = p.get("mode", "assess"), p.get("omx_scope", "os")
    sec_only = bool(p.get("security_only"))
    mgr = _mgr(rem)
    if not mgr:
        return {"status": "failed", "output": "Nenhum gestor de pacotes suportado no equipamento (apt, dnf/yum, zypper)."}
    scanners = {"apt-get": lx.scan_apt, "dnf": lx.scan_dnf, "yum": lx.scan_dnf, "zypper": lx.scan_zypper}

    def scan(refresh):
        res = scanners[mgr](refresh=refresh and rem.sudo, _run=rem.run, _which=rem.which)
        return res[0] if res else []
    before = scan(True)
    pending = [i for i in before if (i.get("category") == "security" or not sec_only)]
    for i in pending:
        i["security"] = i.get("category") == "security"
    out = f"{len(before)} atualização(ões) do sistema pendente(s)"
    if mode == "assess":
        return {"status": "succeeded", "mode": "assess", "scope": scope, "pending": pending, "applied": [], "pending_count": len(pending), "reboot_pending": _reboot_needed(t), "output": out}
    if why := _need_root(rem):
        return {"status": "failed", "output": why}
    log = ""
    if pending:
        if sec_only:
            names = [i["package"] for i in pending if SAFE_PKG.match(i.get("package", ""))]
            cmd, env = _install_cmd(mgr, names)
        elif mgr == "apt-get":
            cmd, env = ["apt-get", "dist-upgrade", "-y", "-q"], APT_ENV
        elif mgr in ("dnf", "yum"):
            cmd, env = [mgr, "upgrade", "-y"], {}
        else:
            cmd, env = ["zypper", "--non-interactive", "update"], {}
        r = rem.run(cmd, 7200, env=env)
        log = r.out[-8000:]
        if r.rc != 0:
            return {"status": "failed", "mode": "apply", "output": f"Falhou ({mgr}, código {r.rc}).\n{log}"}
    if scope == "all":
        for tool, args in (("snap", ["snap", "refresh"]), ("flatpak", ["flatpak", "update", "-y", "--noninteractive"])):
            if rem.which(tool):
                log += f"\n[{tool}] " + rem.run(args, 3600).out[-2000:]
    after = scan(False)
    left = {i["package"] for i in after}
    applied = [i for i in pending if i["package"] not in left]
    need = _reboot_needed(t)
    note = _reboot(rem, p, True, need)
    return {"status": "succeeded", "mode": "apply", "scope": scope, "pending": [], "applied": applied, "pending_count": len(applied), "reboot_pending": need and not note,
            "output": f"{len(applied)} atualizada(s); {len(left)} ainda pendente(s).{note}\n{log}"}


# --------------------------------------------------------------------------- Windows (WMI)

_WUA_INSTALL = r"""
$ErrorActionPreference = 'Stop'
$res = @{ status = 'failed'; installed = @(); reboot = $false; message = '' }
try {
  $kbs = @(@@KBS@@); $secOnly = @@SEC@@
  $s = New-Object -ComObject Microsoft.Update.Session
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0")
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) {
    $kb = (@($u.KBArticleIDs) | Select-Object -First 1)
    $isSec = (@($u.Categories | ForEach-Object { [string]$_.Name }) -contains 'Security Updates')
    $pick = if ($kbs.Count -gt 0) { $kbs -contains ('KB' + $kb) } elseif ($secOnly) { $isSec } else { $true }
    if ($pick) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
  }
  if ($coll.Count -eq 0) { $res.status = 'succeeded'; $res.message = 'Nada a instalar (já instalado ou indisponível).' }
  else {
    $d = $s.CreateUpdateDownloader(); $d.Updates = $coll; [void]$d.Download()
    $i = $s.CreateUpdateInstaller(); $i.Updates = $coll; $ir = $i.Install()
    for ($n = 0; $n -lt $coll.Count; $n++) { $res.installed += @{ title = [string]$coll.Item($n).Title; code = [int]$ir.GetUpdateResult($n).ResultCode } }
    $res.reboot = [bool]$ir.RebootRequired
    $res.status = if ($ir.ResultCode -in 2, 3) { 'succeeded' } else { 'failed' }
    $res.message = "ResultCode $($ir.ResultCode)"
  }
} catch { $res.message = "WUA_ERROR $($_.Exception.Message)" }
[IO.File]::WriteAllText('@@OUT@@', ($res | ConvertTo-Json -Depth 5 -Compress), (New-Object Text.UTF8Encoding $false))
"""

_PS_VALIDATE = r"""
$ErrorActionPreference = 'SilentlyContinue'
$kb = '@@KB@@'
$hf = if ($kb) { [bool](Get-HotFix -Id $kb) } else { $null }
$ports = @(Get-NetTCPConnection -State Listen | ForEach-Object { [string]$_.LocalPort } | Sort-Object -Unique)
$out = @{ patch_installed = $hf; ports = $ports }
[IO.File]::WriteAllText('@@OUT@@', ($out | ConvertTo-Json -Depth 4 -Compress), (New-Object Text.UTF8Encoding $false))
"""


def _put_text(t, remote: str, text: str) -> None:
    fd, local = tempfile.mkstemp(prefix="omx-ps-")
    try:
        os.write(fd, ("\ufeff" + text).encode("utf-8"))
        os.close(fd)
        t.put(local, remote)
    finally:
        try:
            os.unlink(local)
        except OSError:
            pass


def _wua_system(t, kbs: list[str], sec_only: bool, timeout_s: int = WIN_TIMEOUT_S, poll_s: float = POLL_S) -> dict:
    """Instala via Windows Update como SYSTEM (tarefa agendada) e espera pelo resultado."""
    ident = uuid.uuid4().hex[:10]
    ps, out, tn = rf"C:\Windows\Temp\omx-wi-{ident}.ps1", rf"C:\Windows\Temp\omx-wi-{ident}.json", f"OMXPatchWUA-{ident}"
    script = _WUA_INSTALL.replace("@@KBS@@", ",".join(f"'{k.upper()}'" for k in kbs)).replace("@@SEC@@", "$true" if sec_only else "$false").replace("@@OUT@@", out)
    _put_text(t, ps, script)
    try:
        r = t.run(f'schtasks /Create /TN {tn} /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File {ps}" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F', timeout=60)
        if r.rc != 0:
            return {"status": "failed", "message": "Não foi possível criar a tarefa agendada (SYSTEM): " + (r.out + r.err).strip()[:300]}
        r = t.run(f"schtasks /Run /TN {tn}", timeout=60)
        if r.rc != 0:
            return {"status": "failed", "message": "Não foi possível iniciar a tarefa agendada: " + (r.out + r.err).strip()[:300]}
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                raw = t.get(out)
                if raw.strip():
                    return json.loads(raw.decode("utf-8-sig", "replace"))
            except TransportError:
                pass
            time.sleep(poll_s)
        return {"status": "failed", "message": f"Sem resposta do Windows Update em {timeout_s // 60} min (a instalação pode continuar no equipamento)."}
    finally:
        for c in (f"schtasks /Delete /TN {tn} /F", f'del /f /q "{ps}" "{out}"'):
            try:
                t.run(c, timeout=30)
            except TransportError:
                pass


def _win_reboot(t, p: dict, ok: bool, needed: bool) -> str:
    policy = p.get("reboot_policy", "if_needed")
    if ok and (policy == "force" or (policy == "if_needed" and needed)):
        from omxpatch_agent import reboot
        n = reboot.clamp(p.get("reboot_notice_min", 2))
        t.run(f'shutdown /r /t {n * 60} /c "{reboot.MSG}"', timeout=30)
        return f"\nReinício agendado para daqui a {n} minuto(s)."
    return ""


def windows_patch(t, p: dict) -> dict:
    inst = str(p.get("installer") or "wua").lower()
    uid = str(p.get("uid") or p.get("package") or "")
    if inst in ("wua", ""):
        if not KB_RE.match(uid):
            return {"status": "failed", "output": f"Identificador KB inválido: {uid[:40]!r}"}
        res = _wua_system(t, [uid], False)
        ok = res.get("status") == "succeeded"
        note = _win_reboot(t, p, ok, bool(res.get("reboot")))
        return {"status": "succeeded" if ok else "failed", "installed_version": uid.upper() if ok else "", "previous_version": "", "reboot_pending": bool(res.get("reboot")) and not note,
                "output": f"Windows Update ({uid.upper()}): {res.get('message', '')}\n{json.dumps(res.get('installed', []), ensure_ascii=False)}{note}"}
    # MSI / EXE do repositório: o ficheiro vai do servidor para o equipamento (SMB) e é verificado por SHA-256
    local = p.get("local_file")
    if not local or not os.path.isfile(local):
        return {"status": "failed", "output": "Instalador não encontrado no repositório do servidor (descarregue o patch primeiro)."}
    sha = str(p.get("sha256") or "").lower()
    if sha and hashlib.sha256(open(local, "rb").read()).hexdigest() != sha:
        return {"status": "failed", "output": "O SHA-256 do ficheiro do repositório não corresponde ao registado: transferência recusada."}
    dest = rf"C:\Windows\Temp\omxpatch-installer-{uuid.uuid4().hex[:8]}.{inst}"
    t.put(local, dest)
    args = str(p.get("silent_args") or ("/qn /norestart" if inst == "msi" else "/S"))
    if not re.fullmatch(r"[A-Za-z0-9 /\-_=.:]{0,200}", args):
        return {"status": "failed", "output": "Argumentos silenciosos inválidos (caracteres não permitidos)."}
    try:
        r = t.run((f'msiexec /i "{dest}" {args}' if inst == "msi" else f'"{dest}" {args}'), timeout=3600)
    finally:
        try:
            t.run(f'del /f /q "{dest}"', timeout=30)
        except TransportError:
            pass
    ok = r.rc in (0, 3010)
    note = _win_reboot(t, p, ok, r.rc == 3010)
    return {"status": "succeeded" if ok else "failed", "installed_version": str(p.get("version_fixed") or "") if ok else "", "previous_version": "", "reboot_pending": r.rc == 3010 and not note,
            "output": f"{inst.upper()} terminou com código {r.rc}.\n{(r.out + r.err)[-3000:]}{note}"}


def windows_validate(t, p: dict) -> dict:
    patch = p.get("patch") or {}
    kb = str(patch.get("package") or "") if KB_RE.match(str(patch.get("package") or "")) else ""
    ident = uuid.uuid4().hex[:10]
    ps, out = rf"C:\Windows\Temp\omx-wv-{ident}.ps1", rf"C:\Windows\Temp\omx-wv-{ident}.json"
    _put_text(t, ps, _PS_VALIDATE.replace("@@KB@@", kb.upper()).replace("@@OUT@@", out))
    try:
        t.run(f'powershell -NoProfile -ExecutionPolicy Bypass -File "{ps}"', timeout=300)
        try:
            data = json.loads(t.get(out).decode("utf-8-sig", "replace"))
        except TransportError:
            return {"status": "failed", "output": "O PowerShell não devolveu resultado da validação."}
    finally:
        try:
            t.run(f'del /f /q "{ps}" "{out}"', timeout=30)
        except TransportError:
            pass
    ports = data.get("ports") or []
    return {"status": "succeeded", "checks": {"patch_installed": data.get("patch_installed"), "service_restarted": None}, "software": [],
            "ports_open": ports if isinstance(ports, list) else [ports], "output": f"Validação por WMI sem agente: {kb or 'sem KB'} instalado = {data.get('patch_installed')}"}


def windows_os_update(t, p: dict) -> dict:
    mode, sec_only = p.get("mode", "assess"), bool(p.get("security_only"))
    if mode == "assess":
        from .native_exec import _wua_scan
        items, _src, note = _wua_scan(t)
        pending = [dict(i, security=i.get("category") == "security") for i in items if (i.get("category") == "security" or not sec_only)]
        return {"status": "succeeded", "mode": "assess", "scope": "os", "pending": pending, "applied": [], "pending_count": len(pending), "reboot_pending": False, "output": note}
    res = _wua_system(t, [], sec_only)
    ok = res.get("status") == "succeeded"
    note = _win_reboot(t, p, ok, bool(res.get("reboot")))
    done = res.get("installed", [])
    return {"status": "succeeded" if ok else "failed", "mode": "apply", "scope": "os", "pending": [], "applied": [{"name": d.get("title", ""), "package": d.get("title", ""), "new_version": ""} for d in done],
            "pending_count": len(done), "reboot_pending": bool(res.get("reboot")) and not note, "output": f"Windows Update: {res.get('message', '')} — {len(done)} instalada(s).{note}"}


# --------------------------------------------------------------------------- entrada


def run(task: Task) -> dict:
    from . import agent_deploy, native_exec
    asset = task.asset
    try:
        kind, v = agent_deploy._conn(asset)
        t = agent_deploy._transport(kind, v)
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Não foi possível preparar a ligação sem agente: {exc}. Defina a credencial e o utilizador do ativo (Ativos → editar)."}
    p = dict(task.payload_data)
    try:
        with t:
            if kind == "wmi":
                fn = {"patch": windows_patch, "validate": windows_validate, "os_update": windows_os_update}.get(task.type)
            else:
                fn = {"patch": linux_patch, "validate": linux_validate, "os_update": linux_os_update, "sw_update": linux_os_update}.get(task.type)
            if fn is None:
                return {"status": "failed", "output": f"Operação {task.type} sem implementação nativa para este sistema: use o agente ou ative o Ansible."}
            if task.type == "patch" and task.patch is not None:
                from ..extensions import db
                from ..models import Tenant
                from . import patches
                path = patches.local_path(task.patch, db.session.get(Tenant, task.tenant_id))
                if path is not None:
                    p["local_file"] = str(path)
            return fn(t, p)
    except (AuthError, ConnectError, TransportError) as exc:
        return {"status": "failed", "output": native_exec._explain(exc, kind)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Operação sem agente falhou ({kind.upper()}): {exc}"}

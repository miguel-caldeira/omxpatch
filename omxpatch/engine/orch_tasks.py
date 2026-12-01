"""Tarefas de updates executadas pelo motor escolhido (Ansible local, Semaphore ou AWX) — **um script por tarefa**.

O OMXPatch compõe o script (inventário, descoberta, simulação, patch, reversão), o playbook ``exec_linux.yml``/``exec_windows.yml`` leva-o ao
equipamento pela ligação do Ansible (SSH, WinRM, WMI…) e devolve ``rc`` + saída; o OMXPatch interpreta com os analisadores que já existem
(os mesmos do agente e do motor nativo). Assim a lógica é igual em qualquer motor e fica testada num só sítio; o Ansible/Semaphore/AWX
trata da ligação, dos privilégios (become), do registo e do histórico.

Cobertura: Linux (apt, dnf/yum, zypper) e Windows (Windows Update como SYSTEM; MSI/EXE por URL do fabricante com SHA-256). O que não cobre
(macOS, MSI/EXE só no repositório local) cai no motor nativo, com a razão no resultado."""
from __future__ import annotations

import base64
import json
import re
import shlex
import time
import uuid

from . import ansible_engine, ansible_runner, native_exec, native_patch, orchestrator

TYPES = ("inventory", "update_scan", "simulate", "patch", "rollback", "validate", "os_update", "sw_update")
VER_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,100}$")
URL_OK = re.compile(r"^https://[A-Za-z0-9.\-]+(:\d{1,5})?/[A-Za-z0-9._~%/+\-=&?:@]{0,900}$")
ARGS_OK = re.compile(r"^[A-Za-z0-9 /\-_=.:]{0,200}$")
KB_OK = re.compile(r"(?i)^KB\d{6,8}$")
MARK = "@@OMXJSON"
NOROOT_MSG = ("O utilizador não é root e o sudo pede palavra-passe: aplicar atualizações exige root. Adicione «NOPASSWD» ao sudoers do utilizador, "
              "indique a palavra-passe de sudo na credencial, ou use uma conta root/administrador.")


# --------------------------------------------------------------------------- decisão

def why_not(task) -> str:
    """Vazio se o motor de playbooks trata esta tarefa; senão, o motivo (o chamador usa o motor nativo)."""
    if task.type not in TYPES:
        return "tipo de tarefa fora do motor de playbooks"
    if not orchestrator.uses_playbooks(task.tenant_id):
        return "motor nativo escolhido"
    a, p = task.asset, task.payload_data
    if a is not None and a.os_family == "windows" and orchestrator.engine_for(task.tenant_id) == "ansible" and "ansible.windows" in orchestrator.missing_collections():
        return "falta a coleção ansible.windows no Ansible local (sudo omxpatch ansible-doctor --fix)"
    if a is not None and a.os_family == "windows" and orchestrator.engine_for(task.tenant_id) == "ansible":
        try:
            conn = ansible_engine.build_inventory([a])["all"]["hosts"][f"asset{a.id}"].get("ansible_connection")
        except Exception:  # noqa: BLE001 - a configuração inválida é explicada pela própria tarefa
            conn = None
        if conn == "omx_wmi":
            return ("WMI pelo Ansible local ainda não foi validado num Windows real (o motor nativo WMI foi): use WinRM/SSH no ativo ou o Semaphore/AWX para usar "
                    "playbooks no Windows")
    if a is None or a.os_family not in ("linux", "windows"):
        return f"sistema {a.os_family or 'desconhecido'} sem playbook (use o agente)"
    if task.type == "sw_update" and a.os_family == "windows":
        return "winget/Chocolatey sem playbook (use o agente)"
    if task.type == "patch" and a.os_family == "windows":
        inst = str(p.get("installer") or "wua").lower()
        if inst in ("msi", "exe"):
            patch = task.patch
            if patch is None or not URL_OK.match(patch.download_url or "") or not re.fullmatch(r"[0-9a-f]{64}", (patch.sha256 or "").lower()):
                return "MSI/EXE só no repositório local (sem URL HTTPS do fabricante e SHA-256): um controlador remoto não alcança esse ficheiro"
        elif inst not in ("wua", ""):
            return f"instalador {inst} sem playbook no Windows"
    return ""


def supports(task) -> bool:
    return not why_not(task)


# --------------------------------------------------------------------------- scripts Linux

_LINUX_PRELUDE = r"""
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a LC_ALL=C
run() { _id=$1; shift; echo "@@o_$_id"; "$@" 2>&1; _rc=$?; echo "@@r_$_id"; echo $_rc; }
SUDO=; if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1; then SUDO="sudo -n"; fi
NOROOT=no; if [ "$(id -u)" != 0 ] && [ -z "$SUDO" ]; then NOROOT=yes; fi
"""
_NEED_ROOT = r"""
if [ "$NOROOT" = yes ]; then echo '@@noroot'; echo '@@end'; exit 0; fi
"""

LINUX_SCAN = _LINUX_PRELUDE + r"""
echo '@@tools'; for t in apt-get apt-cache dnf yum zypper rpm; do command -v $t >/dev/null 2>&1 && echo $t; done
echo '@@uid'; id -u
if command -v apt-get >/dev/null 2>&1; then
  run apt_update $SUDO apt-get update -q
  run apt_sim apt-get -s dist-upgrade
  if apt-get -s dist-upgrade 2>/dev/null | grep -q '^Inst '; then
    run apt_uris apt-get -qq --print-uris -y dist-upgrade
    names=$(apt-get -s dist-upgrade 2>/dev/null | sed -nE 's/^Inst ([^ ]+)( \[[^]]*\])? \(([^ ]+) .*/\1=\3/p' | head -400)
    run apt_show apt-cache show $names
  fi
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  m=dnf; command -v dnf >/dev/null 2>&1 || m=yum
  if [ "$m" = dnf ]; then run dnf_check $SUDO dnf -q check-update --refresh; else run dnf_check yum -q check-update; fi
  names=$($m -q check-update 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {n=$1; sub(/\.[^.]*$/,"",n); print n}' | head -400)
  if [ -n "$names" ]; then run dnf_info $m -q updateinfo list --updates; run rpm_q rpm -q --qf '%{NAME} %{VERSION}-%{RELEASE}\n' $names; fi
elif command -v zypper >/dev/null 2>&1; then
  run zy_lu zypper --non-interactive -q lu
fi
echo '@@end'
"""


def linux_sim_script(pkg: str) -> str:
    q = shlex.quote(pkg)
    return _LINUX_PRELUDE + f"""
echo '@@tools'; for t in apt-get apt-cache dnf yum zypper rpm; do command -v $t >/dev/null 2>&1 && echo $t; done
echo '@@uid'; id -u
echo '@@sudo'; [ -n "$SUDO" ] && echo yes || echo no
echo '@@ver'; (dpkg-query -W -f='${{Version}}' {q} 2>/dev/null || rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' {q} 2>/dev/null) | grep -v 'not installed'; echo
if command -v apt-get >/dev/null 2>&1; then run apt apt-get -s install --only-upgrade {q}
elif command -v dnf >/dev/null 2>&1; then run dnf dnf -q check-update {q}
elif command -v yum >/dev/null 2>&1; then run dnf yum -q check-update {q}
elif command -v zypper >/dev/null 2>&1; then run zy zypper --non-interactive --quiet update --dry-run {q}; fi
echo '@@df'; df -Pm /
echo '@@reboot'; [ -f /var/run/reboot-required ] && echo yes || echo no
echo '@@end'
"""


def _embed(name: str, body: str) -> str:
    """Script do utilizador (pré/pós) como ficheiro temporário, sem interpretar o conteúdo."""
    tag = "OMX_EOF_" + uuid.uuid4().hex[:12]
    return f"cat > \"$T/{name}.sh\" <<'{tag}'\n{body}\n{tag}\n"


def linux_patch_script(pkg: str, pre: str, post: str, policy: str, notice_min: int) -> str:
    q = shlex.quote(pkg)
    secs = max(1, min(int(notice_min or 2), 1440))
    s = _LINUX_PRELUDE + _NEED_ROOT + 'T=$(mktemp -d); trap \'rm -rf "$T"\' EXIT\n'
    if pre:
        s += _embed("pre", pre) + "echo '@@pre'; $SUDO sh \"$T/pre.sh\" 2>&1; _p=$?; echo '@@pre_rc'; echo $_p\n[ $_p -ne 0 ] && { echo '@@end'; exit 0; }\n"
    s += f"""
M=; for t in apt-get dnf yum zypper; do command -v $t >/dev/null 2>&1 && M=$t && break; done
echo '@@mgr'; echo "$M"
ver() {{ if [ "$M" = apt-get ]; then dpkg-query -W -f='${{Version}}' "$1" 2>/dev/null; else rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' "$1" 2>/dev/null | grep -v 'not installed'; fi; echo; }}
echo '@@before'; ver {q}
echo '@@install'
case "$M" in
  apt-get) $SUDO apt-get update -q >/dev/null 2>&1; $SUDO apt-get install -y -q --only-upgrade {q} 2>&1 ;;
  dnf|yum)
    _o=$($SUDO $M upgrade -y {q} 2>&1); _irc=$?; echo "$_o"
    if [ $_irc -ne 0 ] && echo "$_o" | grep -qiE 'HTTPS? Error 40[34]|No more mirrors|Cannot download|repomd.xml'; then   # metadados em cache desatualizados: limpar e repetir uma vez
      echo '--- OMXPatch: metadados do repositório desatualizados; a limpar a cache e a repetir uma vez ---'
      $SUDO $M clean expire-cache >/dev/null 2>&1; $SUDO $M clean metadata >/dev/null 2>&1
      $SUDO $M upgrade -y {q} 2>&1; _irc=$?
    fi; (exit $_irc) ;;
  zypper) $SUDO zypper --non-interactive update {q} 2>&1 ;;
  *) echo "Nenhum gestor de pacotes suportado"; false ;;
esac
_irc=$?
echo '@@install_rc'; echo $_irc
echo '@@after'; ver {q}
RB=no; [ -f /var/run/reboot-required ] && RB=yes
if [ "$RB" = no ] && command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || RB=yes; fi
echo '@@reboot'; echo $RB
"""
    if post:
        s += _embed("post", post) + "if [ \"$(ver " + q + ")\" != '' ]; then echo '@@post'; $SUDO sh \"$T/post.sh\" 2>&1; _q=$?; echo '@@post_rc'; echo $_q; fi\n"
    if policy in ("force", "if_needed"):
        cond = '[ "$RB" = yes ]' if policy == "if_needed" else "true"
        s += f"if [ -n \"$(ver {q})\" ] && {cond}; then $SUDO shutdown -r +{secs} 'OMXPatch: reinício para concluir a atualização' >/dev/null 2>&1 && echo '@@scheduled' && echo {secs}; fi\n"
    return s + "echo '@@end'\n"


def linux_upgrade_script(names: list[str], all_scope: bool, policy: str, notice_min: int) -> str:
    """Atualização do sistema: pacotes indicados (só segurança) ou tudo; com ``all_scope`` também snap/flatpak. Reinício conforme a política."""
    qn = " ".join(shlex.quote(n) for n in names)
    secs = max(1, min(int(notice_min or 2), 1440))
    s = _LINUX_PRELUDE + _NEED_ROOT + f"""
M=; for t in apt-get dnf yum zypper; do command -v $t >/dev/null 2>&1 && M=$t && break; done
echo '@@mgr'; echo "$M"
echo '@@install'
case "$M" in
  apt-get) $SUDO apt-get update -q >/dev/null 2>&1; if [ -n "{qn}" ]; then $SUDO apt-get install -y -q --only-upgrade {qn} 2>&1; else $SUDO apt-get dist-upgrade -y -q 2>&1; fi ;;
  dnf|yum) $SUDO $M upgrade -y {qn} 2>&1 ;;
  zypper) $SUDO zypper --non-interactive update {qn} 2>&1 ;;
  *) echo "Nenhum gestor de pacotes suportado"; false ;;
esac
_irc=$?
echo '@@install_rc'; echo $_irc
"""
    if all_scope:
        s += ("for tl in snap flatpak; do if command -v $tl >/dev/null 2>&1; then echo \"[$tl]\"; "
              "if [ $tl = snap ]; then $SUDO snap refresh 2>&1; else $SUDO flatpak update -y --noninteractive 2>&1; fi; fi; done\n")
    s += """RB=no; [ -f /var/run/reboot-required ] && RB=yes
if [ "$RB" = no ] && command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || RB=yes; fi
echo '@@reboot'; echo $RB
"""
    if policy in ("force", "if_needed"):
        cond = '[ "$RB" = yes ]' if policy == "if_needed" else "true"
        s += f"if [ $_irc -eq 0 ] && {cond}; then $SUDO shutdown -r +{secs} 'OMXPatch: reinício para concluir a atualização' >/dev/null 2>&1 && echo '@@scheduled' && echo {secs}; fi\n"
    return s + "echo '@@end'\n"


def linux_rollback_script(pkg: str, ver: str) -> str:
    q, v = shlex.quote(pkg), shlex.quote(ver)
    return _LINUX_PRELUDE + _NEED_ROOT + f"""
M=; for t in apt-get dnf yum zypper; do command -v $t >/dev/null 2>&1 && M=$t && break; done
ver() {{ if [ "$M" = apt-get ]; then dpkg-query -W -f='${{Version}}' "$1" 2>/dev/null; else rpm -q --qf '%{{VERSION}}-%{{RELEASE}}' "$1" 2>/dev/null | grep -v 'not installed'; fi; echo; }}
echo '@@mgr'; echo "$M"
echo '@@before'; ver {q}
echo '@@install'
case "$M" in
  apt-get) $SUDO apt-get install -y -q --allow-downgrades {q}={v} 2>&1 ;;
  dnf|yum) $SUDO $M downgrade -y {q}-{v} 2>&1 ;;
  zypper) $SUDO zypper --non-interactive install --oldpackage {q}={v} 2>&1 ;;
  *) echo "Nenhum gestor de pacotes suportado"; false ;;
esac
_irc=$?
echo '@@install_rc'; echo $_irc
echo '@@after'; ver {q}
echo '@@end'
"""


# --------------------------------------------------------------------------- scripts Windows


def win_wrap(script: str, out: str) -> str:
    """Os scripts do OMXPatch escrevem o JSON num ficheiro (``@@OUT@@`` / ``$OutFile``): aqui o ficheiro é lido, impresso e apagado."""
    lit = out.replace("'", "''")
    return (f"$OutFile = '{lit}'\n" + script.replace("@@OUT@@", lit) +
            f"\n$omxf = '{lit}'\nWrite-Output '{MARK}'\nif (Test-Path $omxf) {{ Get-Content -Raw -Encoding UTF8 $omxf; Remove-Item $omxf -Force -ErrorAction SilentlyContinue }}\n")


def _win_tmp() -> str:
    return rf"C:\Windows\Temp\omx-{uuid.uuid4().hex[:12]}.json"


def _ps_block(name: str, body: str) -> str:
    if "\n'@" in body or body.startswith("'@"):
        raise ValueError(f"O {name} contém «'@» no início de linha, que o PowerShell interpretaria como fim de texto.")
    return f"$omx_{name} = @'\n{body}\n'@\n"


def windows_patch_script(kbs: list[str], pre: str, post: str, policy: str, notice_min: int, sec_only: bool = False) -> str:
    out = _win_tmp()
    secs = max(60, min(int(notice_min or 2), 1440) * 60)
    inst = native_patch._WUA_INSTALL.replace("@@KBS@@", ",".join(f"'{k.upper()}'" for k in kbs)).replace("@@SEC@@", "$true" if sec_only else "$false")
    reboot = (f"\nif ($res.status -eq 'succeeded' -and ('{policy}' -eq 'force' -or ('{policy}' -eq 'if_needed' -and $res.reboot))) "
              f"{{ shutdown.exe /r /t {secs} /c 'OMXPatch: reinício para concluir a atualização' | Out-Null; $res.scheduled = {secs} }}\n")
    head, _, tail = inst.rpartition("\n[IO.File]::WriteAllText")
    body = head + reboot + "\n[IO.File]::WriteAllText" + tail
    pre_s = post_s = ""
    if pre:
        pre_s = (_ps_block("pre", pre) + "$omx_skip = $false\ntry { $o = & ([scriptblock]::Create($omx_pre)) 2>&1 | Out-String; $prc = if ($LASTEXITCODE) { $LASTEXITCODE } else { 0 } } catch { $o = $_.Exception.Message; $prc = 1 }\n"
                 "if ($prc -ne 0) { $omx_skip = $true; @{ status = 'failed'; pre_script_failed = $true; message = ('Pré-script falhou (' + $prc + '): ' + $o) } | ConvertTo-Json -Compress | Out-File -Encoding utf8 '@@OUT@@' }\n")
    if post:
        post_s = (_ps_block("post", post) + "$pc = 0; $po = ''\nif ($res.status -eq 'succeeded') { try { $po = & ([scriptblock]::Create($omx_post)) 2>&1 | Out-String; $pc = if ($LASTEXITCODE) { $LASTEXITCODE } else { 0 } } catch { $po = $_.Exception.Message; $pc = 1 }; $res.post_script_ok = ($pc -eq 0); $res.post_output = $po }\n")
    if post_s:
        head2, _, tail2 = body.rpartition("\n[IO.File]::WriteAllText")
        body = head2 + "\n" + post_s + "[IO.File]::WriteAllText" + tail2
    if pre_s:
        body = "if (-not $omx_skip) {\n" + body + "\n}\n"
    return win_wrap(pre_s + body, out)


def windows_installer_script(url: str, sha: str, ext: str, args: str) -> str:
    out = _win_tmp()
    s = f"""$ErrorActionPreference = 'Stop'
$res = @{{ status = 'failed'; rc = -1; message = '' }}
$f = Join-Path $env:TEMP ('omx-' + [guid]::NewGuid().ToString('N') + '.{ext}')
try {{
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri '{url}' -OutFile $f -UseBasicParsing -TimeoutSec 1800
  $h = (Get-FileHash -Algorithm SHA256 $f).Hash.ToLower()
  if ($h -ne '{sha.lower()}') {{ throw "SHA-256 não confere (obtido $h): instalação recusada" }}
  $p = if ('{ext}' -eq 'msi') {{ Start-Process msiexec.exe -ArgumentList ('/i "' + $f + '" {args}') -Wait -PassThru }} else {{ Start-Process $f -ArgumentList '{args}' -Wait -PassThru }}
  $res.rc = [int]$p.ExitCode; $res.status = if ($p.ExitCode -in 0, 3010) {{ 'succeeded' }} else {{ 'failed' }}; $res.reboot = ($p.ExitCode -eq 3010)
  $res.message = 'terminou com o código ' + $p.ExitCode
}} catch {{ $res.message = $_.Exception.Message }} finally {{ Remove-Item $f -Force -ErrorAction SilentlyContinue }}
[IO.File]::WriteAllText('@@OUT@@', ($res | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding $false))
"""
    return win_wrap(s, out)


def windows_rollback_script(kb: str) -> str:
    out = _win_tmp()
    s = (f"$p = Start-Process wusa.exe -ArgumentList '/uninstall','/kb:{kb[2:]}','/quiet','/norestart' -Wait -PassThru\n"
         "@{ rc = [int]$p.ExitCode } | ConvertTo-Json -Compress | Out-File -Encoding utf8 '@@OUT@@'\n")
    return win_wrap(s, out)


# --------------------------------------------------------------------------- execução

def _explain(output: str, rc: int) -> str:
    """Causa legível quando o playbook não devolveu resultado (ligação, autenticação, privilégios, módulo em falta…)."""
    o = output or ""
    rules = (
        (r"Missing sudo password|sudo: a password is required|Incorrect sudo password|sudo: no tty present|become.*password",
         "O utilizador não é root e o sudo pede palavra-passe: use root, configure «NOPASSWD» ou indique a palavra-passe de sudo na credencial"),
        (r"UNREACHABLE|Failed to connect|timed out|Connection (refused|timed out)|No route to host|Could not resolve",
         "Sem ligação ao equipamento (SSH/WinRM/WMI): confirme o endereço, a porta e a firewall entre o motor ({engine}) e o ativo"),
        (r"Authentication failed|Permission denied|Invalid/incorrect password|authentication or permission failure|401 Unauthorized|logon failure",
         "Autenticação recusada: confirme o utilizador e a palavra-passe/chave na credencial do ativo"),
        (r"couldn't resolve module/action|ansible\.windows|collection .* not found|ERROR! the playbook:.*could not be found",
         "Faltam coleções/playbooks no motor ({engine}): instale ansible.windows e community.general e confirme o repositório dos playbooks"),
        (r"you must install the sshpass program|sshpass",
         "Falta o «sshpass» neste servidor (o Ansible precisa dele para SSH com palavra-passe): sudo apt-get install sshpass, ou use uma chave SSH na credencial"),
        (r"Failed to install requirements|Error when downloading|Unknown error when attempting to call Galaxy",
         "O motor não conseguiu instalar as coleções (Galaxy sem acesso): ative «skip_galaxy_install» se já estão instaladas"),
    )
    for rx, msg in rules:
        if re.search(rx, o, re.I | re.S):
            tail = " | ".join(x.strip() for x in o.splitlines() if re.search(r'"msg"|fatal:|ERROR|UNREACHABLE', x))[-350:]
            return msg + (f". Detalhe: {tail}" if tail else "")
    return f"O playbook terminou (código {rc}) sem devolver resultado. Saída: {o.strip()[-500:]}"


def _exec(task, script: str, system: bool = False, timeout: int = 1800) -> tuple[dict | None, str]:
    """Corre o script no ativo. Devolve ({rc, out, err}, "") ou (None, mensagem de falha)."""
    a = task.asset
    problems = ansible_engine.connection_problems(a)
    if problems:
        return None, f"Não é possível ligar a {a.name}: " + "; ".join(problems)
    eng = orchestrator.engine_for(task.tenant_id)
    pb = "exec_windows.yml" if a.os_family == "windows" else "exec_linux.yml"
    extra = {"omx_script": script, "omx_timeout": timeout}
    if a.os_family == "windows":
        extra["omx_system"] = bool(system)
    inv = ansible_engine.build_inventory([a], windows_transport_override=orchestrator.windows_override(task.tenant_id))
    if a.os_family != "windows" and any(v.get("ansible_become_password") for v in inv["all"]["hosts"].values()):
        extra["omx_become"] = True                                      # credencial com palavra-passe de sudo: o Ansible escala (become)
    res = ansible_runner.run_playbook(pb, inv, extra, limit=f"asset{a.id}", timeout_minutes=max(5, timeout // 60 + 5), tenant_id=task.tenant_id, task_id=task.id)
    if res.get("engine_error"):
        return None, res["output"]
    data = res.get("result")
    if not isinstance(data, dict) or "rc" not in data:
        return None, _explain(res.get("output", ""), res.get("rc", 1)).replace("{engine}", eng) + f"\n[motor: {eng}]"
    def dec(k):
        try:
            return base64.b64decode(data.get(k, "")).decode("utf-8", "replace")
        except ValueError:
            return ""
    return {"rc": int(data["rc"]), "out": dec("out_b64"), "err": dec("err_b64"), "engine": eng, "log": res.get("output", "")}, ""


def _win_json(out: str):
    if MARK not in out:
        raise ValueError("o PowerShell não devolveu resultado: " + out.strip()[-300:])
    raw = out.split(MARK, 1)[1].strip()
    if not raw:
        raise ValueError("o PowerShell devolveu resultado vazio")
    return json.loads(raw.lstrip("\ufeff"))


def _replay(sec: dict[str, str]):
    """«Executor» dos analisadores do agente que devolve a saída já recolhida pelo script (a mesma lógica de descoberta, sem repetir comandos)."""
    from omxpatch_agent.runner import Result
    table = [(("apt-get", "update"), "apt_update"), (("apt-get", "-s"), "apt_sim"), (("apt-get", "-qq"), "apt_uris"), (("apt-cache", "show"), "apt_show"),
             (("rpm", "-q"), "rpm_q"), (("zypper", "--non-interactive"), "zy_lu")]

    def run(cmd, timeout=0, input_text=None, env=None):
        key = None
        if len(cmd) > 2 and cmd[1] == "-q" and cmd[2] == "check-update":
            key = "dnf_check"
        elif len(cmd) > 3 and cmd[1] == "-q" and cmd[2] == "updateinfo":
            key = "dnf_info"
        else:
            key = next((v for k, v in table if tuple(cmd[:2]) == k), None)
        if key is None or f"o_{key}" not in sec:
            return Result(0, "")
        rc = sec.get(f"r_{key}", "0").strip()
        return Result(int(rc) if rc.lstrip("-").isdigit() else 0, sec[f"o_{key}"])
    return run


def _collect_linux(task):
    """(itens, origem, nota, execução) ou (None, relatório de falha)."""
    r, why = _exec(task, LINUX_SCAN, timeout=1800)
    if r is None:
        return None, {"status": "failed", "output": why}
    sec = native_exec._sections(r["out"])
    if "end" not in sec and "tools" not in sec:
        return None, {"status": "failed", "output": f"O script de descoberta não devolveu dados (código {r['rc']}): {(r['err'] or r['out']).strip()[-400:]}"}
    tools = set(sec.get("tools", "").split())
    from omxpatch_agent.updates import linux as lx
    run = _replay(sec)
    try:
        for name, fn in (("apt", lx.scan_apt), ("dnf", lx.scan_dnf), ("zypper", lx.scan_zypper)):
            res = fn(refresh=True, _run=run, _which=lambda n: n in tools)
            if res is not None:
                items, note = res
                src = name if name != "dnf" else ("dnf" if "dnf" in tools else "yum")
                if sec.get("uid", "").strip() != "0":
                    note += " (a conta não é root: sem sudo a lista de pacotes não é atualizada)"
                return items, src, f"{note} [via {r['engine']}]", r
    except RuntimeError as exc:
        return None, {"status": "failed", "output": str(exc)}
    return None, {"status": "failed", "output": "Nenhum gestor de pacotes suportado no equipamento (apt, dnf/yum, zypper)."}


def _collect_windows(task):
    from omxpatch_agent.updates import windows as wu
    r, why = _exec(task, win_wrap(wu.WUA_SCRIPT, _win_tmp()), system=True, timeout=1800)
    if r is None:
        return None, {"status": "failed", "output": why}
    try:
        raw = r["out"].split(MARK, 1)[1] if MARK in r["out"] else ""
        if not raw.strip():
            return None, {"status": "failed", "output": "Windows Update: o PowerShell não devolveu resultado. " + wu._wua_hint(r["out"] + r["err"])}
        items = wu.parse_wua_json(raw.strip())
    except (ValueError, RuntimeError) as exc:
        return None, {"status": "failed", "output": f"Windows Update: {exc}"}
    return items, "wua", f"{len(items)} atualização(ões) do Windows Update [via {r['engine']}]", r


def _scan_linux(task) -> dict:
    c = _collect_linux(task)
    return c[1] if c[0] is None else native_exec.ingest_scan(task, c[0], c[1], c[2])


def _scan_windows(task) -> dict:
    c = _collect_windows(task)
    return c[1] if c[0] is None else native_exec.ingest_scan(task, c[0], c[1], c[2])


def _validate(task) -> dict:
    p = task.payload_data
    if task.asset.os_family == "windows":
        pkg = str((p.get("patch") or {}).get("package") or "")
        kb = pkg.upper() if KB_OK.match(pkg) else ""
        r, why = _exec(task, win_wrap(native_patch._PS_VALIDATE.replace("@@KB@@", kb), _win_tmp()), timeout=600)
        if r is None:
            return {"status": "failed", "output": why}
        try:
            return native_patch.windows_validate_report(_win_json(r["out"]), kb)
        except (ValueError, IndexError):
            return {"status": "failed", "output": "O PowerShell não devolveu resultado da validação."}
    r, why = _exec(task, native_patch.validate_script(p, with_version=True), timeout=600)
    if r is None:
        return {"status": "failed", "output": why}
    ver = native_exec._sections(r["out"]).get("ver", "").strip()
    rep = native_patch.validate_report(r["out"], p, ver)
    rep["output"] += f" [via {r['engine']}]"
    return rep


def _os_update(task) -> dict:
    """Avaliar (lista o que está pendente) ou aplicar (instala e confirma o que ficou por instalar) as atualizações do sistema."""
    p = task.payload_data
    win = task.asset.os_family == "windows"
    mode, scope, sec_only = p.get("mode", "assess"), str(p.get("omx_scope") or "os"), bool(p.get("security_only"))
    c = (_collect_windows if win else _collect_linux)(task)
    if c[0] is None:
        return c[1]
    items, src, note, r0 = c
    pending = [dict(i, security=i.get("category") == "security") for i in items if (i.get("category") == "security" or not sec_only)]
    if mode == "assess":
        return {"status": "succeeded", "mode": "assess", "scope": scope, "pending": pending, "applied": [], "pending_count": len(pending), "reboot_pending": False, "output": note}
    policy, notice = str(p.get("reboot_policy") or "if_needed"), p.get("reboot_notice_min", 2)
    if win:
        r, why = _exec(task, windows_patch_script([], "", "", policy, notice, sec_only=sec_only), system=True, timeout=7200)
        if r is None:
            return {"status": "failed", "output": why}
        try:
            d = _win_json(r["out"])
        except (ValueError, IndexError) as exc:
            return {"status": "failed", "output": f"Instalação: {exc}"}
        ok, done = d.get("status") == "succeeded", d.get("installed", [])
        applied = [{"name": x.get("title", ""), "package": x.get("title", ""), "new_version": ""} for x in done if x.get("code") in (2, 3)]
        return {"status": "succeeded" if ok else "failed", "mode": "apply", "scope": "os", "pending": [], "applied": applied, "pending_count": len(done),
                "reboot_pending": bool(d.get("reboot")) and not d.get("scheduled"), "output": f"Windows Update: {d.get('message', '')} — {len(done)} instalada(s). [via {r['engine']}]"}
    names = [i["package"] for i in pending if native_patch.SAFE_PKG.match(i.get("package", ""))] if sec_only else []
    if not pending or (sec_only and not names):
        return {"status": "succeeded", "mode": "apply", "scope": scope, "pending": [], "applied": [], "pending_count": 0, "reboot_pending": False, "output": f"Nada a instalar. {note}"}
    r, why = _exec(task, linux_upgrade_script(names, scope == "all", policy, notice), timeout=7200)
    if r is None:
        return {"status": "failed", "output": why}
    s = native_exec._sections(r["out"])
    if "noroot" in s:
        return {"status": "failed", "output": NOROOT_MSG}
    irc = int((s.get("install_rc") or "1").strip() or 1)
    log = s.get("install", "")[-8000:]
    if irc != 0:
        return {"status": "failed", "mode": "apply", "output": f"Falhou ({s.get('mgr', '').strip() or '?'}, código {irc}).\n{log}"}
    after = _collect_linux(task)
    left = {i["package"] for i in (after[0] or [])} if after[0] is not None else set()
    applied = [i for i in pending if i["package"] not in left]
    sched = f"\nReinício agendado para daqui a {s['scheduled'].strip()} minuto(s)." if "scheduled" in s else ""
    return {"status": "succeeded", "mode": "apply", "scope": scope, "pending": [], "applied": applied, "pending_count": len(applied),
            "reboot_pending": "yes" in s.get("reboot", "") and "scheduled" not in s, "output": f"{len(applied)} atualizada(s); {len(left)} ainda pendente(s). [via {r['engine']}]{sched}\n{log}"}


def _inventory(task) -> dict:
    win = task.asset.os_family == "windows"
    r, why = _exec(task, win_wrap(native_exec._PS1, _win_tmp()) if win else native_exec._SH, timeout=600)
    if r is None:
        return {"status": "failed", "output": why}
    try:
        if win:
            raw = r["out"].split(MARK, 1)[1].strip() if MARK in r["out"] else ""
            if not raw:
                return {"status": "failed", "output": "O PowerShell não devolveu o inventário: " + (r["err"] or r["out"]).strip()[-300:]}
            rep = native_exec.parse_windows(raw.encode("utf-8"))
        else:
            rep = native_exec.parse_posix(r["out"])
            if not rep["software"] and not rep["os_name"].strip():
                return {"status": "failed", "output": "O equipamento não devolveu dados de inventário: " + r["out"][:300]}
    except (ValueError, KeyError) as exc:
        return {"status": "failed", "output": f"Inventário ilegível: {exc}"}
    rep["output"] = f"Inventário recolhido por {r['engine']}: {len(rep.get('software', []))} itens de software."
    return rep


def _simulate(task) -> dict:
    p = task.payload_data
    if task.asset.os_family == "windows":
        r, why = _exec(task, win_wrap(native_patch._PS_SIM.replace("@@KB@@", _kb(p)), _win_tmp()), system=False, timeout=600)
        if r is None:
            return {"status": "failed", "output": why}
        try:
            d = _win_json(r["out"])
        except (ValueError, IndexError) as exc:
            return {"status": "failed", "output": f"Simulação: {exc}"}
        return native_patch.windows_sim_report(d, p)
    pkg = str(p.get("package") or p.get("uid") or "")
    if not native_patch.SAFE_PKG.match(pkg):
        return {"status": "failed", "output": f"Nome de pacote inválido: {pkg[:80]!r}"}
    r, why = _exec(task, linux_sim_script(pkg), timeout=600)
    if r is None:
        return {"status": "failed", "output": why}
    sec = native_exec._sections(r["out"])
    return native_patch.linux_simulate(ReplayTransport(sec), p)


class ReplayTransport:
    """Transporte «gravado» para a simulação Linux: responde aos comandos de ``linux_simulate`` com a saída do script já executado."""

    def __init__(self, sec: dict[str, str]):
        from omxpatch_agent.runner import Result  # noqa: F401
        self.sec = sec
        self.tools = set(sec.get("tools", "").split())

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def run(self, cmd, stdin=None, timeout=300):
        from ..transports import Result
        c = cmd.strip()
        s = self.sec
        if c == "id -u":
            return Result(0, (s.get("uid", "0").strip() + "\n").encode())
        if c == "sudo -n true":
            return Result(0 if (s.get("uid", "").strip() == "0" or "yes" in s.get("sudo", "")) else 1)
        if c.startswith("command -v "):
            return Result(0 if shlex.split(c)[-1] in self.tools else 1)
        if "dpkg-query -W -f" in c and "${Version}" in c:
            v = s.get("ver", "").strip()
            return Result(0 if v else 1, (v or "no packages found").encode())
        if "rpm" in c and "--qf" in c and "VERSION" in c:
            v = s.get("ver", "").strip()
            return Result(0 if v else 1, (v or "package is not installed").encode())
        for key, needle in (("apt", "apt-get -s install"), ("dnf", "check-update"), ("zy", "--dry-run")):
            if needle in c and f"o_{key}" in s:
                rc = s.get(f"r_{key}", "0").strip()
                return Result(int(rc) if rc.lstrip("-").isdigit() else 0, s[f"o_{key}"].encode())
        if "df -Pm" in c:                                                      # com sudo o comando chega com prefixo («sudo -n env … df -Pm /»)
            return Result(0, s.get("df", "").encode())
        if c.startswith("test -f /var/run/reboot-required"):
            return Result(0 if "yes" in s.get("reboot", "") else 1)
        return Result(0, b"")


def _kb(p: dict) -> str:
    pkg = str(p.get("package") or p.get("uid") or "")
    return pkg.upper() if KB_OK.match(pkg) else ""


def _patch(task) -> dict:
    p = task.payload_data
    pre, post = str(p.get("pre_script") or "").strip(), str(p.get("post_script") or "").strip()
    policy, notice = str(p.get("reboot_policy") or "if_needed"), p.get("reboot_notice_min", 2)
    a = task.asset
    if a.os_family == "linux":
        pkg = str(p.get("package") or p.get("uid") or "")
        if not native_patch.SAFE_PKG.match(pkg):
            return {"status": "failed", "output": f"Nome de pacote inválido: {pkg[:80]!r}"}
        r, why = _exec(task, linux_patch_script(pkg, pre, post, policy, notice), timeout=3600)
        if r is None:
            return {"status": "failed", "output": why}
        return _linux_report(r, post=bool(post), engine=r["engine"])
    inst = str(p.get("installer") or "wua").lower()
    try:
        if inst in ("msi", "exe"):
            patch = task.patch
            args = str(p.get("silent_args") or ("/qn /norestart" if inst == "msi" else "/S"))
            if not ARGS_OK.match(args):
                return {"status": "failed", "output": "Argumentos silenciosos inválidos (caracteres não permitidos)."}
            script = windows_installer_script(patch.download_url, patch.sha256, inst, args)
        else:
            uid = str(p.get("uid") or p.get("package") or "")
            if not KB_OK.match(uid):
                return {"status": "failed", "output": f"Identificador KB inválido: {uid[:40]!r}"}
            script = windows_patch_script([uid], pre, post, policy, notice)
    except ValueError as exc:
        return {"status": "failed", "output": str(exc)}
    r, why = _exec(task, script, system=True, timeout=7200)
    if r is None:
        return {"status": "failed", "output": why}
    try:
        d = _win_json(r["out"])
    except (ValueError, IndexError) as exc:
        return {"status": "failed", "output": f"Instalação: {exc}"}
    ok = d.get("status") == "succeeded"
    if d.get("pre_script_failed"):
        return {"status": "failed", "pre_script_failed": True, "output": d.get("message", "Pré-script falhou: o patch NÃO foi instalado.")}
    msg = f"{'Windows Update' if inst == 'wua' else inst.upper()}: {d.get('message', '')} [via {r['engine']}]\n{json.dumps(d.get('installed', []), ensure_ascii=False)}"
    rep = {"status": "succeeded" if ok else "failed", "installed_version": (str(p.get("uid") or "").upper() if inst == "wua" else str(p.get("version_fixed") or "")) if ok else "",
           "previous_version": "", "reboot_pending": bool(d.get("reboot")) and not d.get("scheduled"), "output": msg}
    if "post_script_ok" in d:
        rep["post_script_ok"] = bool(d["post_script_ok"])
        if not d["post_script_ok"]:
            rep["output"] += "\n⚠ Pós-script falhou; o patch ficou instalado.\n" + str(d.get("post_output", ""))[-1500:]
    if d.get("scheduled"):
        rep["output"] += f"\nReinício agendado para daqui a {int(d['scheduled']) // 60} minuto(s)."
    return rep


def _linux_report(r: dict, post: bool, engine: str) -> dict:
    s = native_exec._sections(r["out"])
    if "noroot" in s:
        return {"status": "failed", "output": NOROOT_MSG}
    if "pre_rc" in s and s["pre_rc"].strip() != "0":
        return {"status": "failed", "pre_script_failed": True, "output": f"Pré-script falhou (código {s['pre_rc'].strip()}): o patch NÃO foi instalado.\n{s.get('pre', '')[-1500:]}"}
    if "install_rc" not in s:
        return {"status": "failed", "output": f"O script não terminou a instalação (código {r['rc']}): {(r['err'] or r['out']).strip()[-500:]}"}
    before, after = s.get("before", "").strip(), s.get("after", "").strip()
    irc = int(s["install_rc"].strip() or 1)
    ok = irc == 0 and bool(after)
    out = s.get("install", "")[-8000:] + f"\n\nVersão: {before or '—'} → {after or '—'} [via {engine}]"
    if not ok:
        out = (f"Falhou ({s.get('mgr', '').strip() or '?'}, código {irc}). " if irc else "Pacote não ficou instalado. ") + native_patch.repo_hint(out) + out
    rep = {"status": "succeeded" if ok else "failed", "installed_version": after, "previous_version": before, "reboot_pending": "yes" in s.get("reboot", "") and "scheduled" not in s, "output": out}
    if post and "post_rc" in s:
        rep["post_script_ok"] = s["post_rc"].strip() == "0"
        if not rep["post_script_ok"]:
            rep["output"] += f"\n⚠ Pós-script falhou (código {s['post_rc'].strip()}); o patch ficou instalado.\n{s.get('post', '')[-1500:]}"
    if "scheduled" in s:
        rep["output"] += f"\nReinício agendado para daqui a {s['scheduled'].strip()} minuto(s)."
    return rep


def _rollback(task) -> dict:
    p = task.payload_data
    if task.asset.os_family == "windows":
        kb = _kb(p)
        if not kb:
            return {"status": "failed", "output": "No Windows só se reverte um KB (KB1234567). MSI/EXE não têm reversão genérica."}
        r, why = _exec(task, windows_rollback_script(kb), system=True, timeout=3600)
        if r is None:
            return {"status": "failed", "output": why}
        try:
            rc = int(_win_json(r["out"]).get("rc", -1))
        except (ValueError, IndexError):
            return {"status": "failed", "output": "O wusa não devolveu resultado."}
        ok = rc in (0, 3010, 2359302)
        note = {0: "KB desinstalado.", 3010: "KB desinstalado: é preciso reiniciar para concluir.", 2359302: "O KB já não estava instalado."}.get(rc, f"wusa terminou com o código {rc}: algumas atualizações cumulativas não são desinstaláveis.")
        return {"status": "succeeded" if ok else "failed", "installed_version": "", "previous_version": kb, "reboot_pending": rc == 3010, "output": f"{note} [via {r['engine']}]"}
    pkg, ver = str(p.get("package") or p.get("uid") or ""), str(p.get("target_version") or "")
    if not native_patch.SAFE_PKG.match(pkg) or not VER_OK.match(ver):
        return {"status": "failed", "output": f"Pacote ou versão inválidos: {pkg[:60]!r} / {ver[:60]!r}"}
    r, why = _exec(task, linux_rollback_script(pkg, ver), timeout=3600)
    if r is None:
        return {"status": "failed", "output": why}
    s = native_exec._sections(r["out"])
    if "noroot" in s:
        return {"status": "failed", "output": NOROOT_MSG}
    before, after = s.get("before", "").strip(), s.get("after", "").strip()
    irc = int((s.get("install_rc") or "1").strip() or 1)
    ok = irc == 0 and after == ver
    out = s.get("install", "")[-6000:] + f"\n\nVersão: {before or '—'} → {after or '—'} (pretendida {ver}) [via {r['engine']}]"
    if not ok:
        out = ("A versão anterior não está disponível nos repositórios ou o gestor recusou. " if irc else "A versão instalada não é a pretendida. ") + out
    return {"status": "succeeded" if ok else "failed", "installed_version": after, "previous_version": before, "reboot_pending": False, "output": out}


def run(task) -> dict:
    t0 = time.time()
    rep = {"inventory": _inventory, "update_scan": lambda t: (_scan_windows if t.asset.os_family == "windows" else _scan_linux)(t),
           "simulate": _simulate, "patch": _patch, "rollback": _rollback, "validate": _validate, "os_update": _os_update, "sw_update": _os_update}[task.type](task)
    rep.setdefault("duration_s", int(time.time() - t0))
    return rep

"""Firewalls e equipamentos de rede por SSH (ligação nativa por omissão): recolher versão e configuração e, com salvaguardas fortes, fazer *upgrades*.

Como o Endpoint Central faz com os postos — recolher, avaliar, aprovar, distribuir —, aqui o servidor:
1. **recolhe** por SSH a versão/modelo e a configuração (cópia cifrada, com deteção de alterações entre cópias);
2. **avalia** a versão contra a política do administrador e os CVE (``netassess``);
3. só depois de aprovação explícita executa o *upgrade*: cópia de segurança → passos do fabricante → reinício → verificação da versão.

O API (token) continua a existir para o bloqueio de endereços (V1) e como alternativa à recolha; por omissão usa-se SSH. O *upgrade* está **desativado por
omissão** (``NETUPGRADE_ENABLED``), exige simulação (plano), confirmação escrita e uma cópia de segurança bem-sucedida, e aborta ao primeiro erro."""
from __future__ import annotations

import difflib
import hashlib
import re
import time

from ..connectors import store
from ..extensions import db
from ..models import NET_PLATFORMS, NetConfigBackup, Task, utcnow
from ..transports import AuthError, ConnectError, TransportError

NATIVE_TYPES = ("net_assess", "net_upgrade")
KEEP_BACKUPS = 20
MAX_CONFIG = 5_000_000
TARGET_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,3}([-.][A-Za-z0-9]+){0,2}$")
STEP_RE = re.compile(r"^[A-Za-z0-9 ._:/@=,+\-\"']{1,300}$")           # sem ; | & $ ( ) ` nem quebras de linha: um passo é UM comando do fabricante

# comandos de consulta por plataforma (só leitura). «version» alimenta os analisadores do netassess; «config» é guardada cifrada.
PROFILES = {
    "fortios": {"version": "get system status", "config": "show full-configuration", "key": "cli"},
    "panos": {"version": "show system info", "config": "show config running", "key": "cli", "software": "request system software check"},
    "checkpoint": {"version": 'clish -c "show version all"', "config": 'clish -c "show configuration"', "key": "version"},
    "cisco_ios": {"version": "show version", "config": "show running-config", "key": "version"},
    "cisco_nxos": {"version": "show version", "config": "show running-config", "key": "version"},
    "junos": {"version": "show version", "config": "show configuration", "key": "version"},
    "eos": {"version": "show version", "config": "show running-config", "key": "version"},
}

# upgrade: PAN-OS tem fluxo documentado (o próprio equipamento descarrega do servidor de atualizações do fabricante). Os restantes fabricantes só com passos
# fornecidos e validados pelo administrador (``steps``), executados com as mesmas salvaguardas.
UPGRADE_BUILTIN = {"panos": ["request system software download version {v}", "request system software install version {v}", "request restart system"]}


# --------------------------------------------------------------------------- ligação


def supports(task: Task) -> bool:
    """Firewall/rede por SSH: plataforma conhecida e credencial de palavra-passe/chave (o token de API continua pelo caminho do Ansible)."""
    a = task.asset
    if task.type not in NATIVE_TYPES or a.platform not in PROFILES:
        return False
    if task.type == "net_upgrade":
        return True
    if a.credential_id:
        from ..models import AnsibleCredential
        c = db.session.get(AnsibleCredential, a.credential_id)
        return c is not None and c.kind in ("password", "ssh_key")
    return bool(a.ansible_user)                                  # utilizador + chaves SSH do controlador


def _open(asset):
    from . import agent_deploy, ansible_engine as eng
    inv = eng.build_inventory([asset])
    v = dict(inv["all"]["hosts"][f"asset{asset.id}"])
    v["ansible_connection"] = "ssh"
    return agent_deploy._transport("ssh", v)


def _run(t, cmd: str, timeout: int = 120):
    r = t.run(cmd, timeout=timeout)
    return r.rc, (r.out + ("\n" + r.err if r.err else ""))


# --------------------------------------------------------------------------- recolha (net_assess)


def _backup(tenant_id: int, asset, text: str) -> dict:
    """Guarda a configuração (cifrada) e diz quantas linhas mudaram desde a cópia anterior."""
    text = text[:MAX_CONFIG]
    sha = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    prev = NetConfigBackup.query.filter_by(asset_id=asset.id).order_by(NetConfigBackup.id.desc()).first()
    changed = 0
    if prev is not None and prev.sha256 != sha:
        old = store.decrypt_json(prev.content).get("text", "").splitlines()
        changed = sum(1 for d in difflib.ndiff(old, text.splitlines()) if d[:2] in ("+ ", "- "))
    row = NetConfigBackup(tenant_id=tenant_id, asset_id=asset.id, taken_at=utcnow(), sha256=sha, size_bytes=len(text.encode("utf-8", "replace")), lines=text.count("\n") + 1,
                          changed_lines=changed, content=store.encrypt_json({"text": text}))
    db.session.add(row)
    db.session.flush()
    for old_row in NetConfigBackup.query.filter_by(asset_id=asset.id).order_by(NetConfigBackup.id.desc()).offset(KEEP_BACKUPS).all():
        db.session.delete(old_row)
    return {"sha256": sha, "lines": row.lines, "changed_lines": changed, "first": prev is None, "unchanged": prev is not None and prev.sha256 == sha}


def collect(t, platform: str) -> dict:
    """Versão + configuração por um transporte SSH aberto. Devolve {"raw": {...}, "config": texto, "errors": [...]}."""
    prof = PROFILES[platform]
    errors: list[str] = []
    rc, out = _run(t, prof["version"], 120)
    if rc != 0 and not out.strip():
        errors.append(f"«{prof['version']}» falhou (código {rc})")
    raw = {prof["key"]: out}
    if prof.get("software"):
        _rc, sw = _run(t, prof["software"], 180)
        raw["software"] = sw
    rc2, cfg = _run(t, prof["config"], 300)
    if rc2 != 0 or not cfg.strip():
        errors.append(f"«{prof['config']}» falhou (código {rc2}): a conta precisa de permissão de leitura da configuração")
        cfg = ""
    return {"raw": raw, "config": cfg, "errors": errors}


def run_assess(task: Task) -> dict:
    asset = task.asset
    try:
        t = _open(asset)
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Configuração de ligação inválida: {exc}. Defina a credencial e o utilizador do equipamento."}
    try:
        with t:
            got = collect(t, asset.platform)
    except (AuthError, ConnectError, TransportError) as exc:
        from .native_exec import _explain
        return {"status": "failed", "output": _explain(exc, "ssh")}
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Recolha por SSH falhou: {exc}"}
    if not got["raw"] or not any(got["raw"].values()):
        return {"status": "failed", "output": "O equipamento não devolveu dados: " + "; ".join(got["errors"])}
    bk = _backup(task.tenant_id, asset, got["config"]) if got["config"].strip() else None
    out = f"Recolhido por SSH ({NET_PLATFORMS.get(asset.platform, asset.platform)})."
    if bk:
        out += (" Configuração guardada (cifrada)" + (" — primeira cópia." if bk["first"] else (" — sem alterações desde a cópia anterior." if bk["unchanged"] else f" — {bk['changed_lines']} linha(s) alterada(s) desde a cópia anterior!")))
    out += (" Avisos: " + "; ".join(got["errors"])) if got["errors"] else ""
    return {"status": "succeeded", "platform": asset.platform, "raw": got["raw"], "config_backup": bk, "output": out}


# --------------------------------------------------------------------------- upgrade (net_upgrade)


def plan(asset, target: str, steps: list[str] | None = None) -> dict:
    """Passos que seriam executados (sem executar nada). Levanta ValueError se algo for inválido."""
    if not TARGET_RE.match(target or ""):
        raise ValueError("Versão de destino inválida (ex.: 10.2.4-h2).")
    seq = list(steps or []) or [s.format(v=target) for s in UPGRADE_BUILTIN.get(asset.platform, [])]
    if not seq:
        raise ValueError(f"Para {NET_PLATFORMS.get(asset.platform, asset.platform)} não há fluxo de upgrade embutido: indique os passos validados do fabricante "
                         "(um comando por linha; use {v} para a versão).")
    seq = [s.replace("{v}", target) for s in seq]
    for s in seq:
        if not STEP_RE.match(s):
            raise ValueError(f"Passo inválido (caracteres não permitidos): {s[:60]!r}")
    return {"platform": asset.platform, "target": target, "steps": seq, "builtin": not steps and asset.platform in UPGRADE_BUILTIN}


def _wait_reboot(asset, expected: str, platform: str, timeout_s: int, poll_s: float) -> tuple[bool, str]:
    """Depois do reinício: volta a ligar-se (tolerante) e confirma a versão."""
    from .netassess import PARSERS
    deadline = time.time() + timeout_s
    time.sleep(min(poll_s, 5))
    last = ""
    while time.time() < deadline:
        try:
            t = _open(asset)
            with t:
                rc, out = _run(t, PROFILES[platform]["version"], 120)
            ver = PARSERS[platform]({PROFILES[platform]["key"]: out}).get("version", "")
            last = ver or out[:80]
            if ver:
                return ver.startswith(expected) or expected.startswith(ver), ver
        except Exception as exc:  # noqa: BLE001 - o equipamento ainda está a reiniciar
            last = str(exc)[:80]
        time.sleep(poll_s)
    return False, last


def run_upgrade(task: Task, poll_s: float = 15.0, reboot_timeout_s: int = 1800) -> dict:
    from flask import current_app
    p = task.payload_data
    asset = task.asset
    if not current_app.config.get("NETUPGRADE_ENABLED"):
        return {"status": "failed", "output": "Upgrades de firmware desativados (NETUPGRADE_ENABLED = false). Ative em Sistema → Configuração depois de rever o manual (19.20)."}
    try:
        pl = plan(asset, str(p.get("target_version", "")), [s for s in (p.get("steps") or []) if str(s).strip()])
    except ValueError as exc:
        return {"status": "failed", "output": str(exc)}
    if p.get("mode") != "apply":                                  # simulação: só mostra o plano
        return {"status": "succeeded", "mode": "plan", "plan": pl, "output": "PLANO (nada foi executado):\n" + "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(pl["steps"]))}
    try:
        t = _open(asset)
    except Exception as exc:  # noqa: BLE001
        return {"status": "failed", "output": f"Configuração de ligação inválida: {exc}"}
    log: list[str] = []
    try:
        with t:
            before = collect(t, asset.platform)
            if not before["config"].strip():
                return {"status": "failed", "output": "Cópia de segurança da configuração falhou: o upgrade foi recusado. " + "; ".join(before["errors"])}
            bk = _backup(task.tenant_id, asset, before["config"])
            log.append(f"Cópia de segurança da configuração guardada ({bk['lines']} linhas, sha256 {bk['sha256'][:12]}…).")
            for i, step in enumerate(pl["steps"], 1):
                is_restart = "restart" in step or "reboot" in step
                try:
                    rc, out = _run(t, step, 3600)
                except (TransportError, OSError):
                    if is_restart:                                  # a ligação cai ao reiniciar: esperado
                        log.append(f"{i}. {step} → ligação terminada (reinício em curso)")
                        break
                    raise
                log.append(f"{i}. {step} → código {rc}\n{out.strip()[-600:]}")
                if rc != 0 and not is_restart:
                    return {"status": "failed", "output": "\n".join(log) + f"\n\nPasso {i} falhou: o upgrade foi interrompido. A configuração tem cópia de segurança."}
    except (AuthError, ConnectError, TransportError) as exc:
        from .native_exec import _explain
        return {"status": "failed", "output": "\n".join(log) + "\n" + _explain(exc, "ssh")}
    ok, ver = _wait_reboot(asset, pl["target"], asset.platform, reboot_timeout_s, poll_s)
    log.append(f"Versão após o reinício: {ver or '—'} (esperada {pl['target']}).")
    if not ok:
        return {"status": "failed", "output": "\n".join(log) + "\n\nA versão esperada não foi confirmada: verifique o equipamento (a cópia de segurança está guardada)."}
    asset.os_version = ver[:120]
    return {"status": "succeeded", "mode": "apply", "installed_version": ver, "output": "\n".join(log)}


def run(task: Task) -> dict:
    return run_assess(task) if task.type == "net_assess" else run_upgrade(task)


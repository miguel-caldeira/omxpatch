"""Verificação dos pré-requisitos desta instalação: o que o servidor precisa (e o que é opcional) para cada funcionalidade, com a correção para cada falta.

Níveis: **crítico** (sem isto uma funcionalidade central não funciona), **recomendado** (funciona, mas fica limitado) e **opcional**.
Usado no fim de ``install.sh``/``update.sh``, no CI dos instaladores (``--strict``) e a qualquer momento: ``omxpatch prereq``."""
from __future__ import annotations

import importlib.util
import os
import shutil
import sys
from pathlib import Path

CRITICAL, RECOMMENDED, OPTIONAL = "crítico", "recomendado", "opcional"


def _bin(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    for cand in (Path(sys.executable).parent / name, Path(sys.prefix) / "bin" / name):
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return ""


def _lib(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def _row(cid: str, label: str, level: str, ok: bool, detail: str = "", fix: str = "") -> dict:
    return {"id": cid, "label": label, "level": level, "ok": bool(ok), "detail": detail, "fix": "" if ok else fix}


def checks(cfg: dict | None = None) -> list[dict]:
    """Lista de verificações. ``cfg``: configuração da aplicação (para saber se o Ansible está ativo, a base de dados e a pasta de dados)."""
    cfg = cfg or {}
    ansible_on = bool(cfg.get("ANSIBLE_ENABLED", True))
    lvl_ans = CRITICAL if ansible_on else OPTIONAL
    venv = Path(sys.executable).parent
    out = [_row("python", "Python ≥ 3.9", CRITICAL, sys.version_info >= (3, 9), sys.version.split()[0], "sudo apt-get install python3 python3-venv python3-pip")]
    for mod, label, lvl, fix in (("flask", "Flask (consola)", CRITICAL, "reinstale o pacote: sudo ./update.sh"), ("cryptography", "cryptography (TLS, cifra dos segredos)", CRITICAL, "reinstale o pacote: sudo ./update.sh"),
                                 ("paramiko", "paramiko (SSH nativo e firewalls)", CRITICAL, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                 ("impacket", "impacket (WMI/DCOM + SMB para Windows)", CRITICAL, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                 ("winrm", "pywinrm (Windows por WinRM, Semaphore/AWX)", RECOMMENDED, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                 ("requests_credssp", "requests-credssp (WinRM com CredSSP)", OPTIONAL, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                 ("jmespath", "jmespath (filtros dos playbooks)", RECOMMENDED, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                 ("psycopg", "psycopg (PostgreSQL; só se usar PostgreSQL)", OPTIONAL, f"sudo apt-get install libpq5 && sudo {venv}/pip install psycopg")):
        out.append(_row(f"lib:{mod}", label, lvl, _lib(mod), "instalado" if _lib(mod) else "em falta", fix))
    url = str(cfg.get("DATABASE_URL") or "")
    if url.startswith("postgresql"):
        drv = "psycopg" if "+psycopg2" not in url else "psycopg2"
        out.append(_row("db-driver", f"Driver da base de dados ({drv})", CRITICAL, _lib(drv), url.split("://")[0], f"sudo apt-get install libpq5 && sudo {venv}/pip install psycopg"))
    for name, label, lvl, fix in (("ssh", "Cliente SSH (openssh-client)", lvl_ans, "sudo apt-get install openssh-client"),
                                  ("sshpass", "sshpass (SSH com palavra-passe pelo Ansible)", lvl_ans, "sudo apt-get install sshpass"),
                                  ("openssl", "openssl", RECOMMENDED, "sudo apt-get install openssl"), ("curl", "curl (verificação de saúde do serviço)", RECOMMENDED, "sudo apt-get install curl"),
                                  ("ansible-playbook", "ansible-playbook (motor Ansible local)", lvl_ans, f"sudo {venv}/omxpatch ansible-doctor --fix"),
                                  ("ansible-galaxy", "ansible-galaxy (coleções)", RECOMMENDED if ansible_on else OPTIONAL, f"sudo {venv}/omxpatch ansible-doctor --fix")):
        path = _bin(name)
        out.append(_row(f"bin:{name}", label, lvl, bool(path), path or "não encontrado", fix))
    if ansible_on and _bin("ansible-playbook"):
        try:
            from . import ansible_doctor
            d = ansible_doctor.diagnose(fresh=True, cfg=cfg or None) if cfg else ansible_doctor.diagnose()
        except Exception as exc:  # noqa: BLE001
            d = {"ok": False, "reason": "error", "fix": str(exc), "missing_collections": []}
        broken = d.get("reason") in ("broken", "windows", "error")
        out.append(_row("ansible", "Ansible a executar", CRITICAL, not broken, d.get("version") or d.get("reason", ""), d.get("fix", "")))
        miss = list(d.get("missing_collections") or [])
        crit = {"ansible.windows"}
        out.append(_row("collections:windows", "Coleção ansible.windows (Windows por Ansible)", RECOMMENDED, "ansible.windows" not in miss, "instalada" if "ansible.windows" not in miss else "em falta",
                        f"sudo {venv}/omxpatch ansible-doctor --fix"))
        others = [c for c in miss if c not in crit]
        out.append(_row("collections:other", "Restantes coleções (posix, community.general, community.windows, netcommon)", RECOMMENDED, not others, ", ".join(others) or "instaladas",
                        f"sudo {venv}/omxpatch ansible-doctor --fix"))
    data = Path(str(cfg.get("DATA_DIR") or "."))
    writable = data.is_dir() and os.access(data, os.W_OK)
    out.append(_row("data-dir", f"Pasta de dados gravável ({data})", CRITICAL, writable, "gravável" if writable else "inexistente ou sem permissão", f"sudo chown -R omxpatch {data}"))
    return out


def summary(rows: list[dict]) -> dict:
    return {"critical_failed": [r["id"] for r in rows if not r["ok"] and r["level"] == CRITICAL], "recommended_failed": [r["id"] for r in rows if not r["ok"] and r["level"] == RECOMMENDED],
            "ok": sum(1 for r in rows if r["ok"]), "total": len(rows)}


def report(rows: list[dict]) -> str:
    lines = []
    for r in rows:
        mark = "[OK]" if r["ok"] else ("[FALHA]" if r["level"] == CRITICAL else "[AVISO]" if r["level"] == RECOMMENDED else "[--]")
        lines.append(f"  {mark:8s} {r['label']:62s} {r['detail']}" + (f"\n             → {r['fix']}" if r["fix"] else ""))
    s = summary(rows)
    lines.append(f"\n{s['ok']}/{s['total']} verificações OK · críticas em falta: {len(s['critical_failed'])} · recomendadas em falta: {len(s['recommended_failed'])}")
    return "\n".join(lines)

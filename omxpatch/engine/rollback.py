"""Reverter um patch já aplicado (Linux: voltar à versão anterior do pacote; Windows: desinstalar o KB do Windows Update).

A reversão é uma tarefa nova (``rollback``) criada a partir de uma tarefa de patch bem-sucedida e executada pelo agente ou, sem agente, por SSH/WMI.
Só é possível quando há como voltar atrás: versão anterior conhecida e ainda disponível nos repositórios (Linux) ou KB desinstalável (Windows,
via ``wusa``). MSI/EXE não têm reversão genérica e ficam de fora com o motivo explicado — nunca se finge uma reversão."""
from __future__ import annotations

import json
import re

from ..extensions import db
from ..models import AvailableUpdate, Task, Tenant, utcnow

VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_\-]{0,100}$")
KB_RE = re.compile(r"(?i)^KB\d{6,8}$")


def eligible(task: Task) -> tuple[bool, str]:
    """(pode ser revertida, motivo se não puder)."""
    if task.type != "patch" or task.status != "succeeded":
        return False, "Só se revertem patches aplicados com sucesso"
    res, p = task.result_data, task.payload_data
    if res.get("rolled_back"):
        return False, "Este patch já foi revertido"
    a = task.asset
    if a is None:
        return False, "Ativo inexistente"
    if a.os_family == "windows":
        kb = str(p.get("package") or p.get("uid") or "")
        if str(p.get("installer") or "wua").lower() != "wua" or not KB_RE.match(kb):
            return False, "No Windows só se reverte um KB do Windows Update (MSI/EXE/winget não têm reversão genérica): desinstale pelo painel de controlo ou crie uma campanha com a versão anterior"
        return True, ""
    if a.os_family == "linux":
        prev = str(res.get("previous_version") or "")
        if not prev:
            return False, "A versão anterior não ficou registada (o pacote não estava instalado antes)"
        if not VER_RE.match(prev):
            return False, "Versão anterior inválida"
        return True, ""
    return False, "Reversão não suportada neste sistema operativo"


def start(tenant: Tenant, origin: Task, user=None) -> Task:
    ok, why = eligible(origin)
    if not ok:
        raise ValueError(why)
    a, p = origin.asset, origin.payload_data
    res = json.loads(origin.result or "{}")
    payload = {"origin_task_id": origin.id, "patch_id": origin.patch_id, "package": str(p.get("package") or p.get("uid") or ""), "uid": str(p.get("uid") or ""),
               "installer": str(p.get("installer") or ""), "os_family": a.os_family, "target_version": str(res.get("previous_version") or ""),
               "reboot_policy": p.get("reboot_policy", "if_needed"), "reboot_notice_min": p.get("reboot_notice_min", 2), "requested_by": getattr(user, "email", "")}
    mode = "agent" if a.live_agent is not None else "ansible"
    t = Task(tenant_id=tenant.id, type="rollback", asset_id=a.id, patch_id=origin.patch_id, campaign_id=origin.campaign_id, ring=origin.ring, mode=mode,
             status="queued" if mode == "ansible" else "pending", payload=json.dumps(payload))
    db.session.add(t)
    db.session.flush()
    return t


def on_report(task: Task, report: dict) -> None:
    """Reversão concluída: marca o patch de origem como revertido e volta a mostrar a atualização como pendente."""
    if report.get("status") != "succeeded":
        return
    origin = db.session.get(Task, int(task.payload_data.get("origin_task_id") or 0))
    if origin is not None:
        res = json.loads(origin.result or "{}")
        res["rolled_back"], res["rolled_back_at"] = True, utcnow().isoformat()
        origin.result, origin.status = json.dumps(res), "rolled_back"
    au = AvailableUpdate.query.filter_by(tenant_id=task.tenant_id, asset_id=task.asset_id, patch_id=task.patch_id).first() if task.patch_id else None
    if au is not None and au.status in ("installed", "superseded"):
        au.status, au.resolved_at, au.attempts = "discovered", None, 0

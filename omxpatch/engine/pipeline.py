"""Fluxo simplificado: Ligação → Inventário → Atualizações → Vulnerabilidades → Repositório → Aplicação.

* ``schedule``: para ativos SEM agente, o worker pede sozinho o inventário e a descoberta de atualizações (SSH/WMI, sem Ansible), com a periodicidade
  configurada e espera após falhas — ninguém precisa de carregar em botões para os dados chegarem.
* ``overview``: o estado de cada ativo em cada etapa e o **próximo passo** único a executar."""
from __future__ import annotations

import json
from datetime import timedelta

from flask import current_app

from ..extensions import db
from ..models import Agent, Asset, AssetSoftware, AvailableUpdate, Exposure, Task, UpdateScan, utcnow

BACKOFF_MINUTES = 30
PER_TICK = 6
OPEN = ("open", "mitigated", "patching")


def agentless_servers(tenant_id: int) -> list[Asset]:
    """Servidores geridos por SSH/WMI (sem agente ativo) e que o inventário/descoberta nativos suportam."""
    return [a for a in Asset.query.filter_by(tenant_id=tenant_id).all()
            if a.exec_mode == "ansible" and a.os_family in ("windows", "linux", "macos") and not a.platform and not a.cyberark_role and a.managed]


def _pending(tenant_id: int, asset_id: int, ttype: str) -> bool:
    return Task.query.filter(Task.tenant_id == tenant_id, Task.asset_id == asset_id, Task.type == ttype, Task.status.in_(("pending", "queued", "sent", "running"))).first() is not None


def _recent_failure(tenant_id: int, asset_id: int, ttype: str, now) -> bool:
    return Task.query.filter(Task.tenant_id == tenant_id, Task.asset_id == asset_id, Task.type == ttype, Task.status == "failed",
                             Task.finished_at > now - timedelta(minutes=BACKOFF_MINUTES)).first() is not None


def last_ok(tenant_id: int, asset_id: int, ttype: str):
    t = Task.query.filter_by(tenant_id=tenant_id, asset_id=asset_id, type=ttype, status="succeeded").order_by(Task.id.desc()).first()
    return t.finished_at if t else None


def schedule(tenant, now=None, only_ids: list[int] | None = None, force: bool = False, types: tuple = ("inventory", "update_scan")) -> int:
    """Cria as tarefas nativas em falta (inventário e descoberta de atualizações) para ativos sem agente. Devolve quantas criou."""
    now = now or utcnow()
    cfg = current_app.config
    inv_h, up_h = max(1, int(cfg.get("INVENTORY_HOURS", 24))), max(1, int(cfg.get("UPDATES_SCAN_HOURS", 6)))
    n = 0
    for a in agentless_servers(tenant.id):
        if only_ids is not None and a.id not in only_ids:
            continue
        for ttype, hours in (("inventory", inv_h), ("update_scan", up_h)):
            if ttype not in types:
                continue
            if n >= PER_TICK and not force:
                return n
            done = last_ok(tenant.id, a.id, ttype)
            if (done and done > now - timedelta(hours=hours) and not force) or _pending(tenant.id, a.id, ttype) or (_recent_failure(tenant.id, a.id, ttype, now) and not force):
                continue
            db.session.add(Task(tenant_id=tenant.id, type=ttype, asset_id=a.id, ring=a.ring, mode="ansible", status="queued", payload="{}"))
            n += 1
    n += _schedule_network(tenant, now, only_ids, force)
    if n:
        db.session.commit()
    return n


def _schedule_network(tenant, now, only_ids, force) -> int:
    """Firewalls e equipamentos de rede por SSH: recolha automática da versão e da configuração (como o *scan* periódico dos postos)."""
    from . import native_net
    hours = max(1, int(current_app.config.get("NET_ASSESS_HOURS", 24)))
    n = 0
    for a in Asset.query.filter_by(tenant_id=tenant.id).all():
        if a.platform not in native_net.PROFILES or (only_ids is not None and a.id not in only_ids) or not (a.credential_id or a.ansible_user):
            continue
        probe = Task(tenant_id=tenant.id, type="net_assess", asset_id=a.id, mode="ansible", payload="{}")
        probe.asset = a
        if not native_net.supports(probe):
            continue
        done = last_ok(tenant.id, a.id, "net_assess")
        if (done and done > now - timedelta(hours=hours) and not force) or _pending(tenant.id, a.id, "net_assess") or (_recent_failure(tenant.id, a.id, "net_assess", now) and not force):
            continue
        db.session.add(Task(tenant_id=tenant.id, type="net_assess", asset_id=a.id, ring=a.ring, mode="ansible", status="queued", payload=json.dumps({"op": "network", "mode": "assess"})))
        n += 1
    return n


def _stage(state: str, text: str = "") -> dict:
    return {"state": state, "text": text}        # state: ok | pending | warn | todo | fail


def row(tenant_id: int, a: Asset, now) -> dict:
    agent = Agent.query.filter_by(asset_id=a.id, revoked=False).first()
    mode = "agent" if agent else ("ansible" if a.exec_mode == "ansible" else "none")
    offline = timedelta(minutes=int(current_app.config.get("AGENT_OFFLINE_MINUTES", 20)))
    # Ligação
    if mode == "agent":
        online = bool(agent.last_seen and now - agent.last_seen < offline)
        conn = _stage("ok" if online else "fail", "agente online" if online else "agente sem contacto")
    elif mode == "ansible":
        last = Task.query.filter(Task.tenant_id == tenant_id, Task.asset_id == a.id, Task.mode == "ansible", Task.status.in_(("succeeded", "failed")),
                                 Task.type.in_(("inventory", "update_scan"))).order_by(Task.id.desc()).first()
        conn = _stage("todo", "por testar") if last is None else (_stage("ok", "SSH/WMI sem agente") if last.status == "succeeded" else _stage("fail", "última tarefa falhou"))
    else:
        conn = _stage("todo", "sem agente nem credencial")
    # Inventário
    sw = AssetSoftware.query.filter_by(asset_id=a.id).count()
    inv_pending = _pending(tenant_id, a.id, "inventory")
    inv = _stage("ok", f"{sw} {'item' if sw == 1 else 'itens'} de software") if sw else (_stage("pending", "a recolher…") if inv_pending else _stage("todo", "sem inventário"))
    # Atualizações
    scan = UpdateScan.query.filter_by(asset_id=a.id).order_by(UpdateScan.id.desc()).first()
    pend = AvailableUpdate.query.filter(AvailableUpdate.asset_id == a.id, AvailableUpdate.status.notin_(("installed", "superseded"))).all()
    sec = sum(1 for u in pend if u.category == "security")
    if scan:
        upd = _stage("warn" if pend else "ok", f"{len(pend)} em falta ({sec} de segurança)" if pend else "em dia")
    else:
        upd = _stage("pending", "a descobrir…") if _pending(tenant_id, a.id, "update_scan") else _stage("todo", "sem descoberta")
    # Vulnerabilidades
    exps = Exposure.query.filter(Exposure.tenant_id == tenant_id, Exposure.asset_id == a.id, Exposure.status.in_(OPEN)).all()
    vul = _stage("warn", f"{len(exps)} abertas") if exps else _stage("ok", "nenhuma aberta") if sw else _stage("todo", "—")
    # Repositório (só faz sentido com agente: o agentless instala da origem do SO)
    if mode == "ansible":
        repo = _stage("ok", "origem do SO (sem transferência)")
    else:
        dl = sum(1 for u in pend if u.status == "downloaded")
        repo = _stage("ok", f"{dl}/{len(pend)} no repositório") if pend and dl == len(pend) else _stage("warn", f"{dl}/{len(pend)} no repositório") if pend else _stage("ok", "nada a transferir")
    # Aplicação
    fixed = Exposure.query.filter(Exposure.tenant_id == tenant_id, Exposure.asset_id == a.id, Exposure.status.in_(("remediated", "closed"))).count()
    appl = _stage("warn", f"{len(pend)} atualização(ões) por aplicar" if pend else f"{len(exps)} exposição(ões) por corrigir") if pend or exps else _stage("ok", f"{fixed} corrigidas" if fixed else "em dia")
    # Próximo passo único
    nxt = None
    if mode == "none":
        nxt = {"label": "Configurar ligação", "kind": "link", "url": f"/assets/{a.id}/edit"}
    elif conn["state"] in ("todo", "fail") and mode == "ansible":
        nxt = {"label": "Testar ligação", "kind": "post", "url": f"/ansible/test/{a.id}"}
    elif conn["state"] == "fail":
        nxt = {"label": "Ver agente", "kind": "link", "url": "/agents"}
    elif inv["state"] == "todo":
        nxt = {"label": "Inventariar", "kind": "post", "url": f"/assets/{a.id}/inventory"}
    elif upd["state"] == "todo":
        nxt = {"label": "Descobrir atualizações", "kind": "post", "url": f"/assets/{a.id}/updates-scan" if mode == "ansible" else "/updates/scan", "asset_id": a.id}
    elif exps or pend:
        nxt = {"label": "Criar plano de remediação", "kind": "post", "url": "/command/quick", "fields": {"kind": "asset", "id": a.id}}
    return {"asset": a, "mode": mode, "stages": [conn, inv, upd, vul, repo, appl], "next": nxt}


def overview(tenant_id: int, now=None) -> list[dict]:
    now = now or utcnow()
    rows = [row(tenant_id, a, now) for a in Asset.query.filter_by(tenant_id=tenant_id).order_by(Asset.name).limit(500).all()]
    rank = {"fail": 0, "todo": 1, "pending": 2, "warn": 3, "ok": 4}
    rows.sort(key=lambda r: (min(rank[s["state"]] for s in r["stages"]), r["asset"].name.lower()))
    return rows


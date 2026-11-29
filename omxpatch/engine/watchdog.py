"""Nenhuma falha de motor nem falta de resposta fica em silêncio: tarefas penduradas, sem worker, ou à espera de um agente que não existe
passam a «Falhou» com a causa e o que fazer, são registadas e notificadas; e o estado do worker é visível na consola."""
from __future__ import annotations

import logging
from datetime import timedelta

from flask import current_app

from ..extensions import db
from ..models import Agent, Task, Tenant, utcnow

log = logging.getLogger("omxpatch.watchdog")

# minutos máximos «em execução» por tipo de tarefa sem agente (as não listadas usam ANSIBLE_TASK_TIMEOUT_MINUTES)
RUN_LIMITS = {"inventory": 15, "simulate": 15, "agent_inst": 20, "net_assess": 30, "os_update": 150, "sw_update": 150, "cyb_upgrade": 270}
WORKER_STALE_FACTOR = 4                                 # o worker conta como parado se não completa um ciclo em 4× o intervalo (mín. 3 min)


def _fail(task: Task, why: str, now) -> None:
    from . import deploy
    deploy.complete_task(task, {"status": "failed", "output": ((task.output or "") + "\n" + why).strip()})
    task.finished_at = now


def worker_state(app=None) -> dict:
    """{"alive": bool, "age_s": segundos desde o último ciclo (None se nunca)}."""
    from datetime import datetime

    from . import capacity
    app = app or current_app._get_current_object()
    st = capacity.worker_stats(app)
    if not st.get("at"):
        if app.config.get("TESTING"):
            return {"alive": True, "age_s": 0, "never": False}
        return {"alive": False, "age_s": None, "never": True}
    age = (utcnow() - datetime.fromisoformat(st["at"][:19])).total_seconds()
    limit = max(180, WORKER_STALE_FACTOR * int(app.config["WORKER_POLL_SECONDS"]))
    return {"alive": age <= limit, "age_s": int(age), "never": False}


def sweep(tenant: Tenant, now=None) -> dict:
    """Corre em cada ciclo do worker. Devolve o que corrigiu: {"failed": n, "rerouted": n}."""
    now = now or utcnow()
    cfg = current_app.config
    default_limit = int(cfg.get("ANSIBLE_TASK_TIMEOUT_MINUTES", 90))
    queue_limit = int(cfg.get("AGENTLESS_QUEUE_MINUTES", 30))
    offline_hours = int(cfg.get("AGENT_QUEUE_MAX_HOURS", 24))
    failed: list[str] = []
    rerouted = 0
    # 1) sem resposta do motor: tarefa sem agente «em execução» há demasiado tempo
    for t in Task.query.filter(Task.tenant_id == tenant.id, Task.mode == "ansible", Task.status == "running"):
        limit = RUN_LIMITS.get(t.type, default_limit)
        if (t.started_at or t.sent_at or t.created_at) < now - timedelta(minutes=limit):
            _fail(t, f"Sem resposta do motor: a tarefa não terminou em {limit} min (ligação pendurada ou equipamento sem resposta). "
                     "Confirme a ligação em Motor Ansible → Testar ligação e repita.", now)
            failed.append(f"#{t.id} {t.type} ({t.asset.name})")
    # 2) tarefas à espera de um motor que nunca as aceitou (worker parado?)
    for t in Task.query.filter(Task.tenant_id == tenant.id, Task.mode == "ansible", Task.status == "queued", Task.created_at < now - timedelta(minutes=queue_limit)):
        _fail(t, f"Sem resposta do worker: nenhum motor aceitou a tarefa em {queue_limit} min. O worker pode estar parado: "
                 "sudo systemctl status omxpatch omxpatch-worker  ·  sudo journalctl -u omxpatch-worker -n 50", now)
        failed.append(f"#{t.id} {t.type} ({t.asset.name})")
    # 3) tarefas para agente em ativos que não têm agente
    for t in Task.query.filter(Task.tenant_id == tenant.id, Task.mode == "agent", Task.status == "queued"):
        a = t.asset
        if a is None:
            continue
        live = Agent.query.filter_by(asset_id=a.id, revoked=False).first()
        if live is None:
            if a.connection == "ansible" or a.credential_id or a.ansible_user:
                t.mode = "ansible"                                 # ativo sem agente: executa-se pelo SSH/WMI
                rerouted += 1
            elif t.created_at < now - timedelta(minutes=15):
                _fail(t, "O ativo não tem nenhum agente ativo registado e não está configurado para acesso sem agente (SSH/WMI). Instale o agente "
                         "(Motor Ansible → «Instalar o agente») ou defina a ligação «Sem agente» e a credencial no ativo.", now)
                failed.append(f"#{t.id} {t.type} ({a.name})")
        elif live.last_seen is None or live.last_seen < now - timedelta(hours=offline_hours):
            if t.created_at < now - timedelta(hours=offline_hours):
                _fail(t, f"O agente deste ativo não contacta a consola há mais de {offline_hours} h: a tarefa foi abandonada. Verifique o serviço do agente.", now)
                failed.append(f"#{t.id} {t.type} ({a.name})")
    if failed or rerouted:
        db.session.commit()
    if failed:
        log.warning("Watchdog %s: %d tarefa(s) falhadas por falta de resposta: %s", tenant.slug, len(failed), "; ".join(failed[:8]))
        try:
            from ..notifications import notify
            notify(tenant, f"[OMXPatch] {len(failed)} tarefa(s) sem resposta do motor", "Falharam por falta de resposta:\n" + "\n".join(failed[:20]) +
                   "\n\nAbra a tarefa na consola para ver a causa e o que fazer.")
        except Exception as exc:  # noqa: BLE001 - a notificação nunca impede o ciclo
            log.warning("Notificação do watchdog: %s", exc)
    return {"failed": len(failed), "rerouted": rerouted}

"""Reposição de fábrica dos dados de ativos: apaga os ativos de UMA organização e tudo o que deles deriva (software, exposições, **mitigações**, tarefas,
campanhas, simulações, validações, descobertas, agentes…), deixando a organização, os utilizadores, as credenciais, as definições, o repositório de patches,
a inteligência de ameaças e a **auditoria** intactos.

As tabelas e a ordem de remoção vêm das chaves estrangeiras do próprio modelo (nada fica de fora quando se acrescenta uma tabela nova) e tudo corre numa
só transação: ou apaga tudo, ou nada. As mitigações **já aplicadas em equipamentos** (firewalls, EDR) são apenas apagadas da base de dados — não são
revertidas nos equipamentos: por isso a interface obriga a confirmação expressa e mostra quantas são."""
from __future__ import annotations

from sqlalchemy import func, select

from ..extensions import db
from ..models import ControlAction, Tenant

ROOTS = ("assets", "campaigns", "operation_plans", "autonomous_runs")
KEEP = {"tenants", "users"}
LABELS = {
    "assets": "Ativos", "agents": "Agentes (têm de ser inscritos de novo)", "agent_logs": "Registos de agentes", "asset_software": "Software inventariado",
    "exposures": "Exposições", "control_actions": "Mitigações / controlos", "tasks": "Tarefas", "campaigns": "Campanhas", "operation_plans": "Planos de operações",
    "plan_items": "Itens de planos", "preflights": "Simulações prévias", "simulations": "Simulações de ataque", "validations": "Validações", "available_updates": "Atualizações disponíveis",
    "update_scans": "Descobertas de atualizações", "network_assessments": "Avaliações de rede", "net_config_backups": "Cópias de configuração de rede", "cmdb_changes": "Alterações CMDB",
    "signals": "Sinais", "patch_telemetry": "Telemetria de patches", "ai_plans": "Planos da IA", "autonomous_runs": "Fluxos autónomos",
}


def _closure() -> list:
    """Tabelas a limpar (filhos antes dos pais): as raízes e tudo o que lhes faz referência, direta ou indiretamente."""
    tabs = db.metadata.tables
    referrers: dict[str, set[str]] = {}
    for t in tabs.values():
        for fk in t.foreign_keys:
            referrers.setdefault(fk.column.table.name, set()).add(t.name)
    seen, todo = set(ROOTS), list(ROOTS)
    while todo:
        for name in referrers.get(todo.pop(), ()):
            if name not in seen and name not in KEEP:
                seen.add(name)
                todo.append(name)
    return [t for t in reversed(db.metadata.sorted_tables) if t.name in seen and "tenant_id" in t.c]


def preview(tenant: Tenant) -> dict:
    """O que seria apagado: linhas por tipo e quantas mitigações já estão aplicadas em equipamentos."""
    counts = {}
    for t in _closure():
        n = db.session.execute(select(func.count()).select_from(t).where(t.c.tenant_id == tenant.id)).scalar() or 0
        if n:
            counts[t.name] = int(n)
    applied = ControlAction.query.filter(ControlAction.tenant_id == tenant.id, ControlAction.status.in_(("applied", "verified"))).count()
    return {"counts": counts, "labels": {k: LABELS.get(k, k) for k in counts}, "total": sum(counts.values()), "applied_controls": applied}


def reset(tenant: Tenant) -> dict:
    """Apaga (numa transação). O chamador faz o ``commit`` depois de registar a auditoria; qualquer erro anula tudo."""
    removed = {}
    for t in _closure():
        res = db.session.execute(t.delete().where(t.c.tenant_id == tenant.id))
        if res.rowcount:
            removed[t.name] = int(res.rowcount)
    return {"removed": removed, "total": sum(removed.values())}

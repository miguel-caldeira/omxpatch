"""Políticas de patching automático (equivalente ao «Automated Patch Deployment» do ManageEngine Endpoint Central).

Fluxo, por política ativa, em cada ciclo do worker:

    catálogo (patches identificados pelas recolhas) → filtros da política (SO, gravidade, fabricante, idade)
      → Patch Intelligence (nada com alertas graves) → aprovação automática → descarga central para o repositório
      → campanha (grupo de teste = anel 0, observação, depois restantes anéis) → janelas de manutenção e reinício controlado

Cada patch só gera uma campanha por política (idempotente). O que não puder avançar fica explicado em ``last_result``."""
from __future__ import annotations

from datetime import datetime, timedelta

from ..extensions import db
from ..models import Campaign, Patch, PatchPolicy, Tenant, utcnow
from . import deploy, patches, updates

SEVERITIES = ("critical", "high", "medium", "low")


def matches(pol: PatchPolicy, p: Patch, now: datetime) -> str:
    """Devolve '' se o patch cumpre a política; senão, o motivo (para diagnóstico)."""
    if pol.os_family and p.os_family and p.os_family != pol.os_family:
        return "outro sistema operativo"
    if pol.severity_list and (p.severity or "medium") not in pol.severity_list:
        return f"gravidade {p.severity} fora da política"
    if pol.vendor_like:
        hay = f"{p.vendor} {p.product} {p.title}".lower()
        if not any(w.strip().lower() in hay for w in pol.vendor_like.split(",") if w.strip()):
            return "fabricante/produto fora do filtro"
    if pol.min_age_days and p.released_at and now - p.released_at < timedelta(days=pol.min_age_days):
        return f"ainda não passaram {pol.min_age_days} dia(s) desde o lançamento"
    if p.status in ("rejected", "superseded", "withdrawn"):
        return f"estado {p.status}"
    return ""


def _already(pol: PatchPolicy, p: Patch) -> bool:
    return Campaign.query.filter_by(tenant_id=pol.tenant_id, patch_id=p.id, origin="apd", run_id=pol.id).first() is not None


def run_policy(tenant: Tenant, pol: PatchPolicy, now: datetime | None = None, limit: int = 20) -> dict:
    """Aplica uma política: aprova, descarrega e cria campanhas. Nunca levanta: devolve contadores e motivos."""
    now = now or utcnow()
    res = {"matched": 0, "approved": 0, "campaigns": 0, "held": 0, "skipped": []}
    q = Patch.query.filter(Patch.tenant_id == tenant.id, Patch.status.in_(("identified", "approved", "downloaded", "available"))).order_by(Patch.id)
    for p in q:
        if res["campaigns"] >= limit:
            break
        why = matches(pol, p, now)
        if why or _already(pol, p):
            continue
        res["matched"] += 1
        intel = patches.intelligence(p)
        if intel["level"] == "hold":
            res["held"] += 1
            res["skipped"].append(f"{p.patch_uid}: Patch Intelligence recomenda não aplicar")
            continue
        if p.status != "approved":
            p.status = "approved"
            res["approved"] += 1
        if p.installer in ("msi", "exe", "pkg", "deb", "rpm") and patches.local_path(p, tenant) is None and p.download_url:
            try:
                updates.fetch_patch(p, tenant)                    # descarga central (uma vez) para o repositório
            except Exception as exc:  # noqa: BLE001
                res["skipped"].append(f"{p.patch_uid}: descarga falhou ({exc})")
                continue
        scope = {"os_family": pol.os_family} if pol.os_family else {}
        if pol.tag_list:
            scope["tags"] = pol.tag_list
        try:
            deploy.create_campaign(tenant, p, f"APD · {pol.name} · {p.patch_uid}"[:200], scope, use_rings=pol.test_group,
                                   reboot_policy=pol.reboot_policy, origin="apd", run_id=pol.id, auto_promote=pol.auto_promote,
                                   respect_windows=pol.respect_windows, require_preflight=pol.require_preflight, bandwidth_kbps=pol.bandwidth_kbps,
                                   deadline_at=now + timedelta(days=pol.deadline_days) if pol.deadline_days else None)
            res["campaigns"] += 1
        except deploy.PatchBlocked as exc:
            res["skipped"].append(f"{p.patch_uid}: {exc}")
    pol.last_run_at = now
    pol.last_result = (f"{res['matched']} patch(es) em âmbito · {res['approved']} aprovado(s) · {res['campaigns']} campanha(s) criada(s)"
                       + (f" · {res['held']} retido(s) pela Patch Intelligence" if res["held"] else "")
                       + ("; " + "; ".join(res["skipped"][:3]) if res["skipped"] else ""))[:300]
    return res


def tick(tenant: Tenant, now: datetime | None = None) -> dict:
    out = {"policies": 0, "campaigns": 0}
    for pol in PatchPolicy.query.filter_by(tenant_id=tenant.id, enabled=True):
        r = run_policy(tenant, pol, now)
        out["policies"] += 1
        out["campaigns"] += r["campaigns"]
    return out


def preview(tenant: Tenant, pol: PatchPolicy, now: datetime | None = None) -> list[dict]:
    """O que a política faria agora, sem alterar nada (para o administrador validar o filtro)."""
    now = now or utcnow()
    rows = []
    for p in Patch.query.filter_by(tenant_id=tenant.id).order_by(Patch.id.desc()).limit(300):
        why = matches(pol, p, now)
        rows.append({"patch": p, "ok": not why, "why": why or ("já tem campanha" if _already(pol, p) else "entra na política")})
    return rows


__all__ = ["run_policy", "tick", "preview", "matches"]

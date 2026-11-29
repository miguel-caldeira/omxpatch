"""Relatórios de patching (CSV, página para imprimir/guardar em PDF) e resumo periódico por e-mail.

* **Patches em falta por sistema** — uma linha por ativo e atualização pendente (severidade, versões, estado, dias em aberto).
* **Conformidade por ativo** — pendentes, críticos/altos, última descoberta e se cumpre (nenhum crítico/alto pendente e descoberta recente).
Os CSV levam BOM UTF-8 (Excel) e neutralizam fórmulas (células que começam por = + - @), por segurança."""
from __future__ import annotations

import csv
import io
from datetime import datetime, timedelta

from ..models import Asset, AvailableUpdate, Tenant, UpdateScan, utcnow

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _safe(v) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def missing_patches(tenant: Tenant, now: datetime | None = None) -> list[dict]:
    now = now or utcnow()
    assets = {a.id: a for a in Asset.query.filter_by(tenant_id=tenant.id)}
    rows = []
    for u in AvailableUpdate.query.filter(AvailableUpdate.tenant_id == tenant.id, AvailableUpdate.status.notin_(("installed", "superseded"))):
        a = assets.get(u.asset_id)
        if a is None:
            continue
        rows.append({"asset": a.name, "os": a.os_family or "", "ring": a.ring, "update": u.title or u.name, "source": u.source, "severity": u.severity,
                     "category": u.category, "current": u.current_version, "new": u.new_version, "status": u.status, "days_open": max(0, (now - (u.first_seen or now)).days),
                     "cves": ", ".join(u.cve_list) if hasattr(u, "cve_list") else ""})
    rows.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), -r["days_open"], r["asset"]))
    return rows


def compliance(tenant: Tenant, now: datetime | None = None, scan_hours: int = 24) -> list[dict]:
    now = now or utcnow()
    last = {}
    for s in UpdateScan.query.filter_by(tenant_id=tenant.id).order_by(UpdateScan.id):
        last[s.asset_id] = s.received_at
    pend: dict[int, list[AvailableUpdate]] = {}
    for u in AvailableUpdate.query.filter(AvailableUpdate.tenant_id == tenant.id, AvailableUpdate.status.notin_(("installed", "superseded"))):
        pend.setdefault(u.asset_id, []).append(u)
    rows = []
    for a in Asset.query.filter_by(tenant_id=tenant.id, managed=True).order_by(Asset.name):
        ups = pend.get(a.id, [])
        crit = sum(1 for u in ups if u.severity in ("critical", "high"))
        seen = last.get(a.id)
        fresh = seen is not None and now - seen <= timedelta(hours=scan_hours * 3)
        rows.append({"asset": a.name, "os": a.os_family or "", "ring": a.ring, "pending": len(ups), "critical_high": crit, "last_scan": seen.strftime("%Y-%m-%d %H:%M") if seen else "",
                     "compliant": fresh and crit == 0, "reason": "" if (fresh and crit == 0) else ("sem descoberta recente" if not fresh else f"{crit} crítico(s)/alto(s) pendente(s)")})
    return rows


def to_csv(rows: list[dict], headers: dict[str, str]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";", lineterminator="\r\n")
    w.writerow(list(headers.values()))
    for r in rows:
        w.writerow([_safe(("sim" if r[k] else "não") if isinstance(r[k], bool) else r[k]) for k in headers])
    return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")


MISSING_HEADERS = {"asset": "Ativo", "os": "SO", "ring": "Anel", "update": "Atualização", "source": "Origem", "severity": "Gravidade", "category": "Categoria",
                   "current": "Versão atual", "new": "Versão nova", "status": "Estado", "days_open": "Dias em aberto", "cves": "CVE"}
COMPLIANCE_HEADERS = {"asset": "Ativo", "os": "SO", "ring": "Anel", "pending": "Pendentes", "critical_high": "Críticos/altos", "last_scan": "Última descoberta",
                      "compliant": "Cumpre", "reason": "Motivo"}


def digest(tenant: Tenant, now: datetime | None = None) -> tuple[str, str]:
    """Assunto e corpo do resumo periódico (texto simples)."""
    rows, comp = missing_patches(tenant, now), compliance(tenant, now)
    ok = sum(1 for c in comp if c["compliant"])
    crit = sum(1 for r in rows if r["severity"] in ("critical", "high"))
    top = {}
    for r in rows:
        if r["severity"] in ("critical", "high"):
            top[r["asset"]] = top.get(r["asset"], 0) + 1
    lines = [f"Organização: {tenant.name}", f"Ativos geridos: {len(comp)} · conformes: {ok} ({(100 * ok // len(comp)) if comp else 100}%)",
             f"Atualizações em falta: {len(rows)} (críticas/altas: {crit})", ""]
    if top:
        lines.append("Ativos com mais críticas/altas:")
        lines += [f"  - {n}: {c}" for n, c in sorted(top.items(), key=lambda x: -x[1])[:10]]
    else:
        lines.append("Nenhuma atualização crítica/alta em falta.")
    return f"[OMXPatch] Resumo de patching — {ok}/{len(comp)} ativos conformes", "\n".join(lines)

"""Fluxo simplificado: «Adicionar equipamento» (assistente único) e «Fluxo» (estado de cada ativo e próximo passo)."""
from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..connectors import store
from ..engine import connectivity, inventory, pipeline
from ..extensions import db
from ..models import AnsibleCredential, utcnow
from ..security import audit, require_tenant, roles_required
from .common import tenant_or_select

bp = Blueprint("flow", __name__)

OS_CHOICES = {"linux": "Linux", "windows": "Windows", "macos": "macOS"}


@bp.route("/flow")
@login_required
def flow_page():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    rows = pipeline.overview(tenant.id)
    summary = {"assets": len(rows), "need_action": sum(1 for r in rows if r["next"]), "agentless": sum(1 for r in rows if r["mode"] == "ansible"),
               "agents": sum(1 for r in rows if r["mode"] == "agent")}
    return render_template("flow/index.html", rows=rows, summary=summary, stages=["Ligação", "Inventário", "Atualizações", "Vulnerabilidades", "Repositório", "Aplicação"])


@bp.route("/onboarding", methods=["GET", "POST"])
@login_required
@roles_required("admin")
def onboarding():
    """Um só passo: dados do equipamento → credencial + ativo + teste de ligação + inventário e atualizações pedidos."""
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    if request.method == "GET":
        creds = AnsibleCredential.query.filter_by(tenant_id=tenant.id, kind="password").all() + AnsibleCredential.query.filter_by(tenant_id=tenant.id, kind="ssh_key").all()
        from ..models import NET_PLATFORMS
        return render_template("flow/onboarding.html", os_choices=OS_CHOICES, creds=creds, form={}, platforms=NET_PLATFORMS)
    f = request.form
    host, name = f.get("host", "").strip(), f.get("name", "").strip() or f.get("host", "").strip()
    os_family = f.get("os_family") if f.get("os_family") in OS_CHOICES else "linux"
    if not host:
        flash("Indique o nome ou o IP do equipamento.", "danger")
        return redirect(url_for("flow.onboarding"))
    if f.get("mode") == "agent":
        return render_template("flow/onboarding_result.html", mode="agent", os_family=os_family, name=name, res=None, asset=None)
    user, password, key = f.get("username", "").strip(), f.get("password", ""), f.get("ssh_key", "")
    cred = None
    if f.get("credential_id", type=int):
        cred = AnsibleCredential.query.filter_by(id=f.get("credential_id", type=int), tenant_id=tenant.id).first()
    if cred is None:
        if not user or not (password or key):
            flash("Indique o utilizador e a palavra-passe (ou a chave SSH), ou escolha uma credencial existente.", "danger")
            return redirect(url_for("flow.onboarding"))
        opts = {"windows_connection": "wmi", "domain": f.get("domain", "").strip()[:120], "ssh_accept_new": True}
        if key and "PRIVATE KEY" in key:
            kind, secret = "ssh_key", {"ssh_key": key, "passphrase": f.get("passphrase", ""), "opts": opts}
        else:
            kind, secret = "password", {"password": password, "opts": opts}
        cred = AnsibleCredential(tenant_id=tenant.id, name=f"{name} ({utcnow():%Y%m%d%H%M%S})"[:120], kind=kind, username=user[:120], secret=store.encrypt_json(secret))
        db.session.add(cred)
        db.session.flush()
        audit("ansible_credential_created", f"{cred.name} ({kind}) — assistente")
    ip = host if all(c.isdigit() or c == "." for c in host) else ""
    data = {"uid": host.lower(), "name": name, "ip": ip, "fqdn": "" if ip else host, "os_family": os_family, "connection": "ansible", "managed": True,
            "credential_id": cred.id, "ansible_user": cred.username or user, "kind": "server", "connect_address": host}
    from ..models import NET_PLATFORMS
    if f.get("platform") in NET_PLATFORMS:                          # firewall/rede: SSH por omissão (recolha de versão e configuração)
        data.update(platform=f["platform"], kind="network")
        data.pop("os_family", None)
    if f.get("port", type=int):
        data["ansible_port"] = f.get("port", type=int)
    asset, _ = inventory.upsert_asset(tenant, data, source="manual")
    asset.connection, asset.credential_id, asset.managed = "ansible", cred.id, True
    db.session.flush()
    res = connectivity.check(asset)
    queued = 0
    if res["ok"]:
        queued = pipeline.schedule(tenant, only_ids=[asset.id], force=True)       # inventário/recolha e atualizações já em fila
    audit("onboarding", f"{asset.name}: ligação {'OK' if res['ok'] else 'falhou'}")
    db.session.commit()
    return render_template("flow/onboarding_result.html", mode="agentless", os_family=os_family, name=name, res=res, asset=asset, queued=queued)


__all__ = ["bp", "current_user"]

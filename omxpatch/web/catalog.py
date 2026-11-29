"""Catálogo de patches de terceiros sincronizado dos fabricantes (Endpoint Central: Supported Patches)."""
from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, url_for
from flask_login import login_required

from ..engine import catalog
from ..extensions import db
from ..models import CatalogProduct
from ..security import audit, require_tenant, roles_required
from .common import tenant_or_select

bp = Blueprint("catalog", __name__)


@bp.route("/catalog")
@login_required
def index():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    return render_template("catalog/index.html", products=CatalogProduct.query.order_by(CatalogProduct.name).all(), affected=catalog.affected(tenant),
                           enabled=bool(current_app.config["CATALOG_ENABLED"]), hours=current_app.config["CATALOG_SYNC_HOURS"])


@bp.route("/catalog/sync", methods=["POST"])
@login_required
@roles_required("admin", "user")
def sync():
    tenant = require_tenant()
    res = catalog.sync_tenant(tenant, force=True)
    audit("catalog_sync", f"{res['ok']} ok, {res['failed']} falhas, {res.get('outdated', 0)} desatualizados")
    db.session.commit()
    flash(f"Sincronizado: {res['ok']} produto(s) lidos dos fabricantes, {res['failed']} falha(s); {res.get('outdated', 0)} ativo(s) com versão desatualizada." +
          ("".join(f" [{k}: {v}]" for k, v in list(res.get("errors", {}).items())[:3])), "success" if not res["failed"] else "warning")
    return redirect(url_for("catalog.index"))


@bp.route("/catalog/<int:pid>/toggle", methods=["POST"])
@login_required
@roles_required("admin")
def toggle(pid: int):
    pr = db.session.get(CatalogProduct, pid)
    if pr is None:
        return redirect(url_for("catalog.index"))
    pr.enabled = not pr.enabled
    audit("catalog_toggle", f"{pr.key} → {'ativo' if pr.enabled else 'desativado'}")
    db.session.commit()
    return redirect(url_for("catalog.index"))

"""Relatórios de patching: CSV e página para imprimir (guardar em PDF pelo navegador)."""
from __future__ import annotations

from flask import Blueprint, Response, abort, current_app, render_template, request
from flask_login import login_required

from ..engine import reports
from ..security import audit, require_tenant
from ..extensions import db
from .common import tenant_or_select

bp = Blueprint("reports", __name__)

KINDS = {"missing": ("Patches em falta por sistema", reports.missing_patches, reports.MISSING_HEADERS),
         "compliance": ("Conformidade por ativo", reports.compliance, reports.COMPLIANCE_HEADERS)}


@bp.route("/reports")
@login_required
def index():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    return render_template("reports/index.html", kinds=KINDS, days=int(current_app.config["REPORT_EMAIL_DAYS"]),
                           stats={k: len(fn(tenant)) for k, (_t, fn, _h) in KINDS.items()})


@bp.route("/reports/<kind>")
@login_required
def show(kind: str):
    if kind not in KINDS:
        abort(404)
    tenant = require_tenant()
    title, fn, headers = KINDS[kind]
    rows = fn(tenant)
    if request.args.get("fmt") == "csv":
        audit("report_export", f"{kind}: {len(rows)} linhas")
        db.session.commit()
        return Response(reports.to_csv(rows, headers), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="omxpatch-{kind}.csv"', "Cache-Control": "no-store"})
    return render_template("reports/show.html", kind=kind, title=title, rows=rows, headers=headers)

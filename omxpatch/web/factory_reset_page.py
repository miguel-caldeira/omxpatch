"""Reposição de fábrica dos dados de ativos (e mitigações) de uma organização: só administradores, com cópia automática e confirmação escrita."""
from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..engine import backup, factory_reset
from ..extensions import db
from ..security import audit, require_tenant, roles_required
from .common import tenant_or_select

bp = Blueprint("freset", __name__)
CONFIRM = "REPOR"


@bp.route("/settings/factory-reset")
@login_required
@roles_required("admin")
def page():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    return render_template("admin/factory_reset.html", t=tenant, pv=factory_reset.preview(tenant), confirm=CONFIRM)


@bp.route("/settings/factory-reset", methods=["POST"])
@login_required
@roles_required("admin")
def run():
    tenant = require_tenant()
    f = request.form
    pv = factory_reset.preview(tenant)
    if f.get("confirm_word", "").strip() != CONFIRM or f.get("tenant_name", "").strip() != tenant.name:
        flash(f"Escreva «{CONFIRM}» e o nome exato da organização («{tenant.name}») para confirmar.", "danger")
        return redirect(url_for("freset.page"))
    if pv["applied_controls"] and not f.get("ack_controls"):
        flash(f"Há {pv['applied_controls']} mitigação(ões) aplicada(s) em equipamentos: marque a confirmação de que NÃO serão revertidas lá (reverta-as antes em Remediação → Controlos).", "danger")
        return redirect(url_for("freset.page"))
    bk = ""
    if not f.get("skip_backup"):
        try:
            res = backup.create(current_app._get_current_object(), label="antes-da-reposicao")
            bk = str(res.get("file") or res.get("path") or "")
        except Exception as exc:  # noqa: BLE001 - sem cópia não se apaga
            flash(f"Não foi possível criar a cópia de segurança ({exc}): nada foi apagado. Corrija ou marque «continuar sem cópia».", "danger")
            return redirect(url_for("freset.page"))
    try:
        out = factory_reset.reset(tenant)
        audit("factory_reset_assets", f"{tenant.name}: {out['total']} registos ({', '.join(f'{k}={v}' for k, v in sorted(out['removed'].items()))}); cópia: {bk or 'não'}"[:480])
        db.session.commit()
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        flash(f"A reposição falhou e foi anulada (nada foi apagado): {exc}", "danger")
        return redirect(url_for("freset.page"))
    flash(f"Reposição concluída: {out['total']} registo(s) apagado(s)." + (f" Cópia de segurança: {bk}." if bk else "") +
          " Os agentes têm de ser inscritos de novo; ativos vindos de conectores (OMXVuln, cloud) podem voltar na próxima sincronização.", "success")
    return redirect(url_for("flow.flow_page"))

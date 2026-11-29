"""Definições de ligação dos agentes: servidor, porta, certificado e comandos de instalação (PowerShell / SSH → porta 4444)."""
from __future__ import annotations

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..engine import agentcfg, settings as st
from ..extensions import db
from ..security import audit, roles_required
from .common import tenant_or_select

bp = Blueprint("agentcfg", __name__)
KEYS = ("AGENT_BASE_URL", "AGENT_SERVER_URLS", "AGENT_SERVER_IP", "AGENT_PORT")


@bp.route("/agents/settings")
@login_required
@roles_required("admin")
def page():
    if (r := tenant_or_select()) is not None:
        return r
    v = agentcfg.view(current_app.config)
    return render_template("admin/agent_settings.html", v=v, cmds=agentcfg.commands(v["urls"][0] if v["urls"] else str(current_app.config["AGENT_BASE_URL"])), keys=KEYS,
                           rows={r["key"]: r for r in st.current(current_app) if r["key"] in KEYS}, probe=None)


@bp.route("/agents/settings/save", methods=["POST"])
@login_required
@roles_required("admin")
def save():
    clean, errors = st.validate({k: request.form.get(f"val_{k}", "") for k in KEYS if f"val_{k}" in request.form})
    errors += st.cross_checks(current_app, clean) if not errors else []
    if errors:
        for e in errors:
            flash(e, "danger")
        return redirect(url_for("agentcfg.page"))
    res = st.apply(current_app, clean)
    audit("agent_connection_changed", ", ".join(f"{k}={v}" for k, v in clean.items())[:480])
    db.session.commit()
    flash(f"{res['changed']} definição(ões) gravada(s)." + (f" Exigem reinício do serviço: {', '.join(res['restart_needed'])}." if res["restart_needed"] else " Os agentes adotam os novos endereços no contacto seguinte."), "success")
    return redirect(url_for("agentcfg.page"))


@bp.route("/agents/settings/test", methods=["POST"])
@login_required
@roles_required("admin")
def test():
    v = agentcfg.view(current_app.config)
    target = request.form.get("url") or (v["urls"][0] if v["urls"] else "")
    pr = agentcfg.probe(target, v["pins"]) if target.startswith(("https://", "http://")) else {"ok": False, "steps": [{"name": "URL", "ok": False, "detail": "URL inválido"}]}
    return render_template("admin/agent_settings.html", v=v, cmds=agentcfg.commands(target or ""), keys=KEYS,
                           rows={r["key"]: r for r in st.current(current_app) if r["key"] in KEYS}, probe=pr)


@bp.route("/agents/settings/cert", methods=["POST"])
@login_required
@roles_required("admin")
def cert():
    action = request.form.get("action", "")
    cfg = current_app.config
    try:
        if action == "prepare":
            info = agentcfg.prepare_next(cfg)
            flash(f"Certificado seguinte preparado (SHA-256 {info['sha256'][:23]}…). Os agentes recebem a impressão digital no próximo contacto; depois promova-o.", "success")
        elif action == "import":
            c, k = request.files.get("cert"), request.files.get("key")
            if not c or not k:
                raise ValueError("Envie o certificado e a chave privada (PEM)")
            info = agentcfg.import_next(cfg, c.read(65536), k.read(65536))
            flash(f"Certificado importado como «seguinte» (SHA-256 {info['sha256'][:23]}…).", "success")
        elif action == "promote":
            if not request.form.get("confirm_ok"):
                raise ValueError("Confirme a caixa «OK»: os agentes têm de ter recebido a nova impressão digital antes")
            if not agentcfg.promote_now(cfg):
                raise ValueError("Não há certificado seguinte para promover (ou o certificado é gerido fora do OMXPatch)")
            flash("Certificado promovido. Reinicie o serviço (Sistema → reiniciar) para o servidor de agentes o usar.", "success")
        else:
            raise ValueError("Ação desconhecida")
        audit("agent_cert_" + action, "")
        db.session.commit()
    except ValueError as exc:
        flash(str(exc), "danger")
    return redirect(url_for("agentcfg.page"))

"""Motor de atualizações: escolher quem executa os updates (Ansible local, Semaphore, AWX ou nativo) e configurar a ligação."""
from __future__ import annotations

import json

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..connectors import store
from ..engine import orchestrator as orch, settings as st
from ..extensions import db
from ..models import Connector
from ..security import audit, require_tenant, roles_required
from .common import tenant_or_select

bp = Blueprint("orch", __name__)
KINDS = {"semaphore": "Semaphore UI", "awx": "AWX / Ansible Automation Platform"}


@bp.route("/orchestrator")
@login_required
@roles_required("admin")
def page():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    rows = {k: store.for_tenant(tenant.id, k) for k in KINDS}
    return render_template("admin/orchestrator.html", kinds=KINDS, rows=rows, opts={k: (c.opts if c else {}) for k, c in rows.items()}, want=current_app.config["UPDATE_ENGINE"],
                           effective=orch.engine_for(tenant.id), engines=orch.ENGINES, repo={k: current_app.config[k] for k in ("ORCH_REPO_URL", "ORCH_REPO_BRANCH", "ORCH_PLAYBOOK_DIR")})


@bp.route("/orchestrator/engine", methods=["POST"])
@login_required
@roles_required("admin")
def engine():
    f = request.form
    raw = {k: f.get(f"val_{k}", "") for k in ("UPDATE_ENGINE", "ORCH_REPO_URL", "ORCH_REPO_BRANCH", "ORCH_PLAYBOOK_DIR") if f"val_{k}" in f}
    clean, errors = st.validate(raw)
    if errors:
        for e in errors:
            flash(e, "danger")
    else:
        res = st.apply(current_app, clean)
        audit("update_engine_changed", ", ".join(f"{k}={v}" for k, v in clean.items())[:480])
        db.session.commit()
        flash(f"{res['changed']} definição(ões) gravada(s); aplicadas de imediato.", "success")
    return redirect(url_for("orch.page"))


@bp.route("/orchestrator/<kind>/save", methods=["POST"])
@login_required
@roles_required("admin")
def save(kind: str):
    if kind not in KINDS:
        return redirect(url_for("orch.page"))
    tenant = require_tenant()
    f = request.form
    url = f.get("base_url", "").strip().rstrip("/")
    if not url.startswith(("https://", "http://")):
        flash("Indique o URL do motor (https://…).", "danger")
        return redirect(url_for("orch.page"))
    c = store.for_tenant(tenant.id, kind) or Connector(tenant_id=tenant.id, kind=kind)
    c.base_url, c.verify_tls, c.enabled = url[:500], bool(f.get("verify_tls")), bool(f.get("enabled"))
    o = {"project": f.get("project", "").strip()[:120], "repo_url": f.get("repo_url", "").strip()[:300], "repo_branch": f.get("repo_branch", "").strip()[:100],
         "playbook_dir": f.get("playbook_dir", "").strip()[:100], "skip_galaxy_install": bool(f.get("skip_galaxy_install"))}
    if kind == "semaphore":
        o["repo_key_id"] = f.get("repo_key_id", type=int) or 0
    else:
        o["organization"] = f.get("organization", "").strip()[:120] or "Default"
        o["scm_credential_id"] = f.get("scm_credential_id", type=int) or 0
    c.options = json.dumps({k: v for k, v in o.items() if v not in ("", 0, None)})
    if f.get("token"):
        store.set_secrets(c, {"token": f["token"].strip()})
    db.session.add(c)
    audit("update_engine_configured", f"{kind} {url}")
    db.session.commit()
    flash(f"{KINDS[kind]} guardado. Use «Testar ligação» para confirmar.", "success")
    return redirect(url_for("orch.page"))


@bp.route("/orchestrator/<kind>/test", methods=["POST"])
@login_required
@roles_required("admin")
def test(kind: str):
    if kind in KINDS:
        tenant = require_tenant()
        ok, msg = orch.test_connection(tenant.id, kind)
        c = store.for_tenant(tenant.id, kind)
        if c is not None:
            c.last_ok, c.last_detail = ok, msg[:900]
            db.session.commit()
        flash(msg, "success" if ok else "danger")
    return redirect(url_for("orch.page"))

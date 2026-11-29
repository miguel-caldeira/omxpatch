"""Políticas de patching automático (aprovação + teste + instalação nas janelas), ao estilo do Endpoint Central."""
from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..engine import apd
from ..extensions import db
from ..models import Campaign, PatchPolicy
from ..security import audit, get_scoped_or_404, require_tenant, roles_required
from .common import tenant_or_select

bp = Blueprint("apd", __name__)


@bp.route("/apd")
@login_required
def policies():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    pols = PatchPolicy.query.filter_by(tenant_id=tenant.id).order_by(PatchPolicy.id).all()
    counts = {p.id: Campaign.query.filter_by(tenant_id=tenant.id, origin="apd", run_id=p.id).count() for p in pols}
    return render_template("apd/index.html", pols=pols, counts=counts, severities=apd.SEVERITIES)


@bp.route("/apd/<int:pid>")
@login_required
def detail(pid: int):
    tenant = require_tenant()
    pol = get_scoped_or_404(PatchPolicy, pid)
    return render_template("apd/detail.html", pol=pol, rows=apd.preview(tenant, pol)[:80],
                           camps=Campaign.query.filter_by(tenant_id=tenant.id, origin="apd", run_id=pol.id).order_by(Campaign.id.desc()).limit(30).all())


def _fill(pol: PatchPolicy, f) -> bool:
    name = f.get("name", "").strip()[:200]
    if not name:
        return False
    pol.name = name
    pol.os_family = f.get("os_family", "") if f.get("os_family", "") in ("", "windows", "linux", "macos") else ""
    pol.severities = ",".join(s for s in apd.SEVERITIES if f.get(f"sev_{s}"))
    pol.vendor_like = f.get("vendor_like", "").strip()[:200]
    pol.tags = f.get("tags", "").strip()[:200]
    pol.min_age_days = max(0, min(90, int(f.get("min_age_days") or 0)))
    pol.test_group = bool(f.get("test_group"))
    pol.auto_promote = bool(f.get("auto_promote"))
    pol.reboot_policy = f.get("reboot_policy") if f.get("reboot_policy") in ("none", "if_needed", "force") else "if_needed"
    pol.respect_windows = bool(f.get("respect_windows"))
    pol.require_preflight = bool(f.get("require_preflight"))
    pol.deadline_days = max(0, min(90, int(f.get("deadline_days") or 0)))
    pol.bandwidth_kbps = max(0, int(f.get("bandwidth_kbps") or 0))
    return True


@bp.route("/apd/save", methods=["POST"])
@login_required
@roles_required("admin", "user")
def save():
    tenant = require_tenant()
    pid = request.form.get("id", type=int)
    pol = get_scoped_or_404(PatchPolicy, pid) if pid else PatchPolicy(tenant_id=tenant.id)
    try:
        ok = _fill(pol, request.form)
    except ValueError:
        ok = False
    if not ok:
        flash("Indique o nome e valores numéricos válidos.", "danger")
        return redirect(url_for("apd.policies"))
    pol.enabled = bool(request.form.get("enabled", "1") == "1" or pid is None)
    db.session.add(pol)
    audit("apd_saved", pol.name)
    db.session.commit()
    flash("Política guardada.", "success")
    return redirect(url_for("apd.detail", pid=pol.id))


@bp.route("/apd/<int:pid>/toggle", methods=["POST"])
@login_required
@roles_required("admin", "user")
def toggle(pid: int):
    pol = get_scoped_or_404(PatchPolicy, pid)
    pol.enabled = not pol.enabled
    audit("apd_toggled", f"{pol.name} → {'ativa' if pol.enabled else 'pausada'}")
    db.session.commit()
    return redirect(url_for("apd.policies"))


@bp.route("/apd/<int:pid>/run", methods=["POST"])
@login_required
@roles_required("admin", "user")
def run_now(pid: int):
    tenant = require_tenant()
    pol = get_scoped_or_404(PatchPolicy, pid)
    r = apd.run_policy(tenant, pol)
    audit("apd_run", f"{pol.name}: {r['campaigns']} campanha(s)")
    db.session.commit()
    flash(pol.last_result or "Sem patches em âmbito.", "success" if r["campaigns"] else "info")
    return redirect(url_for("apd.detail", pid=pol.id))


@bp.route("/apd/<int:pid>/delete", methods=["POST"])
@login_required
@roles_required("admin", "user")
def delete(pid: int):
    pol = get_scoped_or_404(PatchPolicy, pid)
    audit("apd_deleted", pol.name)
    db.session.delete(pol)
    db.session.commit()
    return redirect(url_for("apd.policies"))




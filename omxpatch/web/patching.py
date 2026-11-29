"""Repositório de patches (Módulos 5–6), campanhas e anéis (Módulo 7), janelas de manutenção."""
from __future__ import annotations

import json

from flask import Blueprint, abort, flash, redirect, render_template, request, send_file, url_for
from flask_login import login_required

from ..engine import deploy, patches, preflight, rings, sources
from ..extensions import db
from ..models import (RINGS, Asset, Campaign, CveIntel, Exposure, MaintenanceWindow, Patch, Preflight, Task,
                      utcnow)
from ..security import audit, get_scoped_or_404, require_tenant, roles_required, scoped
from .common import parse_date, tenant_or_select

bp = Blueprint("patching", __name__)


@bp.route("/patches")
@login_required
def patches_list():
    if (r := tenant_or_select()) is not None:
        return r
    q = scoped(Patch)
    a = request.args
    if a.get("status"):
        q = q.filter(Patch.status == a["status"])
    if a.get("os_family"):
        q = q.filter(Patch.os_family == a["os_family"])
    if a.get("q"):
        like = f"%{a['q'].strip()}%"
        q = q.filter(db.or_(Patch.patch_uid.ilike(like), Patch.title.ilike(like), Patch.product.ilike(like), Patch.cves.ilike(like)))
    pag = q.order_by(Patch.created_at.desc()).paginate(page=a.get("page", 1, type=int), per_page=50, error_out=False)
    levels = {p.id: patches.intelligence(p)["level"] for p in pag.items}
    return render_template("patches/list.html", pag=pag, levels=levels)


@bp.route("/patches/new", methods=["GET", "POST"])
@login_required
@roles_required("admin", "user")
def patch_new():
    tenant = require_tenant()
    if request.method == "POST":
        f = request.form
        uid = f.get("patch_uid", "").strip()
        if not uid:
            flash("Indique o identificador do patch (ex.: KB5031234).", "danger")
            return render_template("patches/form.html", form=f), 400
        if Patch.query.filter_by(tenant_id=tenant.id, patch_uid=uid[:190]).first():
            flash("Já existe um patch com esse identificador.", "danger")
            return render_template("patches/form.html", form=f), 409
        cves = sorted({c.strip().upper() for c in f.get("cves", "").replace(";", ",").split(",") if c.strip()})
        p = Patch(tenant_id=tenant.id, patch_uid=uid[:190], title=f.get("title", "")[:500], vendor=f.get("vendor", "")[:200],
                  product=f.get("product", "")[:255], os_family=f.get("os_family", ""), installer=f.get("installer", "wua"),
                  package_name=f.get("package_name", "")[:255], version_fixed=f.get("version_fixed", "")[:120],
                  silent_args=f.get("silent_args", "")[:500], download_url=f.get("download_url", "")[:1000],
                  sha256=f.get("sha256", "").strip().lower()[:64], cves=json.dumps(cves), severity=f.get("severity", "medium"),
                  reboot_required=bool(f.get("reboot_required")), source="manual", bulletin_url=f.get("bulletin_url", "")[:1000],
                  impact=f.get("impact", "low"), released_at=parse_date(f.get("released_at", "")))
        db.session.add(p)
        audit("patch_created", uid)
        db.session.commit()
        return redirect(url_for("patching.patch_detail", patch_id=p.id))
    return render_template("patches/form.html", form={})


@bp.route("/patches/<int:patch_id>")
@login_required
def patch_detail(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    affected = (Exposure.query.filter_by(tenant_id=p.tenant_id, patch_id=p.id)
                .filter(Exposure.status.in_(("open", "mitigated", "patching", "remediated"))).count())
    camps = Campaign.query.filter_by(tenant_id=p.tenant_id, patch_id=p.id).order_by(Campaign.id.desc()).all()
    pfs = (Preflight.query.filter_by(tenant_id=p.tenant_id, patch_id=p.id).order_by(Preflight.id.desc()).limit(30).all())
    return render_template("patches/detail.html", p=p, intel=patches.intelligence(p), affected=affected, camps=camps, preflights=pfs)


@bp.route("/patches/identify", methods=["POST"])
@login_required
@roles_required("admin", "user")
def patches_identify():
    tenant = require_tenant()
    n = 0
    cve_ids = {e.cve_id for e in Exposure.query.filter_by(tenant_id=tenant.id).filter(Exposure.status.in_(("open", "mitigated", "patching")))}
    for cve in CveIntel.query.filter(CveIntel.cve_id.in_(cve_ids or {"-"})):
        n += len(patches.identify_for_cve(tenant.id, cve))
    for e in Exposure.query.filter_by(tenant_id=tenant.id).filter(Exposure.status.in_(("open", "mitigated"))):
        patches.link_exposure(e, CveIntel.query.filter_by(cve_id=e.cve_id).first())
    audit("patches_identified", str(n))
    db.session.commit()
    flash(f"Identificação concluída: {n} patch(es) no repositório.", "success")
    return redirect(url_for("patching.patches_list"))


@bp.route("/patches/<int:patch_id>/status", methods=["POST"])
@login_required
@roles_required("admin")
def patch_status(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    new = request.form.get("status")
    if new == "approved" and p.installer in ("msi", "exe", "pkg") and not p.local_file:
        flash("Este tipo de instalador exige o ficheiro no repositório (carregue-o ou descarregue-o) antes da aprovação.", "danger")
    elif new in ("approved", "rejected", "identified", "superseded"):
        p.status = new
        audit("patch_status", f"{p.patch_uid} → {new}")
        db.session.commit()
    return redirect(url_for("patching.patch_detail", patch_id=p.id))


@bp.route("/patches/<int:patch_id>/upload", methods=["POST"])
@login_required
@roles_required("admin", "user")
def patch_upload(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    f = request.files.get("file")
    if not f:
        abort(400, description="Envie o ficheiro do instalador")
    try:
        patches.store_file(p, require_tenant(), f.read(), f.filename or p.patch_uid)
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("patching.patch_detail", patch_id=p.id))
    audit("patch_uploaded", f"{p.patch_uid} sha256={p.sha256[:16]}")
    db.session.commit()
    flash("Ficheiro guardado no repositório.", "success")
    return redirect(url_for("patching.patch_detail", patch_id=p.id))


@bp.route("/patches/<int:patch_id>/download", methods=["POST"])
@login_required
@roles_required("admin", "user")
def patch_download(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    try:
        patches.download(p, require_tenant())
        audit("patch_downloaded", p.patch_uid)
        db.session.commit()
        flash("Instalador descarregado e verificado (SHA-256).", "success")
    except Exception as exc:  # noqa: BLE001
        flash(f"Transferência falhou: {exc}", "danger")
    return redirect(url_for("patching.patch_detail", patch_id=p.id))


@bp.route("/patches/<int:patch_id>/file")
@login_required
def patch_file(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    path = patches.local_path(p, require_tenant())
    if path is None:
        abort(404)
    return send_file(path, as_attachment=True, download_name=path.name)


@bp.route("/patches/<int:patch_id>/community", methods=["POST"])
@login_required
@roles_required("admin")
def patch_community(patch_id: int):
    p = get_scoped_or_404(Patch, patch_id)
    f = request.form
    try:
        p.community_success_rate = float(f["success_rate"]) if f.get("success_rate") else None
        p.community_reports = int(f.get("reports") or 0)
        p.reported_problems = int(f.get("problems") or 0)
    except ValueError:
        flash("Valores numéricos inválidos.", "danger")
        return redirect(url_for("patching.patch_detail", patch_id=p.id))
    p.impact = f.get("impact") if f.get("impact") in ("low", "medium", "high") else p.impact
    issues = [{"title": line.split("|")[0].strip(), "severity": (line.split("|") + ["medium"])[1].strip().lower()}
              for line in f.get("issues", "").splitlines() if line.strip()]
    p.vendor_known_issues = json.dumps(issues)
    audit("patch_intel_updated", p.patch_uid)
    db.session.commit()
    return redirect(url_for("patching.patch_detail", patch_id=p.id))


# --------------------------------------------------------------------------- campanhas


@bp.route("/campaigns")
@login_required
def campaigns():
    if (r := tenant_or_select()) is not None:
        return r
    rows = scoped(Campaign).order_by(Campaign.id.desc()).limit(200).all()
    return render_template("campaigns/list.html", rows=rows, summaries={c.id: deploy.campaign_summary(c) for c in rows})


@bp.route("/campaigns/new", methods=["GET", "POST"])
@login_required
@roles_required("admin", "user")
def campaign_new():
    tenant = require_tenant()
    patch = get_scoped_or_404(Patch, request.values.get("patch_id", type=int) or 0)
    if request.method == "POST":
        f = request.form
        scope: dict = {}
        if f.get("cve_id"):
            scope["cve_id"] = f["cve_id"].strip().upper()
        if f.get("tags"):
            scope["tags"] = [t.strip() for t in f["tags"].split(",") if t.strip()]
        if f.get("os_family"):
            scope["os_family"] = f["os_family"]
        if f.get("asset_ids"):
            scope["asset_ids"] = [int(i) for i in f["asset_ids"].replace(" ", "").split(",") if i.isdigit()]
        try:
            c = deploy.create_campaign(
                tenant, patch, f.get("name") or f"{patch.patch_uid}", scope, _user(),
                use_rings=bool(f.get("use_rings")), start_at=parse_date(f.get("start_at", "")), use_wol=bool(f.get("use_wol")),
                bandwidth_kbps=int(f.get("bandwidth_kbps") or 0), reboot_policy=f.get("reboot_policy", "if_needed"),
                emergency=bool(f.get("emergency")), force=bool(f.get("force")), auto_promote=bool(f.get("auto_promote")),
                respect_windows=bool(f.get("respect_windows")), require_preflight=bool(f.get("require_preflight")),
                deadline_at=parse_date(f.get("deadline_at", "")),
                pre_script=f.get("pre_script", "") if _user().has_role("admin") else "", post_script=f.get("post_script", "") if _user().has_role("admin") else "")
        except deploy.PatchBlocked as exc:
            flash(str(exc), "danger")
            return render_template("campaigns/form.html", patch=patch, form=f, intel=patches.intelligence(patch)), 400
        audit("campaign_created", f"#{c.id} {patch.patch_uid}" + (" com scripts antes/depois" if c.pre_script or c.post_script else ""))
        db.session.commit()
        return redirect(url_for("patching.campaign_detail", campaign_id=c.id))
    form = {"use_rings": "1", "auto_promote": "1", "respect_windows": "1", "require_preflight": "1", "reboot_policy": "if_needed",
            "cve_id": (patch.cve_list or [""])[0]}
    return render_template("campaigns/form.html", patch=patch, form=form, intel=patches.intelligence(patch))


def _user():
    from flask_login import current_user
    return current_user._get_current_object()


@bp.route("/campaigns/<int:campaign_id>")
@login_required
def campaign_detail(campaign_id: int):
    c = get_scoped_or_404(Campaign, campaign_id)
    tenant = require_tenant()
    tasks = Task.query.filter_by(campaign_id=c.id, type="patch").order_by(Task.ring, Task.id).all()
    ring_info = []
    for r in sorted({t.ring for t in tasks} | {int(k) for k in c.rings_state}):
        ring_info.append({"ring": r, "state": c.rings_state.get(str(r), {}), "metrics": rings.metrics(c, r), "policy": rings.policy(tenant, r)})
    return render_template("campaigns/detail.html", c=c, tasks=tasks, ring_info=ring_info, summary=deploy.campaign_summary(c),
                           intel=patches.intelligence(c.patch), pf=preflight.summary(c.id))


@bp.route("/campaigns/<int:campaign_id>/<action>", methods=["POST"])
@login_required
@roles_required("admin", "user")
def campaign_action(campaign_id: int, action: str):
    c = get_scoped_or_404(Campaign, campaign_id)
    tenant = require_tenant()
    if action == "start" and c.status in ("draft", "scheduled"):
        c.status, c.start_at = "scheduled", utcnow()
        deploy.advance(c, tenant)
    elif action == "pause" and c.status in ("running", "scheduled"):
        c.status = "paused"
    elif action == "resume" and c.status == "paused":
        deploy.resume(c, tenant)
    elif action == "promote" and c.status == "paused":
        if not request.form.get("confirm"):
            flash("Confirme a promoção manual (decisão registada).", "danger")
            return redirect(url_for("patching.campaign_detail", campaign_id=c.id))
        deploy.resume(c, tenant, override=True)
    elif action == "cancel" and c.status not in ("completed", "cancelled"):
        deploy.cancel(c)
    else:
        abort(400)
    audit(f"campaign_{action}", f"#{c.id} {c.name}")
    db.session.commit()
    return redirect(url_for("patching.campaign_detail", campaign_id=c.id))


@bp.route("/tasks/<int:task_id>")
@login_required
def task_detail(task_id: int):
    from ..engine import rollback
    t = get_scoped_or_404(Task, task_id)
    can, why = rollback.eligible(t)
    return render_template("campaigns/task.html", t=t, can_rollback=can, rollback_why=why)


@bp.route("/tasks/<int:task_id>/rollback", methods=["POST"])
@login_required
@roles_required("admin", "user")
def task_rollback(task_id: int):
    """Reverte um patch aplicado: volta à versão anterior (Linux) ou desinstala o KB (Windows). Exige confirmação."""
    from ..engine import rollback
    origin = get_scoped_or_404(Task, task_id)
    if not request.form.get("confirm_ok"):
        flash("Confirme a caixa «OK» para reverter o patch.", "danger")
        return redirect(url_for("patching.task_detail", task_id=origin.id))
    try:
        t = rollback.start(require_tenant(), origin, _user())
    except ValueError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("patching.task_detail", task_id=origin.id))
    audit("patch_rollback", f"tarefa {origin.id} → reversão {t.id} em {origin.asset.name}")
    db.session.commit()
    flash(f"Reversão pedida (tarefa {t.id}). O resultado aparece nesta página e em Tarefas.", "success")
    return redirect(url_for("patching.task_detail", task_id=t.id))


@bp.route("/tasks/<int:task_id>/retry", methods=["POST"])
@login_required
@roles_required("admin", "user")
def task_retry(task_id: int):
    t = get_scoped_or_404(Task, task_id)
    if t.status in ("failed", "cancelled", "rolled_back", "skipped"):
        t.status, t.attempts, t.finished_at = "pending", 0, None
        db.session.commit()
    return redirect(request.referrer or url_for("patching.campaign_detail", campaign_id=t.campaign_id or 0))


# --------------------------------------------------------------------------- janelas de manutenção e anéis


@bp.route("/windows", methods=["GET", "POST"])
@login_required
@roles_required("admin", "user", "auditor")
def windows():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    if request.method == "POST":
        if not _user().can_manage:
            abort(403)
        f = request.form
        days = ",".join(d for d in f.getlist("weekdays") if d.isdigit())
        w = MaintenanceWindow(tenant_id=tenant.id, name=f.get("name", "Janela")[:120], weekdays=days or "0,1,2,3,4,5,6",
                              start_time=f.get("start_time", "22:00")[:5], duration_minutes=int(f.get("duration") or 240),
                              timezone=f.get("timezone", "")[:64], rings=",".join(r for r in f.getlist("rings") if r.isdigit()),
                              group=f.get("group", "")[:120], allow_emergency=bool(f.get("allow_emergency")))
        db.session.add(w)
        audit("window_created", w.name)
        db.session.commit()
        return redirect(url_for("patching.windows"))
    from ..models import BlackoutPeriod
    return render_template("patching/windows.html", rows=scoped(MaintenanceWindow).order_by(MaintenanceWindow.name).all(),
                           blackouts=scoped(BlackoutPeriod).order_by(BlackoutPeriod.start_date.desc()).all(), tenant=tenant)


@bp.route("/windows/blackout", methods=["POST"])
@login_required
@roles_required("admin")
def blackout_create():
    from ..models import BlackoutPeriod
    tenant = require_tenant()
    f = request.form
    if f.get("act") == "notice":
        tenant.reboot_notice_min = max(1, min(f.get("reboot_notice_min", type=int) or 2, 1440))
        audit("reboot_notice", f"{tenant.reboot_notice_min} min")
        db.session.commit()
        flash("Aviso prévio de reinício guardado.", "success")
        return redirect(url_for("patching.windows"))
    if f.get("act") in ("delete", "toggle"):
        b = get_scoped_or_404(BlackoutPeriod, f.get("id", type=int) or 0)
        if f["act"] == "delete":
            db.session.delete(b)
        else:
            b.enabled = not b.enabled
        audit("blackout_" + f["act"], b.name)
        db.session.commit()
        return redirect(url_for("patching.windows"))
    a, b_ = parse_date(f.get("start_date", "")), parse_date(f.get("end_date", ""))
    if not (a and b_) or b_ < a:
        flash("Datas inválidas (a data final não pode ser anterior à inicial).", "danger")
        return redirect(url_for("patching.windows"))
    b = BlackoutPeriod(tenant_id=tenant.id, name=(f.get("name") or "Congelação")[:120], start_date=a.date(), end_date=b_.date(), timezone=f.get("timezone", "")[:64],
                       rings=",".join(r for r in f.getlist("rings") if r.isdigit()), group=f.get("group", "")[:120], allow_emergency=bool(f.get("allow_emergency")))
    db.session.add(b)
    audit("blackout_created", f"{b.name} {b.start_date}–{b.end_date}")
    db.session.commit()
    flash("Período de congelação criado: nenhum patch é libertado nessas datas.", "success")
    return redirect(url_for("patching.windows"))


@bp.route("/windows/<int:window_id>/delete", methods=["POST"])
@login_required
@roles_required("admin")
def window_delete(window_id: int):
    w = get_scoped_or_404(MaintenanceWindow, window_id)
    db.session.delete(w)
    audit("window_deleted", w.name)
    db.session.commit()
    return redirect(url_for("patching.windows"))


@bp.route("/rings", methods=["GET", "POST"])
@login_required
def rings_page():
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    pols = rings.ensure_policies(tenant)
    if request.method == "POST":
        if not _user().can_manage:
            abort(403)
        f = request.form
        for p in pols:
            try:
                p.min_success = float(f.get(f"min_success_{p.ring}", p.min_success))
                p.max_crash = float(f.get(f"max_crash_{p.ring}", p.max_crash))
                p.min_ux = float(f.get(f"min_ux_{p.ring}", p.min_ux))
                p.min_devices = int(f.get(f"min_devices_{p.ring}", p.min_devices))
                p.soak_hours = int(f.get(f"soak_hours_{p.ring}", p.soak_hours))
            except ValueError:
                flash("Valores inválidos.", "danger")
                return redirect(url_for("patching.rings_page"))
            p.auto_promote = bool(f.get(f"auto_{p.ring}"))
        audit("ring_policies_updated", "")
        db.session.commit()
        flash("Critérios de promoção guardados.", "success")
        return redirect(url_for("patching.rings_page"))
    counts = {r: scoped(Asset).filter(Asset.ring == r).count() for r in RINGS}
    return render_template("patching/rings.html", pols=pols, counts=counts)


@bp.route("/rings/assign", methods=["POST"])
@login_required
@roles_required("admin")
def rings_assign():
    n = rings.assign_rings(require_tenant(), only_default=not request.form.get("all"))
    audit("rings_assigned", str(n))
    db.session.commit()
    flash(f"{n} ativos atribuídos a anéis (por etiqueta, departamento e tipo).", "success")
    return redirect(url_for("patching.rings_page"))


@bp.route("/assets/<int:asset_id>/ring", methods=["POST"])
@login_required
@roles_required("admin", "user")
def asset_ring(asset_id: int):
    a = get_scoped_or_404(Asset, asset_id)
    ring = request.form.get("ring", type=int)
    if ring in RINGS:
        a.ring = ring
        audit("asset_ring", f"{a.name} → {ring}")
        db.session.commit()
    return redirect(url_for("main.asset_detail", asset_id=a.id))


# --------------------------------------------------------------------------- simulação prévia e origens de atualização


@bp.route("/patches/<int:patch_id>/simulate", methods=["POST"])
@login_required
@roles_required("admin", "user")
def patch_simulate(patch_id: int):
    """Simula a instalação (sem instalar) nos ativos do âmbito: por CVE, etiquetas, SO ou IDs de ativos."""
    p = get_scoped_or_404(Patch, patch_id)
    tenant = require_tenant()
    f = request.form
    scope: dict = {}
    if f.get("cve_id"):
        scope["cve_id"] = f["cve_id"].strip().upper()
    if f.get("asset_ids"):
        scope["asset_ids"] = [int(i) for i in f["asset_ids"].replace(" ", "").split(",") if i.isdigit()]
    if f.get("tags"):
        scope["tags"] = [t.strip() for t in f["tags"].split(",") if t.strip()]
    if not scope and p.cve_list:
        scope["cve_id"] = p.cve_list[0]
    rows = preflight.simulate_scope(tenant, p, scope, _user())
    if not rows:
        flash("Nenhum ativo em âmbito para simular.", "warning")
    else:
        audit("preflight_started", f"{p.patch_uid}: {len(rows)} ativo(s)")
        flash(f"Simulação prévia pedida para {len(rows)} ativo(s): o agente responde no próximo contacto.", "info")
    db.session.commit()
    return redirect(url_for("patching.patch_detail", patch_id=p.id) + "#simulacao")


@bp.route("/preflights")
@login_required
def preflights():
    if (r := tenant_or_select()) is not None:
        return r
    q = scoped(Preflight)
    if request.args.get("outcome"):
        q = q.filter(Preflight.outcome == request.args["outcome"])
    pag = q.order_by(Preflight.id.desc()).paginate(page=request.args.get("page", 1, type=int), per_page=50, error_out=False)
    return render_template("preflights/list.html", pag=pag)


@bp.route("/preflights/<int:pf_id>")
@login_required
def preflight_detail(pf_id: int):
    return render_template("preflights/detail.html", pf=get_scoped_or_404(Preflight, pf_id))


@bp.route("/preflights/<int:pf_id>/rerun", methods=["POST"])
@login_required
@roles_required("admin", "user")
def preflight_rerun(pf_id: int):
    old = get_scoped_or_404(Preflight, pf_id)
    new = preflight.start(require_tenant(), old.patch, old.asset, _user())
    audit("preflight_rerun", f"{old.patch.patch_uid} em {old.asset.name}")
    db.session.commit()
    return redirect(url_for("patching.preflight_detail", pf_id=new.id))


@bp.route("/sources")
@login_required
def update_sources():
    if (r := tenant_or_select()) is not None:
        return r
    assets = scoped(Asset).filter(Asset.os_family == "windows").order_by(Asset.name).all()
    return render_template("sources/index.html", matrix=sources.matrix(assets), catalog=sources.APP_CATALOG, assets=assets,
                           caps={a.id: sources.capabilities_of(a) for a in assets})


# --------------------------------------------------------------------------- I1 — avisos de problemas conhecidos e telemetria partilhada


@bp.route("/patches/advisories", methods=["GET", "POST"])
@login_required
def advisories():
    from flask_login import current_user

    from ..engine import fleet
    from ..models import PatchAdvisory
    if (r := tenant_or_select()) is not None:
        return r
    tenant = require_tenant()
    if request.method == "POST":
        if not current_user.can_manage:
            abort(403)
        f = request.form
        act = f.get("act")
        if act == "share":
            tenant.share_telemetry = bool(f.get("share"))
            audit("telemetry_sharing", "ativada" if tenant.share_telemetry else "desativada")
            flash("Partilha de telemetria " + ("ativada." if tenant.share_telemetry else "desativada."), "success")
        elif act == "add":
            uid, title = f.get("patch_uid", "").strip()[:190], f.get("title", "").strip()[:300]
            sev = f.get("severity") if f.get("severity") in fleet.SEVERITIES else "medium"
            if not uid or not title:
                flash("Indique o patch e o problema conhecido.", "danger")
            else:
                glob = bool(f.get("global")) and current_user.is_superadmin
                db.session.add(PatchAdvisory(tenant_id=None if glob else tenant.id, patch_uid=uid, title=title, severity=sev, url=f.get("url", "").strip()[:500],
                                             source=f.get("source") if f.get("source") in ("manual", "vendor", "community") else "manual", created_by=current_user.email))
                audit("patch_advisory", f"{uid}: {title} ({sev}){' [global]' if glob else ''}")
                flash("Aviso registado: o Patch Intelligence passa a considerá-lo.", "success")
        elif act in ("toggle", "delete"):
            a = db.session.get(PatchAdvisory, f.get("id", type=int) or 0)
            if a is None or (a.tenant_id != tenant.id and not (a.tenant_id is None and current_user.is_superadmin)):
                abort(404)
            if act == "delete":
                db.session.delete(a)
            else:
                a.active = not a.active
            audit("patch_advisory", f"{act} #{a.id}")
        db.session.commit()
        return redirect(url_for("patching.advisories"))
    rows = PatchAdvisory.query.filter(db.or_(PatchAdvisory.tenant_id == tenant.id, PatchAdvisory.tenant_id.is_(None))).order_by(PatchAdvisory.id.desc()).limit(300).all()
    return render_template("patches/advisories.html", rows=rows, tenant=tenant, min_tenants=fleet.MIN_TENANTS, min_reports=fleet.MIN_REPORTS, severities=fleet.SEVERITIES)

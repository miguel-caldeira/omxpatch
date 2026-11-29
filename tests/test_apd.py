"""Políticas de patching automático (estilo Endpoint Central): filtros, aprovação, campanha com grupo de teste, idempotência, UI."""
from __future__ import annotations

import json
from datetime import timedelta

from omxpatch.engine import apd
from omxpatch.extensions import db
from omxpatch.models import Campaign, Patch, PatchPolicy, utcnow
from tests.test_native_inventory import _asset


def _patch(tenant, uid, sev="high", os_family="linux", **kw):
    p = Patch(tenant_id=tenant.id, patch_uid=uid, title=uid, vendor=kw.pop("vendor", "Acme"), os_family=os_family, installer="apt", package_name=uid,
              severity=sev, status="identified", **kw)
    db.session.add(p)
    db.session.flush()
    return p


def test_filters_and_reasons(app, tenant):
    with app.app_context():
        pol = PatchPolicy(tenant_id=tenant.id, name="p", os_family="linux", severities="critical,high", vendor_like="acme", min_age_days=3)
        now = utcnow()
        assert apd.matches(pol, _patch(tenant, "a", released_at=now - timedelta(days=5)), now) == ""
        assert "gravidade" in apd.matches(pol, _patch(tenant, "b", sev="low"), now)
        assert "sistema" in apd.matches(pol, _patch(tenant, "c", os_family="windows"), now)
        assert "filtro" in apd.matches(pol, _patch(tenant, "d", vendor="Other"), now)
        assert "dia(s)" in apd.matches(pol, _patch(tenant, "e", released_at=now - timedelta(days=1)), now)


def test_policy_approves_creates_test_ring_campaign_once(app, tenant):
    with app.app_context():
        a = _asset(tenant, "srv1", ip="10.5.0.1")
        a.os_family, a.managed = "linux", True
        p = _patch(tenant, "openssl", sev="critical")
        _patch(tenant, "lowpkg", sev="low")
        pol = PatchPolicy(tenant_id=tenant.id, name="Crítico Linux", os_family="linux", severities="critical", reboot_policy="none", deadline_days=7, auto_promote=False)
        db.session.add(pol)
        db.session.flush()
        r = apd.run_policy(tenant, pol)
        assert r["matched"] == 1 and r["approved"] == 1 and r["campaigns"] == 1, r
        assert db.session.get(Patch, p.id).status == "approved"
        c = Campaign.query.filter_by(origin="apd", run_id=pol.id).one()
        assert c.use_rings and not c.auto_promote and c.reboot_policy == "none" and c.deadline_at is not None and c.require_preflight and c.respect_windows
        assert "1 campanha" in pol.last_result
        assert apd.run_policy(tenant, pol)["campaigns"] == 0                       # idempotente: nada de campanhas duplicadas
        assert apd.tick(tenant)["policies"] == 1
        pol.enabled = False
        assert apd.tick(tenant)["policies"] == 0


def test_policy_ui(app, tenant, alpha_admin):
    with app.app_context():
        _patch(tenant, "kernel", sev="high")
    page = alpha_admin.get("/apd")
    assert page.status_code == 200 and b"Nova pol" in page.data
    resp = alpha_admin.post("/apd/save", data={"name": "Windows e Linux", "sev_critical": "on", "sev_high": "on", "test_group": "on", "respect_windows": "on", "min_age_days": "2", "deadline_days": "7"}, follow_redirects=True)
    assert resp.status_code == 200 and "Windows e Linux" in resp.get_data(as_text=True) and "Pré-visualização" in resp.get_data(as_text=True)
    with app.app_context():
        pol = PatchPolicy.query.filter_by(name="Windows e Linux").one()
        assert pol.severity_list == ["critical", "high"] and pol.min_age_days == 2 and pol.enabled
        pid = pol.id
    assert alpha_admin.post(f"/apd/{pid}/toggle").status_code == 302
    assert alpha_admin.post(f"/apd/{pid}/run", follow_redirects=True).status_code == 200
    bad = alpha_admin.post("/apd/save", data={"name": ""}, follow_redirects=True)
    assert "Indique o nome" in bad.get_data(as_text=True)
    assert alpha_admin.post(f"/apd/{pid}/delete").status_code == 302

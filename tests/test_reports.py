"""Relatórios de patching: linhas, conformidade, CSV seguro (BOM, fórmulas), páginas e resumo por e-mail."""
from __future__ import annotations

from datetime import timedelta

from omxpatch.engine import reports
from omxpatch.extensions import db
from omxpatch.models import AvailableUpdate, UpdateScan, utcnow
from tests.test_native_inventory import _asset


def _seed(tenant):
    ok, bad, stale = _asset(tenant, "srv-ok", os_family="linux", ip="10.8.0.1"), _asset(tenant, "=cmd|calc", os_family="windows", ip="10.8.0.2"), _asset(tenant, "srv-stale", os_family="linux", ip="10.8.0.3")
    for a in (ok, bad, stale):
        a.managed = True
    db.session.flush()
    now = utcnow()
    for a in (ok, bad):
        db.session.add(UpdateScan(tenant_id=tenant.id, asset_id=a.id, scan_id=f"s{a.id}", received_at=now, total=1))
    db.session.add(UpdateScan(tenant_id=tenant.id, asset_id=stale.id, scan_id="old", received_at=now - timedelta(days=30), total=0))
    db.session.add(AvailableUpdate(tenant_id=tenant.id, asset_id=bad.id, source="wua", uid="KB1", title="=HYPERLINK(\"x\")", severity="critical", new_version="KB1", first_seen=now - timedelta(days=9), status="discovered"))
    db.session.add(AvailableUpdate(tenant_id=tenant.id, asset_id=ok.id, source="apt", uid="vim", title="vim", severity="low", first_seen=now, status="discovered"))
    db.session.add(AvailableUpdate(tenant_id=tenant.id, asset_id=ok.id, source="apt", uid="done", title="done", severity="critical", first_seen=now, status="installed"))
    db.session.flush()


def test_missing_patches_sorted_by_severity_and_excludes_installed(app, tenant):
    with app.app_context():
        _seed(tenant)
        rows = reports.missing_patches(tenant)
        assert [r["severity"] for r in rows] == ["critical", "low"] and rows[0]["days_open"] == 9 and all(r["update"] != "done" for r in rows)


def test_compliance_flags_critical_and_stale(app, tenant):
    with app.app_context():
        _seed(tenant)
        by = {r["asset"]: r for r in reports.compliance(tenant)}
        assert by["srv-ok"]["compliant"] is True and by["=cmd|calc"]["compliant"] is False and "crítico" in by["=cmd|calc"]["reason"]
        assert by["srv-stale"]["compliant"] is False and by["srv-stale"]["reason"] == "sem descoberta recente"


def test_csv_has_bom_semicolons_and_neutralizes_formulas(app, tenant):
    with app.app_context():
        _seed(tenant)
        raw = reports.to_csv(reports.missing_patches(tenant), reports.MISSING_HEADERS)
        assert raw.startswith(b"\xef\xbb\xbf")
        text = raw.decode("utf-8-sig")
        assert text.splitlines()[0].startswith("Ativo;SO;Anel;Atualização") and "'=cmd|calc" in text and "'=HYPERLINK" in text
        assert "\n=" not in text and ";=" not in text


def test_digest_and_pages(app, tenant, alpha_admin):
    with app.app_context():
        _seed(tenant)
        subject, body = reports.digest(tenant)
        assert "1/3 ativos conformes" in subject and "críticas/altas: 1" in body and "=cmd|calc: 1" in body
        db.session.commit()
    assert "Patches em falta por sistema" in alpha_admin.get("/reports").get_data(as_text=True)
    r = alpha_admin.get("/reports/missing?fmt=csv")
    assert r.status_code == 200 and r.mimetype == "text/csv" and "attachment" in r.headers["Content-Disposition"] and r.headers["Cache-Control"] == "no-store"
    assert "Conformidade por ativo" in alpha_admin.get("/reports/compliance").get_data(as_text=True)
    assert alpha_admin.get("/reports/nada").status_code == 404

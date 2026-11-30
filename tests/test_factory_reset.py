"""Reposição de fábrica dos dados de ativos e mitigações: âmbito, o que se mantém, isolamento entre organizações, cópia de segurança, confirmações e CLI."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from omxpatch import cli
from omxpatch.engine import backup, factory_reset
from omxpatch.extensions import db
from omxpatch.models import (Agent, AnsibleCredential, AssetSoftware, AuditLog, AvailableUpdate, Campaign, ControlAction, Exposure, Patch, Simulation, Task,
                             Tenant, User, utcnow)
from tests.test_native_inventory import _asset


def _seed(tenant, tag):
    a = _asset(tenant, f"srv-{tag}", os_family="linux", ip=f"10.77.{ord(tag[0]) % 200}.1")
    db.session.add(AssetSoftware(tenant_id=tenant.id, asset_id=a.id, name="openssl", version="3.0"))
    ex = Exposure(tenant_id=tenant.id, asset_id=a.id, cve_id="CVE-2026-0001", status="open")
    db.session.add(ex)
    db.session.flush()
    db.session.add_all([ControlAction(tenant_id=tenant.id, asset_id=a.id, exposure_id=ex.id, category="firewall", action="block_port", status="applied"),
                        ControlAction(tenant_id=tenant.id, asset_id=a.id, category="firewall", action="block_port", status="proposed")])
    p = Patch(tenant_id=tenant.id, patch_uid=f"apt:openssl:{tag}", title="openssl", status="approved")
    db.session.add(p)
    db.session.flush()
    c = Campaign(tenant_id=tenant.id, name=f"camp-{tag}", patch_id=p.id)
    db.session.add(c)
    db.session.flush()
    db.session.add_all([Task(tenant_id=tenant.id, type="patch", asset_id=a.id, campaign_id=c.id, patch_id=p.id, status="succeeded"),
                        AvailableUpdate(tenant_id=tenant.id, asset_id=a.id, source="apt", uid="openssl", patch_id=p.id),
                        Simulation(tenant_id=tenant.id, scenario="ransomware", asset_id=a.id, status="done"),
                        Agent(tenant_id=tenant.id, asset_id=a.id, key_hash=tag * 64, key_prefix=tag, last_seen=utcnow())])
    db.session.flush()
    return a


def _count(model, tenant):
    return model.query.filter_by(tenant_id=tenant.id).count()


def test_preview_lists_what_would_be_deleted_and_the_applied_mitigations(app, tenant):
    with app.app_context():
        _seed(tenant, "a")
        pv = factory_reset.preview(tenant)
        assert pv["counts"]["assets"] == 1 and pv["counts"]["control_actions"] == 2 and pv["counts"]["agents"] == 1 and pv["counts"]["campaigns"] == 1
        assert pv["applied_controls"] == 1 and pv["total"] >= 9 and "Mitigações / controlos" in pv["labels"].values()
        assert "users" not in pv["counts"] and "patches" not in pv["counts"] and "tenants" not in pv["counts"]


def test_closure_follows_every_table_that_references_assets(app):
    """Guarda do futuro: qualquer tabela nova com chave para ativos entra automaticamente na reposição."""
    with app.app_context():
        names = {t.name for t in factory_reset._closure()}
        for t in db.metadata.tables.values():
            if any(fk.column.table.name == "assets" for fk in t.foreign_keys):
                assert t.name in names, t.name
        assert {"assets", "control_actions", "exposures", "tasks", "agents", "asset_software"} <= names and not ({"users", "tenants", "patches"} & names)


def test_reset_deletes_only_this_tenants_assets_and_keeps_the_rest(app, tenant):
    with app.app_context():
        beta = Tenant.query.filter_by(slug="beta").first()
        _seed(tenant, "a")
        _seed(beta, "b")
        cred = AnsibleCredential(tenant_id=tenant.id, name="c1", kind="password", username="u", secret="x")
        db.session.add(cred)
        db.session.flush()
        users_before, patches_before = User.query.count(), Patch.query.count()
        out = factory_reset.reset(tenant)
        db.session.commit()
        assert out["total"] >= 9 and out["removed"]["assets"] == 1 and out["removed"]["control_actions"] == 2
        for model in (Task, ControlAction, Exposure, AssetSoftware, Agent, AvailableUpdate, Campaign, Simulation):
            assert _count(model, tenant) == 0, model.__name__
        from omxpatch.models import Asset
        assert _count(Asset, tenant) == 0 and _count(Asset, beta) == 1 and _count(ControlAction, beta) == 2 and _count(Task, beta) == 1      # outra organização intacta
        assert User.query.count() == users_before and Patch.query.count() == patches_before and AnsibleCredential.query.filter_by(name="c1").count() == 1
        assert factory_reset.preview(tenant)["total"] == 0


def test_page_requires_the_written_confirmation_and_the_acknowledgement(app, tenant, alpha_admin):
    with app.app_context():
        _seed(tenant, "a")
        db.session.commit()
    page = alpha_admin.get("/settings/factory-reset").get_data(as_text=True)
    assert "Repor dados de ativos" in page and "1 mitigação(ões) já aplicada(s)" in page and "não são revertidas nos equipamentos" in page
    bad = alpha_admin.post("/settings/factory-reset", data={"confirm_word": "repor", "tenant_name": "Alpha"}, follow_redirects=True).get_data(as_text=True)
    assert "Escreva «REPOR»" in bad
    no_ack = alpha_admin.post("/settings/factory-reset", data={"confirm_word": "REPOR", "tenant_name": "Alpha", "skip_backup": "1"}, follow_redirects=True).get_data(as_text=True)
    assert "NÃO serão revertidas" in no_ack
    with app.app_context():
        assert _count(ControlAction, tenant) == 2 and _count(Task, tenant) == 1                       # nada foi apagado


def test_page_reset_makes_a_backup_first_audits_and_deletes(app, tenant, alpha_admin, monkeypatch):
    calls = []
    monkeypatch.setattr(backup, "create", lambda a, label="x": calls.append(label) or {"file": "/tmp/copia.tar.gz"})
    with app.app_context():
        _seed(tenant, "a")
        db.session.commit()
    r = alpha_admin.post("/settings/factory-reset", data={"confirm_word": "REPOR", "tenant_name": "Alpha", "ack_controls": "1"}, follow_redirects=True).get_data(as_text=True)
    assert "Reposição concluída" in r and "/tmp/copia.tar.gz" in r and calls == ["antes-da-reposicao"]
    with app.app_context():
        assert _count(ControlAction, tenant) == 0 and _count(Task, tenant) == 0
        log = AuditLog.query.filter_by(action="factory_reset_assets").order_by(AuditLog.id.desc()).first()
        assert log is not None and "assets=1" in log.detail and "/tmp/copia.tar.gz" in log.detail


def test_failed_backup_aborts_without_deleting(app, tenant, alpha_admin, monkeypatch):
    def boom(a, label="x"):
        raise OSError("disco cheio")
    monkeypatch.setattr(backup, "create", boom)
    with app.app_context():
        _seed(tenant, "a")
        db.session.commit()
    r = alpha_admin.post("/settings/factory-reset", data={"confirm_word": "REPOR", "tenant_name": "Alpha", "ack_controls": "1"}, follow_redirects=True).get_data(as_text=True)
    assert "nada foi apagado" in r and "disco cheio" in r
    with app.app_context():
        assert _count(ControlAction, tenant) == 2


def test_only_admins_can_use_it(app, tenant, alpha_user):
    assert alpha_user.get("/settings/factory-reset").status_code in (302, 403)
    assert alpha_user.post("/settings/factory-reset", data={"confirm_word": "REPOR", "tenant_name": "Alpha"}).status_code in (302, 403)
    with app.app_context():
        assert factory_reset.preview(tenant)["total"] >= 0


def test_cli_dry_run_then_confirmed_reset(app, tenant, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_app", lambda *a, **k: app)
    monkeypatch.setattr(backup, "create", lambda a, label="x": {"file": "/tmp/c.tar.gz"})
    with app.app_context():
        _seed(tenant, "a")
        db.session.commit()
    ns = lambda **k: argparse.Namespace(**{"tenant": "alpha", "yes": False, "ack_controls": False, "no_backup": False, **k})  # noqa: E731
    assert cli.cmd_reset_assets(ns()) == 1 and "Nada foi apagado" in capsys.readouterr().out
    assert cli.cmd_reset_assets(ns(yes=True)) == 1 and "mitigações aplicadas" in capsys.readouterr().out
    assert cli.cmd_reset_assets(ns(tenant="nao-existe", yes=True)) == 2
    with app.app_context():
        assert _count(ControlAction, tenant) == 2
    assert cli.cmd_reset_assets(ns(yes=True, ack_controls=True)) == 0 and "Reposição concluída" in capsys.readouterr().out
    with app.app_context():
        assert _count(ControlAction, tenant) == 0

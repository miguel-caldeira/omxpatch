"""Fluxo simplificado: assistente «Adicionar equipamento», recolha automática sem agente e vista «Fluxo» com o próximo passo."""
from __future__ import annotations

from datetime import timedelta

from omxpatch.engine import pipeline
from omxpatch.extensions import db
from omxpatch.models import Agent, Asset, AssetSoftware, AvailableUpdate, Exposure, Task, UpdateScan, utcnow
from omxpatch.worker import Worker
from tests.test_native_inventory import _asset
from tests.test_transports import needs_sshd, sshd  # noqa: F401  (fixture)


@needs_sshd
def test_onboarding_wizard_end_to_end_over_real_ssh(app, tenant, alpha_admin, sshd):
    app.config.update(ANSIBLE_ENABLED=False, ANSIBLE_SSH_ACCEPT_NEW=True)
    assert "Adicionar equipamento" in alpha_admin.get("/onboarding").data.decode()
    r = alpha_admin.post("/onboarding", data={"host": "127.0.0.1", "name": "srv-novo", "os_family": "linux", "mode": "agentless", "username": sshd["user"],
                                              "password": "Senha-Teste-1", "port": str(sshd["port"])})
    page = r.data.decode()
    assert "Ligação OK" in page and "2 tarefa(s)" in page
    with app.app_context():
        a = Asset.query.filter_by(name="srv-novo").one()
        assert a.connection == "ansible" and a.managed and a.credential_id and a.ansible_user == sshd["user"] and a.ansible_port == sshd["port"]
        assert {t.type for t in Task.query.filter_by(asset_id=a.id)} == {"inventory", "update_scan"}
        from omxpatch.models import Tenant
        w = Worker(app)
        w._run_ansible_tasks(db.session.get(Tenant, a.tenant_id))
        w._pool.shutdown(wait=True)
        assert all(t.status in ("succeeded", "failed") for t in Task.query.filter_by(asset_id=a.id))
        assert Task.query.filter_by(asset_id=a.id, type="inventory").one().status == "succeeded" and AssetSoftware.query.filter_by(asset_id=a.id).count() > 10
    flow = alpha_admin.get("/flow").data.decode()
    assert "srv-novo" in flow and "itens de software" in flow


def test_onboarding_wrong_credentials_keeps_the_asset_and_explains(app, tenant, alpha_admin):
    r = alpha_admin.post("/onboarding", data={"host": "127.0.0.1", "os_family": "linux", "mode": "agentless", "username": "x", "password": "y", "port": "1"})
    page = r.data.decode()
    assert "A ligação falhou" in page and "✘" in page
    with app.app_context():
        assert Asset.query.filter_by(uid="127.0.0.1").one().connection == "ansible"
        assert Task.query.count() == 0                                          # sem ligação, não se enfileira trabalho que falharia


def test_onboarding_agent_mode_offers_the_install_script(app, alpha_admin):
    page = alpha_admin.post("/onboarding", data={"host": "srv-agente", "os_family": "windows", "mode": "agent"}).data.decode()
    assert "Instalar o agente" in page and 'name="os" value="windows"' in page


def test_worker_schedules_inventory_and_updates_for_agentless_assets_only(app, tenant):
    with app.app_context():
        a = _asset(tenant, "auto1", os_family="linux", ip="10.9.9.1")
        b = _asset(tenant, "auto2", os_family="linux", ip="10.9.9.2")
        ag = Asset(tenant_id=tenant.id, uid="com-agente", name="com-agente", connection="agent", managed=True, os_family="linux")
        db.session.add(ag)
        db.session.flush()
        db.session.add(Agent(tenant_id=tenant.id, asset_id=ag.id, key_hash="a" * 64, key_prefix="a", last_seen=utcnow(), revoked=False))
        db.session.flush()
        assert pipeline.schedule(tenant) == 4                                   # 2 ativos × (inventário + atualizações); o do agente fica de fora
        assert pipeline.schedule(tenant) == 0                                   # já em fila: não duplica
        for t in Task.query.filter_by(asset_id=a.id):
            t.status, t.finished_at = "succeeded", utcnow()
        for t in Task.query.filter_by(asset_id=b.id):
            t.status, t.finished_at = "failed", utcnow()
        db.session.flush()
        assert pipeline.schedule(tenant) == 0                                   # a: feito há instantes; b: falhou há instantes → espera (backoff)
        old = utcnow() + timedelta(hours=7)
        assert pipeline.schedule(tenant, old) == 3                              # passadas 7 h: «a» só repete a descoberta (6 h; inventário é de 24 h); «b» nunca teve sucesso: repete as duas
        assert not Task.query.filter_by(asset_id=ag.id).count()


def test_flow_rows_show_stages_and_a_single_next_step(app, tenant, alpha_admin):
    with app.app_context():
        a = _asset(tenant, "f1", os_family="linux", ip="10.8.8.1")
        r0 = pipeline.row(tenant.id, a, utcnow())
        assert r0["mode"] == "ansible" and r0["stages"][0]["state"] == "todo" and r0["next"]["label"] == "Testar ligação"
        t = Task(tenant_id=tenant.id, type="inventory", asset_id=a.id, mode="ansible", status="succeeded", payload="{}", finished_at=utcnow())
        db.session.add_all([t, AssetSoftware(tenant_id=tenant.id, asset_id=a.id, name="openssl", version="3.0")])
        db.session.flush()
        r1 = pipeline.row(tenant.id, a, utcnow())
        assert r1["stages"][0]["state"] == "ok" and r1["stages"][1]["state"] == "ok" and r1["next"]["label"] == "Descobrir atualizações"
        db.session.add(UpdateScan(tenant_id=tenant.id, asset_id=a.id, scan_id="s1", total=1))
        db.session.add(AvailableUpdate(tenant_id=tenant.id, asset_id=a.id, source="apt", uid="openssl=3.1", name="openssl", title="openssl", category="security", severity="high", status="discovered",
                                       current_version="3.0", new_version="3.1"))
        db.session.add(Exposure(tenant_id=tenant.id, asset_id=a.id, cve_id="CVE-2026-7777", status="open", risk_category="high", risk_score=70))
        db.session.flush()
        r2 = pipeline.row(tenant.id, a, utcnow())
        assert "1 em falta (1 de segurança)" in r2["stages"][2]["text"] and r2["stages"][3]["state"] == "warn" and r2["next"]["label"] == "Criar plano de remediação"
        db.session.commit()
    page = alpha_admin.get("/flow").data.decode()
    assert "Criar plano de remediação" in page and "1 abertas" in page and "origem do SO" in page


def test_discover_now_includes_agentless_assets(app, tenant, alpha_admin):
    with app.app_context():
        a = _asset(tenant, "dn1", os_family="linux", ip="10.7.7.1")
        db.session.commit()
        aid = a.id
    alpha_admin.post("/updates/scan", data={"asset_id": str(aid)})
    with app.app_context():
        t = Task.query.filter_by(asset_id=aid, type="update_scan").one()
        assert t.mode == "ansible" and t.status == "queued"

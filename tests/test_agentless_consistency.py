"""Uma só regra para «sem agente»: a simulação, o painel do Ansible e a edição do ativo dão o mesmo resultado (defeito: simulação bloqueada
com «Sem agente nem ligação Ansible» num ativo com credencial cuja coluna «connection» tinha ficado «agent»)."""
from __future__ import annotations

from sqlalchemy import text

from omxpatch import migrations
from omxpatch.engine import deploy, inventory, preflight
from omxpatch.extensions import db
from omxpatch.models import Agent, Asset, Patch, Task
from tests.test_native_inventory import _asset


def _patch(tenant):
    p = Patch(tenant_id=tenant.id, patch_uid="yum:MariaDB-server", title="MariaDB", os_family="linux", installer="apt", package_name="MariaDB-server", status="approved")
    db.session.add(p)
    db.session.flush()
    return p


def test_simulation_is_not_blocked_for_an_agentless_asset_whose_connection_column_says_agent(app, tenant):
    a = _asset(tenant, "sim1", os_family="linux", ip="10.69.131.240")
    a.connection = "agent"                                       # estado deixado pelo defeito antigo; a credencial existe
    p = _patch(tenant)
    assert a.exec_mode == "ansible" and deploy.is_online(a)
    pf = preflight.run(tenant, p, a) if hasattr(preflight, "run") else None
    checks = {c["id"]: c for c in (pf.check_list if pf is not None else [])} if pf is not None else {c["id"]: c for c in preflight.server_checks(tenant, p, a)}
    assert "agent" not in checks or checks["agent"]["status"] != "block"
    assert checks["online"]["status"] == "ok"


def test_asset_without_agent_and_without_any_agentless_config_is_still_blocked(app, tenant):
    a = Asset(tenant_id=tenant.id, uid="nada", name="nada", connection="agent", managed=True, os_family="linux")
    db.session.add(a)
    db.session.flush()
    p = _patch(tenant)
    checks = {c["id"]: c for c in preflight.server_checks(tenant, p, a)}
    assert checks["agent"]["status"] == "block"                  # sem agente e sem credencial: bloqueio legítimo e explicado


def test_ansible_panel_lists_assets_by_the_single_rule(app, tenant, alpha_admin):
    a = _asset(tenant, "panel-x", os_family="linux", ip="10.1.1.1")
    a.connection = "agent"
    db.session.commit()
    assert b"panel-x" in alpha_admin.get("/ansible").data
    db.session.add(Agent(tenant_id=tenant.id, asset_id=a.id, key_hash="z" * 64, key_prefix="z", revoked=False))
    db.session.commit()
    assert b"panel-x" not in alpha_admin.get("/ansible").data    # com agente ativo deixa de ser «sem agente»


def test_editing_a_flipped_asset_does_not_flip_it_again(app, tenant, alpha_admin):
    a = _asset(tenant, "edit-x", os_family="linux", ip="10.2.2.2")
    a.connection, a.source = "agent", "agent"                    # exatamente o estado deixado pelo defeito
    db.session.commit()
    aid = a.id
    alpha_admin.post(f"/assets/{aid}/edit", data={"uid": "edit-x", "name": "edit-x", "ip": "10.2.2.2", "os_family": "linux", "connection": "ansible", "owner": "ops"})
    b = db.session.get(Asset, aid)
    assert b.connection == "ansible" and b.owner == "ops" and b.exec_mode == "ansible"


def test_real_agent_inventory_still_moves_the_asset_to_agent(app, tenant):
    a = _asset(tenant, "real-ag", os_family="linux", ip="10.3.3.3")
    assert a.connection == "ansible"
    db.session.add(Agent(tenant_id=tenant.id, asset_id=a.id, key_hash="y" * 64, key_prefix="y", revoked=False))
    db.session.flush()
    inventory.ingest_inventory(tenant, a, {"status": "succeeded", "os_name": "Debian 12", "software": []})
    assert db.session.get(Asset, a.id).connection == "agent" and a.exec_mode == "agent"


def test_migration_0004_repairs_every_configured_asset_without_agent(app, tenant):
    flipped = _asset(tenant, "m4a", os_family="linux", ip="10.4.4.1")
    flipped.connection, flipped.source = "agent", "agent"
    addr_only = Asset(tenant_id=tenant.id, uid="m4b", name="m4b", connection="agent", managed=True, connect_address="10.4.4.2", os_family="linux")
    plain = Asset(tenant_id=tenant.id, uid="m4c", name="m4c", connection="agent", managed=True, os_family="linux")
    with_agent = _asset(tenant, "m4d", os_family="linux", ip="10.4.4.4")
    with_agent.connection = "agent"
    db.session.add_all([addr_only, plain])
    db.session.flush()
    db.session.add(Agent(tenant_id=tenant.id, asset_id=with_agent.id, key_hash="m" * 64, key_prefix="m", revoked=False))
    stuck = Task(tenant_id=tenant.id, type="inventory", asset_id=flipped.id, mode="agent", status="queued", payload="{}")
    db.session.add(stuck)
    db.session.commit()
    with db.engine.begin() as conn:
        migrations._m0004_repair_agentless_connection(conn)
    db.session.expire_all()
    assert db.session.get(Asset, flipped.id).connection == "ansible" and db.session.get(Asset, flipped.id).source == "manual"
    assert db.session.get(Asset, addr_only.id).connection == "ansible"
    assert db.session.get(Asset, plain.id).connection == "agent"                  # sem configuração sem agente: fica como estava
    assert db.session.get(Asset, with_agent.id).connection == "agent"             # com agente ativo: fica
    assert db.session.get(Task, stuck.id).mode == "ansible"
    assert db.session.execute(text("select count(*) from assets")).scalar() >= 4


def test_cli_status_prints_the_agentless_view(app, tenant, capsys, monkeypatch):
    from omxpatch import cli
    a = _asset(tenant, "st1", os_family="linux", ip="10.5.5.5")
    db.session.add(Task(tenant_id=tenant.id, type="inventory", asset_id=a.id, mode="ansible", status="failed", payload="{}", output="Sem ligação (SSH): tempo excedido"))
    db.session.commit()
    monkeypatch.setattr(cli, "_app", lambda *a, **k: app)
    assert cli.main(["status"]) == 0
    out = capsys.readouterr().out
    assert "WORKER" in out and "ANSIBLE" in out and "st1: destino=10.5.5.5 modo=ansible" in out and "tempo excedido" in out

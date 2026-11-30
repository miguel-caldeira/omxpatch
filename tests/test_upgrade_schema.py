"""Atualização de versão com dados: uma base de dados da 1.40 (sem as colunas e tabelas acrescentadas depois) é migrada sem perder dados."""
from __future__ import annotations

from sqlalchemy import text

from omxpatch import migrations
from omxpatch.extensions import db
from omxpatch.models import Asset, Tenant
from tests.conftest import sqlite_only

NEW_COLUMNS = [("tenants", "share_telemetry"), ("tenants", "reboot_notice_min"), ("tenants", "report_schedule"), ("tenants", "report_last_sent"),
               ("assets", "fw_enforce"), ("campaigns", "deadline_at")]
NEW_TABLES = ["patch_advisories", "blackout_periods"]


def _cols(table):
    return [r[1] for r in db.session.execute(text(f"PRAGMA table_info({table})"))]


@sqlite_only
def test_old_schema_is_upgraded_keeping_data_and_repairing_assets(app, tenant):
    t = Tenant.query.filter_by(slug="alpha").one()
    flipped = Asset(tenant_id=t.id, uid="flip", name="flip", connection="agent", managed=True, ansible_user="ops", os_family="linux")   # estado deixado pelo defeito da 1.4x
    db.session.add(flipped)
    db.session.commit()
    fid, tid = flipped.id, t.id
    db.session.remove()
    with db.engine.begin() as conn:                                              # recua o esquema para o da 1.40
        for tbl in NEW_TABLES:
            conn.execute(text(f"DROP TABLE IF EXISTS {tbl}"))
        for tbl, col in NEW_COLUMNS:
            conn.execute(text(f"ALTER TABLE {tbl} DROP COLUMN {col}"))
        conn.execute(text("DELETE FROM schema_migrations WHERE id = '0003_repair_agentless_assets'"))
    assert "share_telemetry" not in _cols("tenants") and "fw_enforce" not in _cols("assets")
    done = migrations.upgrade()
    assert "0003_repair_agentless_assets" in done
    for tbl, col in NEW_COLUMNS:
        assert col in _cols(tbl), (tbl, col)
    db.create_all()                                                              # tabelas novas (como no arranque da aplicação)
    assert {r[0] for r in db.session.execute(text("select name from sqlite_master where type='table'"))} >= set(NEW_TABLES)
    assert db.session.get(Tenant, tid).name == "Alpha"                           # dados mantidos
    assert db.session.get(Tenant, tid).reboot_notice_min == 2 and db.session.get(Tenant, tid).report_schedule == "off"      # valores por omissão das colunas novas
    assert db.session.get(Asset, fid).connection == "ansible"                    # o ativo «sem agente» voltou ao Ansible
    assert migrations.pending() == []

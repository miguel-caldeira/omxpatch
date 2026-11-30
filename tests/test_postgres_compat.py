"""Compatibilidade com PostgreSQL: o SQLite não aplica o tamanho das colunas nem o dialeto do pg_dump — estes testes apanham o que só o PostgreSQL recusa."""
from __future__ import annotations

import tarfile
from types import SimpleNamespace

from sqlalchemy.engine import make_url

from omxpatch import migrations, models
from omxpatch.engine import backup
from omxpatch.extensions import db
from tests.conftest import postgres_only


def test_every_enumerated_value_fits_its_column(app):
    """Cada tipo/estado/categoria declarado cabe na coluna que o guarda (o SQLite deixava passar «practice_rollback» em VARCHAR(12))."""
    pairs = [(models.TASK_TYPES, models.Task.type), (models.TASK_STATUSES, models.Task.status), (models.INSTALLER_TYPES, models.Patch.installer),
             (models.UPDATE_STATUSES, models.AvailableUpdate.status), (models.CONTROL_ACTIONS, models.ControlAction.action), (models.CONTROL_STATUSES, models.ControlAction.status),
             (models.SIMULATIONS, models.Simulation.scenario)]
    for values, col in pairs:
        limit = col.type.length
        assert all(len(k) <= limit for k in values), (col, [k for k in values if len(k) > limit], limit)


def test_migration_0005_widens_the_task_type_only_on_postgresql():
    ran = []
    pg = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"), execute=lambda stmt, *a, **k: ran.append(str(stmt)))
    migrations._m0005_widen_task_type(pg)
    assert ran and "ALTER TABLE tasks ALTER COLUMN type TYPE VARCHAR(24)" in ran[0]
    ran.clear()
    migrations._m0005_widen_task_type(SimpleNamespace(dialect=SimpleNamespace(name="sqlite"), execute=lambda *a, **k: ran.append(1)))
    assert ran == []


def test_pg_dump_command_uses_host_port_user_and_never_puts_the_password_on_the_command_line():
    url = make_url("postgresql+psycopg://omx:p%40ss@db.exemplo.pt:6543/omxpatch")
    argv, env = backup.pg_dump_command(url, "/tmp/x.pgdump")
    assert argv[:2] == ["pg_dump", "--format=custom"] and argv[argv.index("--host") + 1] == "db.exemplo.pt" and argv[argv.index("--port") + 1] == "6543"
    assert argv[argv.index("--username") + 1] == "omx" and argv[argv.index("--dbname") + 1] == "omxpatch"
    assert "p@ss" not in " ".join(argv) and "+psycopg" not in " ".join(argv) and env["PGPASSWORD"] == "p@ss"


@postgres_only
def test_real_backup_with_pg_dump_contains_the_database(app, tmp_path):
    res = backup.create(app, label="pg")
    with tarfile.open(res["file"]) as tar:
        names = tar.getnames()
    assert "database.pgdump" in names, names
    assert db.engine.dialect.name == "postgresql"


@postgres_only
def test_practice_tasks_can_be_stored(app, tenant):
    """O defeito original: «practice_apply»/«practice_rollback» rebentavam com «value too long for type character varying(12)»."""
    from tests.test_native_inventory import _asset
    a = _asset(tenant, "pgpr", ip="10.5.5.5")
    for ttype in ("practice_apply", "practice_rollback", "practice_sim"):
        db.session.add(models.Task(tenant_id=tenant.id, type=ttype, asset_id=a.id, mode="agent", status="queued"))
    db.session.flush()
    assert models.Task.query.filter_by(asset_id=a.id).count() == 3

"""Falhas de motor e falta de resposta nunca ficam em silêncio: tarefas penduradas, worker parado, ativo sem agente."""
from __future__ import annotations

import json
from datetime import timedelta

from omxpatch.engine import capacity, command_center, watchdog
from omxpatch.extensions import db
from omxpatch.models import Agent, Task, utcnow
from omxpatch.worker import Worker
from tests.conftest import make_asset


def mk(tenant, asset, ttype="inventory", mode="ansible", status="queued", age_min=0, started_min=None):
    now = utcnow()
    t = Task(tenant_id=tenant.id, type=ttype, asset_id=asset.id, mode=mode, status=status, payload="{}", created_at=now - timedelta(minutes=age_min))
    if started_min is not None:
        t.started_at = t.sent_at = now - timedelta(minutes=started_min)
    db.session.add(t)
    db.session.flush()
    return t


def test_hung_engine_task_fails_with_actionable_error(app, tenant):
    with app.app_context():
        a = make_asset(tenant, "w1")
        a.connection = "ansible"
        hung, fresh, patch_ok = mk(tenant, a, status="running", started_min=40), mk(tenant, a, status="running", started_min=3), mk(tenant, a, "os_update", status="running", started_min=100)
        r = watchdog.sweep(tenant)
        assert r["failed"] == 1 and hung.status == "failed" and "Sem resposta do motor" in hung.output and "15 min" in hung.output and "Testar ligação" in hung.output
        assert fresh.status == "running" and patch_ok.status == "running"                      # inventário 15 min; atualização do SO tem 150 min


def test_queue_nobody_accepted_is_reported_as_worker_problem(app, tenant):
    with app.app_context():
        a = make_asset(tenant, "w2")
        a.connection = "ansible"
        stale, ok = mk(tenant, a, age_min=45), mk(tenant, a, age_min=5)
        watchdog.sweep(tenant)
        assert stale.status == "failed" and "Sem resposta do worker" in stale.output and "systemctl" in stale.output and ok.status == "queued"


def test_tasks_for_agentless_assets_are_rerouted_and_orphans_fail(app, tenant):
    with app.app_context():
        agentless = make_asset(tenant, "w3")
        agentless.connection, agentless.ansible_user = "agent", "ops"                         # estado deixado pelo defeito antigo
        orphan = make_asset(tenant, "w4")
        orphan.connection = "agent"
        t1 = mk(tenant, agentless, mode="agent", age_min=1)
        t2 = mk(tenant, orphan, mode="agent", age_min=20)
        t3 = mk(tenant, orphan, mode="agent", age_min=2)
        r = watchdog.sweep(tenant)
        assert t1.mode == "ansible" and t1.status == "queued" and r["rerouted"] == 1
        assert t2.status == "failed" and "não tem nenhum agente ativo" in t2.output and "Instalar o agente" in t2.output and t3.status == "queued"


def test_offline_agent_tasks_are_abandoned_after_a_day_not_before(app, tenant):
    with app.app_context():
        a = make_asset(tenant, "w5")
        db.session.add(Agent(tenant_id=tenant.id, asset_id=a.id, key_hash="w" * 64, key_prefix="w", last_seen=utcnow() - timedelta(hours=30), revoked=False))
        db.session.flush()
        old, recent = mk(tenant, a, mode="agent", age_min=25 * 60), mk(tenant, a, mode="agent", age_min=60)
        watchdog.sweep(tenant)
        assert old.status == "failed" and "não contacta a consola" in old.output and recent.status == "queued"


def test_late_result_of_a_task_the_watchdog_already_failed_is_discarded(app, tenant, monkeypatch):
    with app.app_context():
        a = make_asset(tenant, "w6")
        t = mk(tenant, a, status="running", started_min=1)
        db.session.commit()
        from omxpatch.engine import ansible_runner

        def slow(task):
            task.status = "failed"                                    # o watchdog falhou-a enquanto o motor ainda corria
            db.session.commit()
            return {"status": "succeeded", "output": "tarde demais", "software": [{"name": "x", "version": "1"}]}
        monkeypatch.setattr(ansible_runner, "run_task", slow)
        Worker(app)._exec(t.id)
        db.session.refresh(t)
        assert t.status == "failed" and "tarde demais" not in (t.output or "")


def test_worker_state_and_alerts(app, tenant, tmp_path):
    with app.app_context():
        app.config["TESTING"] = False
        app.config["DATA_DIR"] = str(tmp_path)
        assert watchdog.worker_state(app) == {"alive": False, "age_s": None, "never": True}
        (tmp_path / "worker-stats.json").write_text(json.dumps({"at": (utcnow() - timedelta(minutes=30)).isoformat(), "duration_ms": 5}))
        st = watchdog.worker_state(app)
        assert not st["alive"] and st["age_s"] >= 1790
        capacity.save_worker_stats(app, 10, {})
        assert watchdog.worker_state(app)["alive"]
        (tmp_path / "worker-stats.json").write_text(json.dumps({"at": (utcnow() - timedelta(minutes=30)).isoformat()}))
        a = make_asset(tenant, "w7")
        f = mk(tenant, a, status="failed")
        f.finished_at = utcnow()
        db.session.commit()
        acts = command_center._actions(tenant, {"sla_breaches": 0, "validation_failed": 0}, {"agents": 0, "legacy_python": 0, "offline": 0},
                                       {"awaiting": 0, "awaiting_plans": [], "failed_recent": 0, "stale": 0}, [], {"rows": []},
                                       {"never_scanned": 0, "by_status": {}, "security": 0, "downloaded": 0})
        texts = " | ".join(x["text"] for x in acts)
        assert "O worker não está a correr" in texts and "1 tarefa(s) sem agente falharam" in texts and acts[0]["level"] == "critical"


def test_ansible_page_shows_worker_banner(app, tenant, alpha_admin, tmp_path):
    app.config["TESTING"] = False
    app.config["DATA_DIR"] = str(tmp_path)
    page = alpha_admin.get("/ansible").data.decode()
    assert "O worker não está a correr" in page and "systemctl restart omxpatch-worker" in page
    capacity.save_worker_stats(app, 1, {})
    assert "O worker não está a correr" not in alpha_admin.get("/ansible").data.decode()

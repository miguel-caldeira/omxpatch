"""Semaphore REAL: o OMXPatch cria os recursos, lança a tarefa, lê o resultado, entrega os segredos sem os pôr no inventário e limpa tudo."""
from __future__ import annotations

import json

import pytest
import requests

from omxpatch.connectors import store
from omxpatch.engine import ansible_runner, orchestrator as orch
from omxpatch.extensions import db
from omxpatch.models import Connector
from tests.orch_fixtures import needs_semaphore, semaphore  # noqa: F401

pytestmark = needs_semaphore


@pytest.fixture(autouse=True)
def _loopback(app):
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = True              # o Semaphore de teste corre em 127.0.0.1
    yield
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = False
    app.config["UPDATE_ENGINE"] = "auto"


def _connect(tenant, sem, **opts):
    c = Connector(tenant_id=tenant.id, kind="semaphore", base_url=sem["url"], verify_tls=False, enabled=True,
                  options=json.dumps({"repo_url": sem["repo_url"], "repo_branch": "main", "poll_seconds": 0.5, "skip_galaxy_install": True, **opts}))
    store.set_secrets(c, {"token": sem["token"]})
    db.session.add(c)
    db.session.flush()
    return c


def _inv(**vars_):
    return {"all": {"hosts": {"asset7": {"ansible_connection": "local", **vars_}}}}


def _api(sem, path):
    return requests.get(sem["url"] + "/api" + path, headers={"Authorization": "Bearer " + sem["token"]}).json()


def test_run_playbook_through_a_real_semaphore_with_secrets_and_cleanup(app, tenant, semaphore):
    with app.app_context():
        app.config["UPDATE_ENGINE"] = "semaphore"
        _connect(tenant, semaphore)
        res = ansible_runner.run_playbook("hello.yml", _inv(ansible_password="s3gredo!", ansible_user="u"), {"omx_x": "ola"}, limit="asset7", timeout_minutes=3, tenant_id=tenant.id, task_id=42)
        assert res["rc"] == 0, res["output"]
        assert res["result"]["status"] == "succeeded" and res["result"]["who"] == "asset7" and res["result"]["x"] == "ola"
        assert res["result"]["pw"] == "s3gredo!"                                  # o segredo chegou ao playbook pelo ambiente (não pelo inventário)
        assert "[Semaphore" in res["output"] and "tarefa #" in res["output"] and "\x1b[" not in res["output"]
        pid = int(res["output"].split("projeto ")[1].split()[0])
        assert [i for i in _api(semaphore, f"/project/{pid}/inventory") if i["name"].startswith("omx-inv-")] == []        # recursos efémeros removidos
        assert [e for e in _api(semaphore, f"/project/{pid}/environment") if e["name"].startswith("omx-env-")] == []
        assert [t for t in _api(semaphore, f"/project/{pid}/templates") if t["name"].startswith("omx:")] == []


def test_ping_and_error_messages_are_actionable(app, tenant, semaphore):
    with app.app_context():
        c = _connect(tenant, semaphore)
        ok, msg = orch.test_connection(tenant.id, "semaphore")
        assert ok and "Semaphore OK" in msg and "OMXPatch" in msg
        store.set_secrets(c, {"token": "invalido"})
        db.session.flush()
        ok, msg = orch.test_connection(tenant.id, "semaphore")
        assert not ok and "token recusado" in msg
        c.base_url = "http://127.0.0.1:1"
        ok, msg = orch.test_connection(tenant.id, "semaphore")
        assert not ok and "não foi possível ligar" in msg
        app.config["UPDATE_ENGINE"] = "semaphore"
        res = ansible_runner.run_playbook("hello.yml", _inv(), {}, tenant_id=tenant.id)
        assert res["rc"] == 1 and "Motor semaphore" in res["output"] and res.get("engine_error")             # erro do motor = falha explícita, nunca silêncio


def test_failed_playbook_is_reported_with_the_semaphore_output(app, tenant, semaphore):
    with app.app_context():
        app.config["UPDATE_ENGINE"] = "semaphore"
        _connect(tenant, semaphore)
        res = ansible_runner.run_playbook("nao_existe.yml", _inv(), {}, tenant_id=tenant.id, timeout_minutes=2)
        assert res["rc"] != 0 and res["result"] is None and "[Semaphore" in res["output"]

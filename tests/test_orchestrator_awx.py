"""AWX (simulado segundo a API v2 documentada — NÃO validado contra um AWX real): contrato dos pedidos, segredos na credencial, limpeza e erros."""
from __future__ import annotations

import json

import pytest

from omxpatch.connectors import store
from omxpatch.engine import ansible_runner, orchestrator as orch
from omxpatch.extensions import db
from omxpatch.models import Connector
from tests.orch_fixtures import fake_awx  # noqa: F401


@pytest.fixture(autouse=True)
def _loopback(app):
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = True
    yield
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = False
    app.config["UPDATE_ENGINE"] = "auto"


def _connect(tenant, fake, token="tok", **opts):
    c = Connector(tenant_id=tenant.id, kind="awx", base_url=fake.url, verify_tls=False, enabled=True,
                  options=json.dumps({"organization": "Default", "repo_url": "https://git.exemplo/omx.git", "poll_seconds": 0.01, **opts}))
    store.set_secrets(c, {"token": token})
    db.session.add(c)
    db.session.flush()


def _inv():
    return {"all": {"hosts": {"asset7": {"ansible_host": "10.0.0.7", "ansible_connection": "ssh", "ansible_user": "ops", "ansible_password": "s3gredo", "ansible_become_password": "b3cr3t",
                                          "__ssh_key__": "-----BEGIN KEY-----", "ansible_port": 22}}}}


def test_run_creates_credential_inventory_launches_and_cleans_up(app, tenant, fake_awx):
    with app.app_context():
        app.config["UPDATE_ENGINE"] = "awx"
        _connect(tenant, fake_awx)
        res = ansible_runner.run_playbook("patch_linux.yml", _inv(), {"package": "openssl"}, limit="asset7", timeout_minutes=2, tenant_id=tenant.id, task_id=9)
        assert res["rc"] == 0 and res["result"] == {"status": "succeeded", "who": "asset7", "x": "ola"}, res
        assert "[AWX · job #77 · successful]" in res["output"]
        cred = next(iter(fake_awx.credentials.values()))
        assert cred["inputs"]["username"] == "ops" and cred["inputs"]["password"] == "s3gredo" and cred["inputs"]["become_password"] == "b3cr3t" and cred["inputs"]["ssh_key_data"].startswith("-----BEGIN")
        host = next(iter(fake_awx.hosts.values()))[0]
        hv = json.loads(host["variables"])
        assert host["name"] == "asset7" and hv["ansible_host"] == "10.0.0.7" and "s3gredo" not in host["variables"] and "ansible_password" not in hv     # segredos só na credencial
        launch = fake_awx.launches[0]
        assert launch["limit"] == "asset7" and json.loads(launch["extra_vars"]) == {"package": "openssl"} and launch["job_type"] == "run" and len(launch["credentials"]) == 1
        tpl = next(iter(fake_awx.templates.values()))
        assert tpl["name"] == "omx:patch_linux.yml" and tpl["playbook"] == "ansible/patch_linux.yml" and tpl["ask_inventory_on_launch"] and tpl["ask_credential_on_launch"]
        assert {k for k, _ in fake_awx.deleted} == {"credentials", "inventories"}                   # recursos efémeros removidos
        assert fake_awx.state["project_body"]["scm_url"] == "https://git.exemplo/omx.git"


def test_errors_are_explicit_and_cleanup_happens_on_failure(app, tenant, fake_awx):
    with app.app_context():
        app.config["UPDATE_ENGINE"] = "awx"
        _connect(tenant, fake_awx)
        fake_awx.state["job_status"] = ["running", "failed"]
        res = ansible_runner.run_playbook("patch_linux.yml", _inv(), {}, limit="asset7", tenant_id=tenant.id)
        assert res["rc"] == 2 and "failed]" in res["output"] and {k for k, _ in fake_awx.deleted} == {"credentials", "inventories"}
        fake_awx.state["has_org"] = False
        ok, msg = orch.test_connection(tenant.id, "awx")
        assert not ok and "organização «Default» não existe" in msg
        fake_awx.state.update(has_org=True, token="outro")
        ok, msg = orch.test_connection(tenant.id, "awx")
        assert not ok and "token recusado" in msg
        fake_awx.state.update(token="tok", project_status="failed", project_exists=False)
        res = ansible_runner.run_playbook("patch_linux.yml", _inv(), {}, tenant_id=tenant.id)
        assert res["rc"] == 1 and "sincronização do repositório" in res["output"] and res["engine_error"]


def test_ping_reports_user_and_organization(app, tenant, fake_awx):
    with app.app_context():
        _connect(tenant, fake_awx)
        ok, msg = orch.test_connection(tenant.id, "awx")
        assert ok and "AWX OK" in msg and "omxpatch" in msg and "Default" in msg


def test_engine_selection_rules(app, tenant, fake_awx, monkeypatch):
    with app.app_context():
        app.config["UPDATE_ENGINE"] = "auto"
        monkeypatch.setattr(ansible_runner, "available", lambda: True)
        assert orch.engine_for(tenant.id) == "ansible" and orch.uses_playbooks(tenant.id)
        monkeypatch.setattr(ansible_runner, "available", lambda: False)
        assert orch.engine_for(tenant.id) == "native" and not orch.uses_playbooks(tenant.id)
        _connect(tenant, fake_awx)
        assert orch.engine_for(tenant.id) == "awx"                                          # configurado e ativo: tem prioridade
        app.config["UPDATE_ENGINE"] = "native"
        assert orch.engine_for(tenant.id) == "native"
        app.config["UPDATE_ENGINE"] = "lixo"
        assert orch.engine_for(tenant.id) == "awx"                                          # valor inválido = auto


def test_split_secrets_keeps_them_out_of_the_inventory_text():
    inv, sec = orch.split_secrets(_inv())
    text = json.dumps(inv)
    assert "s3gredo" not in text and "BEGIN KEY" not in text and sec["asset7"]["ansible_password"] == "s3gredo" and sec["asset7"]["__ssh_key__"]
    assert inv["all"]["hosts"]["asset7"]["ansible_password"].startswith("{{ (omx_host_secrets | from_json)['asset7']")

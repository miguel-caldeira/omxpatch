"""Página «Motor de atualizações»: escolher o motor, configurar Semaphore/AWX (segredo cifrado), testar a ligação e validar as entradas."""
from __future__ import annotations

import json

import pytest

from omxpatch.connectors import store
from omxpatch.models import Connector
from tests.orch_fixtures import fake_awx  # noqa: F401


@pytest.fixture(autouse=True)
def _cfg(app):
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = True
    yield
    app.config.update(ALLOW_LOOPBACK_OUTBOUND=False, UPDATE_ENGINE="auto")


def test_page_save_test_and_engine_choice(app, tenant, alpha_admin, fake_awx):
    page = alpha_admin.get("/orchestrator").get_data(as_text=True)
    assert "Motor de atualizações" in page and "Motor em uso" in page and "AWX / Ansible Automation Platform" in page and "Semaphore UI" in page
    r = alpha_admin.post("/orchestrator/awx/save", data={"base_url": fake_awx.url, "token": "tok", "organization": "Default", "project": "OMXPatch", "enabled": "on",
                                                       "skip_galaxy_install": "on", "repo_url": "https://git.exemplo/omx.git"}, follow_redirects=True).get_data(as_text=True)
    assert "AWX / Ansible Automation Platform guardado" in r
    with app.app_context():
        c = Connector.query.filter_by(kind="awx").one()
        assert c.base_url == fake_awx.url and "tok" not in c.secret and store.get_secrets(c)["token"] == "tok"          # o token fica cifrado
        o = json.loads(c.options)
        assert o["organization"] == "Default" and o["skip_galaxy_install"] is True and o["repo_url"] == "https://git.exemplo/omx.git"
    ok = alpha_admin.post("/orchestrator/awx/test", follow_redirects=True).get_data(as_text=True)
    assert "AWX OK" in ok and "omxpatch" in ok
    assert "Motor em uso: <span class=\"chip\">awx</span>" in alpha_admin.get("/orchestrator").get_data(as_text=True)               # auto → AWX configurado
    alpha_admin.post("/orchestrator/awx/save", data={"base_url": fake_awx.url, "enabled": "on", "organization": "Default"}, follow_redirects=True)       # token vazio = manter
    with app.app_context():
        assert store.get_secrets(Connector.query.filter_by(kind="awx").one())["token"] == "tok"
    fake_awx.state["token"] = "outro"
    bad = alpha_admin.post("/orchestrator/awx/test", follow_redirects=True).get_data(as_text=True)
    assert "token recusado" in bad
    r = alpha_admin.post("/orchestrator/engine", data={"val_UPDATE_ENGINE": "native"}, follow_redirects=True).get_data(as_text=True)
    assert "gravada" in r and app.config["UPDATE_ENGINE"] == "native"
    assert "Motor em uso: <span class=\"chip\">native</span>" in alpha_admin.get("/orchestrator").get_data(as_text=True)


def test_inputs_are_validated(app, tenant, alpha_admin):
    bad = alpha_admin.post("/orchestrator/semaphore/save", data={"base_url": "ftp://x"}, follow_redirects=True).get_data(as_text=True)
    assert "Indique o URL do motor" in bad
    for key, val in (("val_UPDATE_ENGINE", "magia"), ("val_ORCH_REPO_URL", "rm -rf /"), ("val_ORCH_REPO_BRANCH", "a b;c"), ("val_ORCH_PLAYBOOK_DIR", "../../etc")):
        r = alpha_admin.post("/orchestrator/engine", data={key: val}, follow_redirects=True).get_data(as_text=True)
        assert "gravada" not in r, key
    assert alpha_admin.post("/orchestrator/nada/save", data={}).status_code == 302

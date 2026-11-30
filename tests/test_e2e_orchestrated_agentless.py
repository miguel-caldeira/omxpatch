"""O fluxo por omissão em produção (Ansible instalado → motor de playbooks) contra um sshd REAL, com palavra-passe e utilizador sem root."""
from __future__ import annotations

import os

import pytest

from omxpatch.engine import ansible_runner
from omxpatch.extensions import db
from omxpatch.models import Asset, AssetSoftware, Task, Tenant
from omxpatch.worker import Worker
from tests.test_transports import needs_sshd, sshd  # noqa: F401  (fixture)

HAS_ANSIBLE = ansible_runner.binary("ansible-playbook") is not None or os.path.exists("/tmp/venv/bin/ansible-playbook")


@needs_sshd
@pytest.mark.skipif(not HAS_ANSIBLE, reason="ansible-core não instalado")
def test_onboarding_with_the_default_playbook_engine_over_real_ssh_password(app, tenant, alpha_admin, sshd):
    app.config.update(ANSIBLE_ENABLED=True, UPDATE_ENGINE="auto", ANSIBLE_SSH_ACCEPT_NEW=True)
    r = alpha_admin.post("/onboarding", data={"host": "127.0.0.1", "name": "srv-ans", "os_family": "linux", "mode": "agentless", "username": sshd["user"],
                                              "password": "Senha-Teste-1", "port": str(sshd["port"])})
    assert "Ligação OK" in r.data.decode()
    with app.app_context():
        a = Asset.query.filter_by(name="srv-ans").one()
        w = Worker(app)
        w._run_ansible_tasks(db.session.get(Tenant, a.tenant_id))
        w._pool.shutdown(wait=True)
        res = {t.type: (t.status, (t.output or "")[:600]) for t in Task.query.filter_by(asset_id=a.id)}
        assert res["inventory"][0] == "succeeded", res["inventory"]
        assert AssetSoftware.query.filter_by(asset_id=a.id).count() > 10
        assert res["update_scan"][0] == "succeeded", res["update_scan"]


@needs_sshd
@pytest.mark.skipif(not HAS_ANSIBLE, reason="ansible-core não instalado")
def test_validation_and_simulation_work_for_a_non_root_ssh_user(app, tenant, alpha_admin, sshd):
    """Validação (playbook) e simulação (script) só leem: têm de funcionar sem root; a instalação, essa, diz claramente que precisa de root."""
    import json
    import time
    app.config.update(ANSIBLE_ENABLED=True, UPDATE_ENGINE="auto", ANSIBLE_SSH_ACCEPT_NEW=True)
    alpha_admin.post("/onboarding", data={"host": "127.0.0.1", "name": "srv-ans2", "os_family": "linux", "mode": "agentless", "username": sshd["user"],
                                          "password": "Senha-Teste-1", "port": str(sshd["port"])})
    with app.app_context():
        a = Asset.query.filter_by(name="srv-ans2").one()

        def run(ttype, payload):
            t = Task(tenant_id=a.tenant_id, type=ttype, asset_id=a.id, mode="ansible", status="queued", payload=json.dumps(payload))
            db.session.add(t)
            db.session.flush()
            return ansible_runner.run_task(t)
        val = run("validate", {"software": "bash", "patched_at_epoch": int(time.time()) - 60, "patch": {"package": "bash", "version_fixed": "1.0"}})
        assert val["status"] == "succeeded" and val["checks"]["patch_installed"] is True, val.get("output")
        sim = run("simulate", {"package": "bash", "installer": "apt"})
        assert sim["status"] == "succeeded" and sim["predicted"]["version_before"], sim.get("output")
        inst = run("patch", {"package": "bash", "installer": "apt", "reboot_policy": "none"})
        assert inst["status"] == "failed" and "não é root" in inst["output"], inst["output"]

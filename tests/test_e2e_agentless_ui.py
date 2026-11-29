"""Fluxo completo sem agente como o utilizador o faz (interface + worker), contra um SSH real: credencial → ativo → testar ligação → inventário."""
from __future__ import annotations

import re

from omxpatch.extensions import db
from omxpatch.models import Asset, AssetSoftware, Task
from omxpatch.worker import Worker
from tests.test_transports import needs_sshd, sshd  # noqa: F401  (fixture)


def _drain(app, tenant):
    w = Worker(app)
    w._run_ansible_tasks(tenant)
    w._pool.shutdown(wait=True)


@needs_sshd
def test_linux_full_flow_through_the_ui(app, tenant, alpha_admin, sshd):
    app.config.update(ANSIBLE_ENABLED=False, ANSIBLE_SSH_ACCEPT_NEW=True)
    r = alpha_admin.post("/ansible/credentials", data={"name": "ssh-lab", "kind": "password", "username": sshd["user"], "password": "Senha-Teste-1", "ssh_accept_new": "on"})
    assert r.status_code in (302, 200)
    from omxpatch.models import AnsibleCredential
    with app.app_context():
        cid = AnsibleCredential.query.filter_by(name="ssh-lab").one().id
    r = alpha_admin.post("/assets/new", data={"uid": "lin-ui", "name": "lin-ui", "ip": "127.0.0.1", "os_family": "linux", "connection": "ansible", "credential_id": str(cid),
                                              "ansible_user": sshd["user"], "ansible_port": str(sshd["port"]), "kind": "server"})
    assert r.status_code in (302, 200), r.data[:300]
    with app.app_context():
        a = Asset.query.filter_by(uid="lin-ui").one()
        aid = a.id
        assert a.connection == "ansible" and a.credential_id == cid and a.ansible_port == sshd["port"] and a.managed
    assert b"lin-ui" in alpha_admin.get("/ansible").data
    t = alpha_admin.post(f"/ansible/test/{aid}").data.decode()
    print("TESTE:", re.sub(r"<[^>]+>", " ", t)[:900])
    assert "✘" not in t and "Autenticação SSH" in t and "Ligação OK" in t
    assert b"lin-ui" in alpha_admin.get("/ansible").data                      # continua listado depois do teste
    alpha_admin.post(f"/assets/{aid}/inventory")
    with app.app_context():
        t0 = Task.query.filter_by(asset_id=aid, type="inventory").one()
        assert t0.mode == "ansible" and t0.status == "queued"
        from omxpatch.models import Tenant
        _drain(app, Tenant.query.get(t0.tenant_id))
        db.session.refresh(t0)
        print("TAREFA:", t0.status, (t0.output or "")[:300])
        assert t0.status == "succeeded"
        a = db.session.get(Asset, aid)
        assert a.connection == "ansible" and AssetSoftware.query.filter_by(asset_id=aid).count() > 10 and a.os_name
    assert b"lin-ui" in alpha_admin.get("/ansible").data                      # e continua depois do inventário
    page = alpha_admin.get(f"/assets/{aid}").data.decode()
    assert "Software (0)" not in page

"""Inventário sem agente e sem Ansible: SSH real (Linux), WMI (script PowerShell) e tarefas que nunca ficam presas «Em fila»."""
from __future__ import annotations

import json

from omxpatch.connectors import store
from omxpatch.engine import ansible_runner, deploy, native_exec
from omxpatch.extensions import db
from omxpatch.models import AnsibleCredential, Asset, AssetSoftware, Task
from omxpatch.worker import Worker
from tests.test_transports import needs_sshd, sshd  # noqa: F401  (fixture)


def _asset(tenant, name, user="u", password="p", **kw):
    c = AnsibleCredential(tenant_id=tenant.id, name=f"c-{name}", kind="password", username=user, secret=store.encrypt_json({"password": password, "opts": {}}))
    db.session.add(c)
    db.session.flush()
    a = Asset(tenant_id=tenant.id, uid=name, name=name, connection="ansible", managed=True, credential_id=c.id, **kw)
    db.session.add(a)
    db.session.flush()
    return a


def _task(a, ttype="inventory"):
    t = Task(tenant_id=a.tenant_id, type=ttype, asset_id=a.id, mode="ansible", status="queued", payload="{}")
    db.session.add(t)
    db.session.flush()
    return t


@needs_sshd
def test_linux_inventory_over_real_ssh_without_ansible(app, tenant, sshd):
    with app.app_context():
        app.config["ANSIBLE_ENABLED"] = False                                   # sem Ansible: tem de funcionar na mesma
        a = _asset(tenant, "lin1", user=sshd["user"], password="Senha-Teste-1", os_family="linux", ip="127.0.0.1", ansible_port=sshd["port"])
        t = _task(a)
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded", rep["output"]
        assert rep["os_name"].strip() and len(rep["software"]) > 10 and rep["hardware"]["cpu_count"] >= 1 and "sem agente" in rep["output"]
        deploy.complete_task(t, rep)
        assert t.status == "succeeded" and AssetSoftware.query.filter_by(asset_id=a.id).count() > 10
        assert db.session.get(Asset, a.id).os_name


@needs_sshd
def test_wrong_password_fails_with_actionable_message(app, tenant, sshd):
    with app.app_context():
        a = _asset(tenant, "lin2", user=sshd["user"], password="errada", os_family="linux", ip="127.0.0.1", ansible_port=sshd["port"])
        rep = ansible_runner.run_task(_task(a))
        assert rep["status"] == "failed" and "Autenticação recusada" in rep["output"]
        b = _asset(tenant, "lin3", user=sshd["user"], password="x", os_family="linux", ip="127.0.0.1", ansible_port=1)
        rep = ansible_runner.run_task(_task(b))
        assert rep["status"] == "failed" and "22" in rep["output"] or "Sem ligação" in rep["output"]


def test_posix_parser_linux_and_macos():
    out = ("@@os\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n@@host\nsrv.corp\n@@arch\nx86_64\n@@cpu\n4\n@@mem\nMemTotal:       16384000 kB\n"
           "@@net\n1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.7 uid 0\n2: eth0    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n@@reboot\nyes\n@@boot\n2026-11-01 08:00:00\n"
           "@@ports\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 511 *:8443 *:*\n@@sw\nopenssl\t3.0.13\nbash\t5.2\n\n@@end\n")
    r = native_exec.parse_posix(out)
    assert (r["os_name"], r["fqdn"], r["ip"], r["mac"], r["reboot_pending"]) == ("Ubuntu 24.04", "srv.corp", "10.0.0.7", "aa:bb:cc:dd:ee:ff", True)
    assert r["open_ports"] == [22, 8443] and r["software"] == [{"name": "openssl", "version": "3.0.13"}, {"name": "bash", "version": "5.2"}]
    assert r["hardware"] == {"cpu_count": 4, "ram_gb": 15.6, "arch": "x86_64"} and r["last_boot"] == "2026-11-01T08:00:00"
    mac = native_exec.parse_posix("@@os\nProductName:\t\tmacOS\nProductVersion:\t14.5\n@@sw\nSafari\t17.5\n@@end\n")
    assert mac["os_family"] == "macos" and mac["os_name"] == "macOS 14.5" and mac["software"][0]["name"] == "Safari"


class FakeWin:
    """Transporte WMI simulado: guarda o script copiado e devolve o JSON que o PowerShell escreveria."""
    def __init__(self, payload):
        self.payload, self.files, self.cmds = payload, {}, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def put(self, local, remote):
        self.files[remote] = open(local, "rb").read()

    def run(self, cmd, stdin=None, timeout=300):
        from omxpatch.transports import Result
        self.cmds.append(cmd)
        return Result(0)

    def get(self, remote):
        return self.payload


def test_windows_inventory_script_and_parsing(app, tenant, monkeypatch):
    payload = ("﻿" + json.dumps({"status": "succeeded", "os_name": "Microsoft Windows Server 2022", "os_version": "10.0.20348", "fqdn": "srv.corp", "ip": "10.0.0.9",
                                     "reboot_pending": False, "hotfixes": "KB5031234", "software": {"name": "7-Zip", "version": "23.01", "vendor": "Igor Pavlov"},
                                     "open_ports": 445, "hardware": {"cpu_count": 8, "ram_gb": 32.0, "arch": "64-bit"}})).encode("utf-8")
    fake = FakeWin(payload)
    from omxpatch.engine import agent_deploy
    with app.app_context():
        a = _asset(tenant, "win1", os_family="windows", ip="10.0.0.9")
        monkeypatch.setattr(agent_deploy, "_conn", lambda asset: ("wmi", {}))
        monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: fake)
        rep = native_exec.run(_task(a))
        assert rep["status"] == "succeeded" and rep["software"] == [{"name": "7-Zip", "version": "23.01", "vendor": "Igor Pavlov"}]   # um só item: JSON sem lista
        assert rep["hotfixes"] == ["KB5031234"] and rep["open_ports"] == [445] and rep["os_family"] == "windows"
        script = next(iter(fake.files.values()))
        assert script.startswith(b"\xef\xbb\xbf") and b"Get-HotFix" in script and b"Uninstall" in script and b"omx-inv-" in script and b"@@OUT@@" not in script
        assert any(c.startswith("powershell -NoProfile -ExecutionPolicy Bypass -File") for c in fake.cmds) and any(c.startswith("del /f") for c in fake.cmds)


def test_missing_ansible_never_leaves_tasks_queued_forever(app, tenant, monkeypatch):
    with app.app_context():
        app.config["ANSIBLE_ENABLED"] = False
        a = _asset(tenant, "lin9", os_family="linux", ip="127.0.0.1")
        patch_t, inv_t = _task(a, "control"), _task(a, "inventory")
        db.session.commit()
        w = Worker(app)
        started = []
        monkeypatch.setattr(w._pool, "submit", lambda fn, tid: started.append(tid))
        w._run_ansible_tasks(tenant)
        db.session.refresh(patch_t)
        db.session.refresh(inv_t)
        assert patch_t.status == "failed" and "Ansible está desativado" in patch_t.output and "ansible-doctor" in patch_t.output    # falha explicada, não fica em fila
        assert inv_t.status == "running" and started == [inv_t.id]                                                                   # o inventário avança sem Ansible


def test_agentless_inventory_keeps_the_asset_in_the_ansible_panel(app, tenant, alpha_admin):
    """Causa do desaparecimento: o inventário sem agente mudava a ligação do ativo para «agent» e as tarefas seguintes ficavam em fila."""
    from omxpatch.engine import inventory
    with app.app_context():
        a = _asset(tenant, "lin-keep", os_family="linux", ip="10.1.1.1")
        inventory.ingest_inventory(tenant, a, {"status": "succeeded", "os_name": "Ubuntu 24.04", "software": [{"name": "openssl", "version": "3.0"}], "ip": "10.1.1.1"})
        db.session.commit()
        b = db.session.get(Asset, a.id)
        assert b.connection == "ansible" and b.source != "agent" and b.managed and b.os_name == "Ubuntu 24.04" and AssetSoftware.query.filter_by(asset_id=a.id).count() == 1
        aid = a.id
    assert b"lin-keep" in alpha_admin.get("/ansible").data                           # continua no painel do Ansible
    alpha_admin.post(f"/assets/{aid}/inventory")
    with app.app_context():
        t = Task.query.filter_by(asset_id=aid, type="inventory").order_by(Task.id.desc()).first()
        assert t.mode == "ansible" and t.status == "queued"                          # a tarefa seguinte vai para o motor sem agente, não fica à espera de agente
    # com agente ativo, o inventário continua a passar o ativo a «agent»
    with app.app_context():
        from omxpatch.models import Agent
        c = _asset(tenant, "lin-agent", os_family="linux")
        db.session.add(Agent(tenant_id=tenant.id, asset_id=c.id, key_hash="q" * 64, key_prefix="q", revoked=False))
        db.session.flush()
        inventory.ingest_inventory(tenant, c, {"status": "succeeded", "os_name": "Debian 12", "software": []})
        assert db.session.get(Asset, c.id).connection == "agent"


def test_migration_repairs_assets_already_flipped_to_agent(app, tenant):
    from sqlalchemy import text

    from omxpatch import migrations
    with app.app_context():
        flipped = _asset(tenant, "flip", os_family="linux", ip="10.2.2.2")
        real = Asset(tenant_id=tenant.id, uid="real-agent", name="real-agent", connection="agent", managed=True)
        db.session.add(real)
        db.session.flush()
        from omxpatch.models import Agent
        db.session.add(Agent(tenant_id=tenant.id, asset_id=real.id, key_hash="r" * 64, key_prefix="r", revoked=False))
        flipped.connection = "agent"                                                  # estado deixado pelo defeito
        stuck = Task(tenant_id=tenant.id, type="inventory", asset_id=flipped.id, mode="agent", status="queued", payload="{}")
        other = Task(tenant_id=tenant.id, type="inventory", asset_id=real.id, mode="agent", status="queued", payload="{}")
        db.session.add_all([stuck, other])
        db.session.commit()
        with db.engine.begin() as conn:
            migrations._m0003_repair_agentless_assets(conn)
        db.session.expire_all()
        assert db.session.get(Asset, flipped.id).connection == "ansible" and db.session.get(Task, stuck.id).mode == "ansible"
        assert db.session.get(Asset, real.id).connection == "agent" and db.session.get(Task, other.id).mode == "agent"      # quem tem agente fica como está
        assert db.session.execute(text("select count(*) from schema_migrations where id='0003_repair_agentless_assets'")).scalar() >= 0


APT_SIM = ("Reading package lists...\nInst openssl [3.0.13-0ubuntu3] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n"
           "Inst vim [9.1.0-1] (9.1.0-2 Ubuntu:24.04/noble-updates [amd64])\n")


class FakeLinux:
    """Transporte SSH simulado com apt: responde aos comandos que o analisador do agente emite."""
    def __init__(self, root=True, sudo=True):
        self.root, self.sudo, self.cmds = root, sudo, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def run(self, cmd, stdin=None, timeout=300):
        from omxpatch.transports import Result
        self.cmds.append(cmd)
        if cmd == "id -u":
            return Result(0, b"0\n" if self.root else b"1000\n")
        if cmd == "sudo -n true":
            return Result(0 if self.sudo else 1)
        if cmd.startswith("command -v"):
            return Result(0 if "apt-get" in cmd or "apt-cache" in cmd else 1)
        if "dist-upgrade" in cmd and "-s" in cmd.split():
            return Result(0, APT_SIM.encode())
        return Result(0, b"")


def test_update_scan_without_agent_over_ssh_records_updates(app, tenant, monkeypatch):
    from omxpatch.engine import agent_deploy
    from omxpatch.models import AvailableUpdate
    with app.app_context():
        a = _asset(tenant, "lin-up", os_family="linux", ip="10.3.3.3")
        fake = FakeLinux(root=False, sudo=True)
        monkeypatch.setattr(agent_deploy, "_conn", lambda asset: ("ssh", {}))
        monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: fake)
        t = _task(a, "update_scan")
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded" and rep["updates"] == 2, rep
        rows = AvailableUpdate.query.filter_by(asset_id=a.id).all()
        assert {r.name for r in rows} == {"openssl", "vim"} and any(r.category == "security" for r in rows)
        assert any(c.startswith("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get update") for c in fake.cmds)       # root via sudo para atualizar as listas
        # sem root nem sudo: avisa e não tenta atualizar as listas
        a2 = _asset(tenant, "lin-up2", os_family="linux", ip="10.3.3.4")
        fake2 = FakeLinux(root=False, sudo=False)
        monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: fake2)
        rep2 = ansible_runner.run_task(_task(a2, "update_scan"))
        assert rep2["status"] == "succeeded" and "sem root nem sudo" in rep2["output"] and not any("apt-get update" in c for c in fake2.cmds)


def test_update_scan_windows_uses_the_wua_script_over_wmi(app, tenant, monkeypatch):
    from omxpatch.engine import agent_deploy
    from omxpatch.models import AvailableUpdate
    payload = json.dumps([{"id": "u1", "rev": 200, "title": "2024-05 Cumulative Update (KB5037771)", "kb": "5037771", "severity": "Critical", "cves": ["CVE-2024-30051"],
                           "size": 123456, "reboot": True, "eula": True, "categories": ["Security Updates"]}]).encode()
    fake = FakeWin(payload)
    with app.app_context():
        a = _asset(tenant, "win-up", os_family="windows", ip="10.4.4.4")
        monkeypatch.setattr(agent_deploy, "_conn", lambda asset: ("wmi", {}))
        monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: fake)
        rep = ansible_runner.run_task(_task(a, "update_scan"))
        assert rep["status"] == "succeeded" and rep["updates"] == 1, rep
        u = AvailableUpdate.query.filter_by(asset_id=a.id).one()
        assert u.name.startswith("2024-05") and u.category == "security" and u.severity == "critical"
        script = next(iter(fake.files.values()))
        assert b"Microsoft.Update.Session" in script and b"$OutFile = 'C:\\Windows\\Temp\\omx-wua-" in script
        bad = FakeWin(b"")
        monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: bad)
        b = _asset(tenant, "win-up2", os_family="windows", ip="10.4.4.5")
        rep = ansible_runner.run_task(_task(b, "update_scan"))
        assert rep["status"] == "failed" and "Windows Update" in rep["output"]


def test_asset_page_button_creates_native_update_scan(app, tenant, alpha_admin):
    with app.app_context():
        a = _asset(tenant, "lin-btn", os_family="linux", ip="10.5.5.5")
        a.connection = "ansible"
        db.session.commit()
        aid = a.id
    assert "Descobrir atualizações (sem agente)" in alpha_admin.get(f"/assets/{aid}").data.decode()
    alpha_admin.post(f"/assets/{aid}/updates-scan")
    with app.app_context():
        t = Task.query.filter_by(asset_id=aid, type="update_scan").one()
        assert t.mode == "ansible" and t.status == "queued"


def test_connection_address_is_never_replaced_by_the_discovered_external_fqdn(app, tenant):
    """Defeito: depois do inventário o servidor passava a ligar-se ao FQDN externo declarado pelo equipamento, em vez do IP interno."""
    from omxpatch.engine import ansible_engine as eng, inventory
    with app.app_context():
        a = _asset(tenant, "addr1", os_family="linux", ip="10.69.131.240")
        assert eng.build_inventory([a])["all"]["hosts"][f"asset{a.id}"]["ansible_host"] == "10.69.131.240"
        inventory.ingest_inventory(tenant, a, {"status": "succeeded", "os_name": "CentOS 7", "fqdn": "passmanager.oramix.site", "ip": "10.69.131.240", "software": []})
        db.session.commit()
        b = db.session.get(Asset, a.id)
        assert b.fqdn == "passmanager.oramix.site" and b.address == "10.69.131.240"                            # o FQDN fica como informação, não como destino
        assert eng.build_inventory([b])["all"]["hosts"][f"asset{b.id}"]["ansible_host"] == "10.69.131.240"
        b.connect_address = "srv-interno.lan"                                                                    # o administrador pode fixar o destino
        assert eng.build_inventory([b])["all"]["hosts"][f"asset{b.id}"]["ansible_host"] == "srv-interno.lan"
        inventory.ingest_inventory(tenant, b, {"status": "succeeded", "fqdn": "outro.externo.site", "ip": "192.0.2.9", "software": []})
        assert db.session.get(Asset, a.id).address == "srv-interno.lan"                                         # a descoberta não o reescreve
        only_name = Asset(tenant_id=tenant.id, uid="n", name="so-nome", connection="ansible", managed=True)
        assert only_name.address == "so-nome"


def test_onboarding_records_the_address_typed_by_the_user(app, tenant, alpha_admin):
    alpha_admin.post("/onboarding", data={"host": "10.69.131.77", "os_family": "linux", "mode": "agentless", "username": "x", "password": "y", "port": "1"})
    with app.app_context():
        a = Asset.query.filter_by(uid="10.69.131.77").one()
        assert a.connect_address == "10.69.131.77" and a.address == "10.69.131.77"
    assert "Endereço de ligação" in alpha_admin.get(f"/assets/{a.id}/edit").data.decode()

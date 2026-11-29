"""Firewalls e equipamentos de rede por SSH (por omissão): versão, configuração com cópia cifrada e alterações, upgrade com salvaguardas."""
from __future__ import annotations

import json

import pytest

from omxpatch.engine import agent_deploy, ansible_engine as eng, ansible_runner, deploy, native_net, netassess
from omxpatch.extensions import db
from omxpatch.models import Asset, NetConfigBackup, NetworkAssessment, Task
from omxpatch.transports import Result
from tests.test_native_inventory import _asset

FORTI_STATUS = ("Version: FortiGate-60F v7.2.5,build1517,230502 (GA.M)\nVirus-DB: 92.0\nSerial-Number: FGT60FTK20000000\nHostname: FGT-LAB\nOperation Mode: NAT\n")
FORTI_CFG = "config system global\n    set hostname \"FGT-LAB\"\n    set admin-sport 8443\nend\nconfig system admin\n    edit \"admin\"\n        set password ENC SH2xyz==\n    next\nend\n"
PAN_INFO = "hostname: PA-LAB\nip-address: 10.0.0.1\nmodel: PA-440\nserial: 0123456789\nsw-version: 10.2.3-h4\napp-version: 8800-8000\n"
PAN_SW = "Version     Filename                         Size   Released on           Downloaded\n10.2.4-h2   PanOS_vm-10.2.4-h2               500    2024/05/01 12:00:00   no\n10.2.3-h4   PanOS_vm-10.2.3-h4               500    2024/04/01 12:00:00   yes\n"


class FakeDev:
    """Equipamento de rede simulado por SSH: responde a comandos de consulta e aos passos do upgrade."""
    def __init__(self, kind="fortios", cfg=FORTI_CFG, fail_on=None, version=None):
        self.kind, self.cfg, self.fail_on, self.cmds = kind, cfg, fail_on, []
        self.version = version or ("7.2.5" if kind == "fortios" else "10.2.3-h4")

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def run(self, cmd, stdin=None, timeout=300):
        self.cmds.append(cmd)
        if self.fail_on and self.fail_on in cmd:
            return Result(1, b"", b"Error: command failed")
        if cmd == "get system status":
            return Result(0, FORTI_STATUS.replace("7.2.5", self.version).encode())
        if cmd == "show system info":
            return Result(0, PAN_INFO.replace("10.2.3-h4", self.version).encode())
        if cmd == "show full-configuration" or cmd == "show config running":
            return Result(0, self.cfg.encode())
        if cmd == "request system software check":
            return Result(0, PAN_SW.encode())
        if "software install version" in cmd:
            self.pending = cmd.rsplit(" ", 1)[1]
        if cmd == "request restart system":
            self.version = getattr(self, "pending", self.version)
            raise OSError("connection dropped")
        return Result(0, b"ok")


def _net(tenant, name, platform="fortios", kind="password"):
    a = _asset(tenant, name, ip="10.9.0.1")
    a.platform, a.kind, a.os_family = platform, "network", ""
    db.session.flush()
    return a


def _use(monkeypatch, dev):
    monkeypatch.setattr(agent_deploy, "_transport", lambda kind, v: dev)


def test_ssh_is_the_default_for_firewalls_with_password_or_key(app, tenant):
    a = _net(tenant, "fw1")
    v = eng.build_inventory([a])["all"]["hosts"][f"asset{a.id}"]
    assert v["ansible_connection"] == "ssh" and v["ansible_host"] == "10.9.0.1"          # antes: «local» (API)
    t = Task(tenant_id=tenant.id, type="net_assess", asset_id=a.id, mode="ansible", payload="{}")
    db.session.add(t)
    db.session.flush()
    assert native_net.supports(t)
    from omxpatch.connectors import store
    from omxpatch.models import AnsibleCredential
    api = AnsibleCredential(tenant_id=tenant.id, name="tok", kind="api_token", secret=store.encrypt_json({"api_token": "T", "opts": {}}))
    db.session.add(api)
    db.session.flush()
    a.credential_id = api.id
    assert eng.build_inventory([a])["all"]["hosts"][f"asset{a.id}"]["ansible_connection"] == "local" and not native_net.supports(t)       # token de API: caminho antigo


@pytest.mark.parametrize("platform,out,version,model", [("fortios", FORTI_STATUS, "7.2.5", "FortiGate-60F"), ("panos", PAN_INFO, "10.2.3-h4", "PA-440")])
def test_cli_parsers_for_fortios_and_panos(platform, out, version, model):
    facts = netassess.PARSERS[platform]({"cli": out, "software": PAN_SW})
    assert facts["version"] == version and facts["model"] == model and facts["serial"]
    if platform == "panos":
        assert "10.2.4-h2" in facts["available"]


def test_assessment_collects_version_and_stores_encrypted_config_with_change_detection(app, tenant, monkeypatch):
    with app.app_context():
        a = _net(tenant, "fw2")
        dev = FakeDev()
        _use(monkeypatch, dev)

        def go():
            t = Task(tenant_id=tenant.id, type="net_assess", asset_id=a.id, mode="ansible", status="queued", payload=json.dumps({"op": "network", "mode": "assess"}))
            db.session.add(t)
            db.session.flush()
            rep = ansible_runner.run_task(t)
            deploy.complete_task(t, rep)
            return t, rep
        t, rep = go()
        assert rep["status"] == "succeeded" and "primeira cópia" in rep["output"] and dev.cmds[:2] == ["get system status", "show full-configuration"]
        na = NetworkAssessment.query.filter_by(asset_id=a.id).one()
        assert na.version == "7.2.5" and na.model == "FortiGate-60F" and db.session.get(Asset, a.id).os_version == "7.2.5"
        row = NetConfigBackup.query.filter_by(asset_id=a.id).one()
        assert "ENC SH2xyz" not in row.content and "admin-sport" not in row.content and row.lines > 5          # cifrada: nada em claro na base de dados
        _, rep2 = go()
        assert "sem alterações" in rep2["output"]
        dev.cfg = FORTI_CFG.replace("8443", "9443") + "config system dns\nend\n"
        _, rep3 = go()
        assert "linha(s) alterada(s)" in rep3["output"] and NetConfigBackup.query.filter_by(asset_id=a.id).order_by(NetConfigBackup.id.desc()).first().changed_lines >= 3


def test_assessment_failure_is_explicit(app, tenant, monkeypatch):
    with app.app_context():
        a = _net(tenant, "fw3")
        dev = FakeDev(fail_on="show full-configuration")
        _use(monkeypatch, dev)
        t = Task(tenant_id=tenant.id, type="net_assess", asset_id=a.id, mode="ansible", status="queued", payload="{}")
        db.session.add(t)
        db.session.flush()
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded" and "permissão de leitura da configuração" in rep["output"]          # versão lida; configuração não: avisa
        from omxpatch.transports import AuthError

        def boom(kind, v):
            raise AuthError("recusada")
        monkeypatch.setattr(agent_deploy, "_transport", boom)
        assert "Configuração de ligação inválida" in ansible_runner.run_task(t)["output"]


def test_upgrade_plan_validation_and_builtin_panos_flow(app, tenant):
    with app.app_context():
        pa, fg = _net(tenant, "pa1", "panos"), _net(tenant, "fg1", "fortios")
        pl = native_net.plan(pa, "10.2.4-h2")
        assert pl["builtin"] and pl["steps"] == ["request system software download version 10.2.4-h2", "request system software install version 10.2.4-h2", "request restart system"]
        with pytest.raises(ValueError, match="não há fluxo de upgrade embutido"):
            native_net.plan(fg, "7.2.6")                                                      # FortiGate: só com passos validados pelo administrador
        assert native_net.plan(fg, "7.2.6", ["execute upgrade {v}"])["steps"] == ["execute upgrade 7.2.6"]
        for bad in ("x; reboot", "a | b", "$(id)", "a`b`", "a\nb"):
            with pytest.raises(ValueError, match="inválido"):
                native_net.plan(fg, "7.2.6", [bad])
        with pytest.raises(ValueError, match="Versão de destino inválida"):
            native_net.plan(pa, "10.2; rm")


def test_upgrade_is_gated_dry_run_first_and_needs_typed_confirmation(app, tenant):
    with app.app_context():
        pa = _net(tenant, "pa2", "panos")
        app.config["NETUPGRADE_ENABLED"] = False
        eng.create_job(tenant, None, "network_upgrade", [pa.id], "assess", {"target_version": "10.2.4-h2"})          # plano (simulação): permitido mesmo desligado
        with pytest.raises(eng.EngineError, match="Faça primeiro"):
            eng.create_job(tenant, None, "network_upgrade", [pa.id], "apply", {"target_version": "10.2.4-h2", "confirm_ok": True, "confirm_word": "ATUALIZAR"})
        plan_task = Task.query.filter_by(asset_id=pa.id, type="net_upgrade").one()
        plan_task.status, plan_task.finished_at = "succeeded", __import__("omxpatch.models", fromlist=["utcnow"]).utcnow()
        db.session.flush()
        with pytest.raises(eng.EngineError, match="desativados"):
            eng.create_job(tenant, None, "network_upgrade", [pa.id], "apply", {"target_version": "10.2.4-h2", "confirm_ok": True, "confirm_word": "ATUALIZAR"})
        app.config["NETUPGRADE_ENABLED"] = True
        with pytest.raises(eng.EngineError, match="ATUALIZAR"):
            eng.create_job(tenant, None, "network_upgrade", [pa.id], "apply", {"target_version": "10.2.4-h2", "confirm_ok": True, "confirm_word": "sim"})
        (t,) = eng.create_job(tenant, None, "network_upgrade", [pa.id], "apply", {"target_version": "10.2.4-h2", "confirm_ok": True, "confirm_word": "ATUALIZAR"})
        assert t.type == "net_upgrade" and t.payload_data["mode"] == "apply" and t.payload_data["target_version"] == "10.2.4-h2"


def test_upgrade_runs_backup_steps_reboot_and_verifies_the_version(app, tenant, monkeypatch):
    monkeypatch.setattr(native_net.time, "sleep", lambda s: None)
    with app.app_context():
        app.config["NETUPGRADE_ENABLED"] = True
        pa = _net(tenant, "pa3", "panos")
        dev = FakeDev("panos", cfg="<config/>\n")
        _use(monkeypatch, dev)
        t = Task(tenant_id=tenant.id, type="net_upgrade", asset_id=pa.id, mode="ansible", status="running", payload=json.dumps({"mode": "apply", "target_version": "10.2.4-h2"}))
        db.session.add(t)
        db.session.flush()
        rep = native_net.run_upgrade(t, poll_s=0, reboot_timeout_s=5)
        assert rep["status"] == "succeeded" and rep["installed_version"] == "10.2.4-h2", rep["output"]
        assert dev.cmds.index("show config running") < dev.cmds.index("request system software download version 10.2.4-h2") < dev.cmds.index("request restart system")      # backup antes de tudo
        assert NetConfigBackup.query.filter_by(asset_id=pa.id).count() >= 1 and "Cópia de segurança" in rep["output"]
        assert db.session.get(Asset, pa.id).os_version == "10.2.4-h2"


def test_upgrade_aborts_on_first_failed_step_and_refuses_without_backup_or_flag(app, tenant, monkeypatch):
    monkeypatch.setattr(native_net.time, "sleep", lambda s: None)
    with app.app_context():
        pa = _net(tenant, "pa4", "panos")

        def mk(payload):
            t = Task(tenant_id=tenant.id, type="net_upgrade", asset_id=pa.id, mode="ansible", status="running", payload=json.dumps(payload))
            db.session.add(t)
            db.session.flush()
            return t
        app.config["NETUPGRADE_ENABLED"] = False
        assert "desativados" in native_net.run_upgrade(mk({"mode": "apply", "target_version": "10.2.4"}))["output"]
        app.config["NETUPGRADE_ENABLED"] = True
        dev = FakeDev("panos", cfg="<config/>\n", fail_on="software install")
        _use(monkeypatch, dev)
        r = native_net.run_upgrade(mk({"mode": "apply", "target_version": "10.2.4-h2"}), poll_s=0, reboot_timeout_s=2)
        assert r["status"] == "failed" and "Passo 2 falhou" in r["output"] and "request restart system" not in dev.cmds                 # nunca reinicia depois de uma falha
        nobk = FakeDev("panos", cfg="")
        _use(monkeypatch, nobk)
        r = native_net.run_upgrade(mk({"mode": "apply", "target_version": "10.2.4-h2"}), poll_s=0, reboot_timeout_s=2)
        assert r["status"] == "failed" and "Cópia de segurança da configuração falhou" in r["output"] and not any("software download" in c or "software install" in c for c in nobk.cmds)
        plan = native_net.run_upgrade(mk({"mode": "assess", "target_version": "10.2.4-h2"}))
        assert plan["status"] == "succeeded" and plan["mode"] == "plan" and "PLANO (nada foi executado)" in plan["output"]
        wrong = FakeDev("panos", cfg="<config/>\n", version="10.2.3-h4")                                                              # reinicia mas a versão não mudou
        wrong.run = lambda cmd, stdin=None, timeout=300, _o=wrong.run: Result(0, b"ok") if "software install" in cmd or "software download" in cmd else (_ for _ in ()).throw(OSError("drop")) if cmd == "request restart system" else _o(cmd)
        _use(monkeypatch, wrong)
        r = native_net.run_upgrade(mk({"mode": "apply", "target_version": "10.2.4-h2"}), poll_s=0, reboot_timeout_s=1)
        assert r["status"] == "failed" and "versão esperada não foi confirmada" in r["output"]


def test_pipeline_schedules_network_assessment_for_ssh_devices_only(app, tenant):
    from omxpatch.engine import pipeline
    with app.app_context():
        a = _net(tenant, "fw5")
        a.managed = True
        assert pipeline.schedule(tenant) >= 1
        t = Task.query.filter_by(asset_id=a.id, type="net_assess").one()
        assert t.mode == "ansible" and t.status == "queued"
        assert pipeline.schedule(tenant, only_ids=[a.id]) == 0                         # já em fila


def test_onboarding_accepts_a_firewall_platform(app, tenant, alpha_admin):
    page = alpha_admin.get("/onboarding").data.decode()
    assert 'name="platform"' in page and "Fortinet FortiGate" in page
    alpha_admin.post("/onboarding", data={"host": "10.69.0.9", "platform": "fortios", "mode": "agentless", "username": "admin", "password": "x", "port": "1", "os_family": "linux"})
    a = Asset.query.filter_by(uid="10.69.0.9").one()
    assert a.platform == "fortios" and a.kind == "network" and a.connect_address == "10.69.0.9"

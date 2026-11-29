"""Scripts antes/depois da instalação: desativados por omissão, só administradores, pré falha = não instala, pós falha = aviso; sem agente e agente."""
from __future__ import annotations

import json

import pytest

from omxpatch.engine import ansible_runner, deploy
from omxpatch.extensions import db
from omxpatch.models import Campaign, Patch, Task
from omxpatch.transports import Result
from tests.test_native_inventory import _asset
from tests.test_native_patch import FakeApt, FakeWinPatch, _task, _use


class ScriptApt(FakeApt):
    def __init__(self, *a, fail_pre=False, fail_post=False, **k):
        super().__init__(*a, **k)
        self.fail_pre, self.fail_post, self.order = fail_pre, fail_post, []

    def run(self, cmd, stdin=None, timeout=300):
        if "sh -c" in cmd and "PRE-OK" in cmd:
            self.order.append("pre")
            return Result(1 if self.fail_pre else 0, b"pre falhou" if self.fail_pre else b"preparado")
        if "sh -c" in cmd and "POST-OK" in cmd:
            self.order.append("post")
            return Result(3 if self.fail_post else 0, b"post falhou" if self.fail_post else b"servico reiniciado")
        if "--only-upgrade" in cmd and "-s " not in cmd and "install" in cmd:
            self.order.append("install")
        return super().run(cmd, stdin, timeout)


def _patch(tenant, uid="apt:openssl:s"):
    p = Patch(tenant_id=tenant.id, patch_uid=uid, title="openssl", os_family="linux", installer="apt", package_name="openssl", severity="high", status="approved")
    db.session.add(p)
    db.session.flush()
    return p


def test_scripts_are_disabled_by_default_and_validated(app, tenant):
    with app.app_context():
        a = _asset(tenant, "l-s1", os_family="linux", ip="10.6.0.1")
        a.managed = True
        p = _patch(tenant)
        app.config["PATCH_SCRIPTS_ENABLED"] = False
        with pytest.raises(deploy.PatchBlocked, match="desativados"):
            deploy.create_campaign(tenant, p, "c", {}, pre_script="echo PRE-OK")
        c = deploy.create_campaign(tenant, p, "sem scripts", {})                       # sem scripts: tudo como antes
        assert c.pre_script == "" and c.post_script == ""
        app.config["PATCH_SCRIPTS_ENABLED"] = True
        with pytest.raises(deploy.PatchBlocked, match="4000"):
            deploy.create_campaign(tenant, p, "c", {}, post_script="x" * 4001)
        with pytest.raises(deploy.PatchBlocked, match="nulos"):
            deploy.create_campaign(tenant, p, "c", {}, pre_script="a\x00b")
        c = deploy.create_campaign(tenant, p, "com scripts", {}, pre_script="echo PRE-OK\r\n", post_script="echo POST-OK")
        assert c.pre_script == "echo PRE-OK" and deploy.patch_payload(c, p, a)["post_script"] == "echo POST-OK"


def test_linux_pre_then_install_then_post_in_order(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l-s2", os_family="linux", ip="10.6.0.2")
        fake = ScriptApt()
        _use(monkeypatch, fake)
        t = _task(a, "patch", {"installer": "apt", "package": "openssl", "pre_script": "echo PRE-OK", "post_script": "echo POST-OK"})
        r = ansible_runner.run_task(t)
        assert r["status"] == "succeeded" and fake.order == ["pre", "install", "post"], (fake.order, r)
        assert "Pré-script ok" in r["output"] and "Pós-script ok" in r["output"] and r["post_script_ok"] is True


def test_failing_pre_script_blocks_the_install_and_failing_post_is_only_a_warning(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l-s3", os_family="linux", ip="10.6.0.3")
        fake = ScriptApt(fail_pre=True)
        _use(monkeypatch, fake)
        r = ansible_runner.run_task(_task(a, "patch", {"installer": "apt", "package": "openssl", "pre_script": "echo PRE-OK", "post_script": "echo POST-OK"}))
        assert r["status"] == "failed" and r["pre_script_failed"] and "NÃO foi instalado" in r["output"] and fake.order == ["pre"] and fake.ver["openssl"] == "3.0.13-1"
        fake = ScriptApt(fail_post=True)
        _use(monkeypatch, fake)
        r = ansible_runner.run_task(_task(a, "patch", {"installer": "apt", "package": "openssl", "post_script": "echo POST-OK"}))
        assert r["status"] == "succeeded" and r["post_script_ok"] is False and "Pós-script falhou (código 3)" in r["output"] and fake.ver["openssl"] == "3.0.13-4"


def test_windows_scripts_run_as_powershell_files(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "w-s", os_family="windows", ip="10.6.0.4")

        class W(FakeWinPatch):
            def run(self, cmd, stdin=None, timeout=300):
                if "omx-script-" in cmd and self.fail:
                    self.cmds.append(cmd)
                    return Result(5, b"falhou")
                return super().run(cmd, stdin, timeout)
        w = W({"status": "succeeded", "installed": [{"title": "KB5037771", "code": 2}], "message": "ok"})
        w.fail = False
        _use(monkeypatch, w, "wmi")
        monkeypatch.setattr("omxpatch.engine.native_patch.POLL_S", 0.01)
        r = ansible_runner.run_task(_task(a, "patch", {"installer": "wua", "uid": "KB5037771", "pre_script": "Stop-Service Spooler", "post_script": "Start-Service Spooler"}))
        assert r["status"] == "succeeded" and r["post_script_ok"] is True
        scripts = [v.decode("utf-8-sig") for k, v in w.files.items() if "omx-script-" in k]
        assert scripts == ["Stop-Service Spooler", "Start-Service Spooler"]
        w2 = W({"status": "succeeded", "installed": [], "message": ""})
        w2.fail = True
        _use(monkeypatch, w2, "wmi")
        r = ansible_runner.run_task(_task(a, "patch", {"installer": "wua", "uid": "KB5037771", "pre_script": "exit 5"}))
        assert r["status"] == "failed" and "NÃO foi instalado" in r["output"] and not any("schtasks /Create" in c for c in w2.cmds)


def test_ansible_only_path_refuses_scripts_instead_of_ignoring_them(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "w-s2", os_family="windows", ip="10.6.0.5")
        t = _task(a, "patch", {"installer": "winget", "package": "Git.Git", "pre_script": "echo x"})
        r = ansible_runner.run_task(t)
        assert r["status"] == "failed" and "NÃO foi aplicado" in r["output"]


def test_agent_runs_scripts_around_the_install(monkeypatch):
    from omxpatch_agent import executor
    from omxpatch_agent.runner import Result as R
    order = []
    monkeypatch.setattr(executor, "platform_family", lambda: "linux")

    def fake_run(cmd, timeout=300, **kw):
        order.append(cmd[2] if cmd[:2] == ["sh", "-c"] else "x")
        return R(7 if cmd[2] == "bad" else 0, "saída")
    monkeypatch.setattr(executor, "run", fake_run)
    ok = executor._with_scripts({"pre_script": "a", "post_script": "b"}, lambda: (order.append("install"), {"status": "succeeded", "output": "inst"})[1])
    assert order == ["a", "install", "b"] and ok["status"] == "succeeded" and ok["post_script_ok"] is True
    order.clear()
    bad = executor._with_scripts({"pre_script": "bad"}, lambda: order.append("install") or {"status": "succeeded"})
    assert bad["status"] == "failed" and order == ["bad"] and bad["pre_script_failed"]


def test_only_admins_can_set_scripts_in_the_form(app, tenant, alpha_admin):
    with app.app_context():
        app.config["PATCH_SCRIPTS_ENABLED"] = True
        a = _asset(tenant, "l-s9", os_family="linux", ip="10.6.0.9")
        a.managed = True
        pid = _patch(tenant, "apt:openssl:form").id
        db.session.commit()
    page = alpha_admin.get(f"/campaigns/new?patch_id={pid}").get_data(as_text=True)
    assert "Scripts antes/depois" in page
    r = alpha_admin.post("/campaigns/new", data={"patch_id": pid, "name": "x", "use_rings": "1", "pre_script": "echo PRE-OK", "os_family": "linux"})
    assert r.status_code == 302
    with app.app_context():
        assert Campaign.query.filter_by(name="x").one().pre_script == "echo PRE-OK"

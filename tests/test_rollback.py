"""Reverter patches: eligibilidade, tarefa criada, execução sem agente (apt/dnf/zypper, KB do Windows), agente e página."""
from __future__ import annotations

import json
import re

from omxpatch.engine import ansible_runner, deploy, native_patch, rollback
from omxpatch.extensions import db
from omxpatch.models import AvailableUpdate, Patch, Task
from omxpatch.transports import Result
from tests.test_native_inventory import _asset
from tests.test_native_patch import FakeApt, FakeWinPatch, _use


def _done_patch_task(asset, installer="apt", package="openssl", prev="3.0.13-1", status="succeeded"):
    n = Patch.query.count()
    p = Patch(tenant_id=asset.tenant_id, patch_uid=f"{installer}:{package}:{n}", title=package, installer=installer, package_name=package, os_family=asset.os_family, status="approved")
    db.session.add(p)
    db.session.flush()
    t = Task(tenant_id=asset.tenant_id, type="patch", asset_id=asset.id, patch_id=p.id, mode="ansible", status=status,
             payload=json.dumps({"package": package, "uid": package, "installer": installer, "reboot_policy": "none"}),
             result=json.dumps({"previous_version": prev, "installed_version": "x"}))
    db.session.add(t)
    db.session.flush()
    return t


class RollApt(FakeApt):
    def run(self, cmd, stdin=None, timeout=300):
        if "--allow-downgrades" in cmd:
            self.cmds.append(cmd)
            pkg, _, ver = cmd.replace(" 2>&1", "").split()[-1].partition("=")
            if ver == "9.9.9":
                return Result(100, b"E: Version '9.9.9' for 'openssl' was not found")
            self.ver[pkg.strip("'")] = ver.strip("'")
            return Result(0, b"Setting up (downgrade)")
        return super().run(cmd, stdin, timeout)


def test_eligibility_explains_every_refusal(app, tenant):
    with app.app_context():
        lin, win = _asset(tenant, "l1", os_family="linux", ip="10.4.0.1"), _asset(tenant, "w1", os_family="windows", ip="10.4.0.2")
        assert rollback.eligible(_done_patch_task(lin)) == (True, "")
        assert "versão anterior" in rollback.eligible(_done_patch_task(lin, prev=""))[1]
        assert "Só se revertem" in rollback.eligible(_done_patch_task(lin, status="failed"))[1]
        assert rollback.eligible(_done_patch_task(win, "wua", "KB5037771", prev=""))[0] is True
        assert "MSI/EXE" in rollback.eligible(_done_patch_task(win, "msi", "Chrome", prev=""))[1]
        done = _done_patch_task(lin)
        done.result = json.dumps({"previous_version": "1", "rolled_back": True})
        assert "já foi revertido" in rollback.eligible(done)[1]


def test_linux_rollback_downgrades_and_verifies_the_version_then_marks_the_origin(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l2", os_family="linux", ip="10.4.0.3")
        origin = _done_patch_task(a)
        au = AvailableUpdate(tenant_id=tenant.id, asset_id=a.id, source="apt", uid="openssl", patch_id=origin.patch_id, status="installed")
        db.session.add(au)
        fake = RollApt()
        fake.ver["openssl"] = "3.0.13-4"
        _use(monkeypatch, fake)
        t = rollback.start(tenant, origin)
        assert t.type == "rollback" and t.mode == "ansible" and t.payload_data["target_version"] == "3.0.13-1" and native_patch.supports(t)
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded" and rep["installed_version"] == "3.0.13-1" and "3.0.13-4 → 3.0.13-1" in rep["output"], rep
        assert any("openssl=3.0.13-1" in c for c in fake.cmds)
        deploy.complete_task(t, rep)
        db.session.refresh(origin)
        assert origin.status == "rolled_back" and json.loads(origin.result)["rolled_back"] is True
        assert db.session.get(AvailableUpdate, au.id).status == "discovered"                # volta a aparecer como pendente
        assert rollback.eligible(origin)[0] is False


def test_linux_rollback_failure_is_explicit_and_input_is_validated(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l3", os_family="linux", ip="10.4.0.4")
        _use(monkeypatch, RollApt())
        origin = _done_patch_task(a, prev="9.9.9")
        rep = ansible_runner.run_task(rollback.start(tenant, origin))
        assert rep["status"] == "failed" and "não está disponível nos repositórios" in rep["output"]
        bad = Task(tenant_id=tenant.id, type="rollback", asset_id=a.id, mode="ansible", status="queued", payload=json.dumps({"package": "openssl", "target_version": "1; rm -rf /"}))
        db.session.add(bad)
        db.session.flush()
        assert "inválidos" in ansible_runner.run_task(bad)["output"]
        _use(monkeypatch, RollApt(root=False, sudo=False))
        assert "root" in ansible_runner.run_task(rollback.start(tenant, _done_patch_task(a)))["output"]


class WinRoll(FakeWinPatch):
    def __init__(self, rc):
        super().__init__()
        self.rc = rc

    def run(self, cmd, stdin=None, timeout=300):
        self.cmds.append(cmd)
        return Result(self.rc, b"")


def test_windows_rollback_uninstalls_the_kb_with_wusa(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "w2", os_family="windows", ip="10.4.0.5")
        for rc, status, text in [(0, "succeeded", "desinstalado"), (3010, "succeeded", "reiniciar"), (2359302, "succeeded", "já não estava"), (5, "failed", "não são desinstaláveis")]:
            fake = WinRoll(rc)
            _use(monkeypatch, fake, "wmi")
            t = rollback.start(tenant, _done_patch_task(a, "wua", "KB5037771", prev=""))
            rep = ansible_runner.run_task(t)
            assert rep["status"] == status and text in rep["output"], (rc, rep)
            assert fake.cmds == ["wusa /uninstall /kb:5037771 /quiet /norestart"]


def test_agent_side_rollback_for_linux_and_windows(monkeypatch):
    from omxpatch_agent import executor
    from omxpatch_agent.patchers import linux, windows
    from omxpatch_agent.runner import Result as R
    state = {"ver": "3.0.13-4"}
    calls = []

    def fake_run(cmd, timeout=300, env=None, **kw):
        calls.append(cmd)
        if "--allow-downgrades" in cmd:
            state["ver"] = cmd[-1].split("=")[1]
        return R(0, "ok")
    monkeypatch.setattr(linux, "run", fake_run)
    monkeypatch.setattr(linux, "_manager", lambda: "apt-get")
    monkeypatch.setattr(linux, "installed_version", lambda pkg: state["ver"])
    monkeypatch.setattr(linux, "reboot_required", lambda: False)
    rep = linux.rollback({"package": "openssl", "target_version": "3.0.13-1"})
    assert rep["status"] == "succeeded" and rep["installed_version"] == "3.0.13-1" and rep["previous_version"] == "3.0.13-4"
    try:
        linux.rollback({"package": "openssl", "target_version": "1; rm"})
        raise AssertionError("devia recusar")
    except Exception as exc:  # noqa: BLE001
        assert "inválida" in str(exc)
    monkeypatch.setattr(windows, "run", lambda cmd, timeout=300, **kw: R(3010, ""))
    w = windows.rollback({"package": "KB5037771", "installer": "wua"})
    assert w["status"] == "succeeded" and w["reboot_pending"] is True and re.search("reiniciar", w["output"])
    assert executor.HANDLERS["rollback"] is executor._rollback and executor.HANDLERS["rollback"]({}, {"payload": {"package": "x; y", "target_version": "1"}})["status"] == "failed"


def test_task_page_offers_rollback_and_creates_the_task(app, tenant, alpha_admin):
    with app.app_context():
        a = _asset(tenant, "l9", os_family="linux", ip="10.4.0.9")
        tid, aid = _done_patch_task(a).id, a.id
        db.session.commit()
    page = alpha_admin.get(f"/tasks/{tid}").get_data(as_text=True)
    assert "Reverter patch" in page
    no = alpha_admin.post(f"/tasks/{tid}/rollback", follow_redirects=True).get_data(as_text=True)
    assert "Confirme a caixa" in no
    ok = alpha_admin.post(f"/tasks/{tid}/rollback", data={"confirm_ok": "1"}, follow_redirects=True).get_data(as_text=True)
    assert "Reversão pedida" in ok
    with app.app_context():
        assert Task.query.filter_by(type="rollback", asset_id=aid).count() == 1

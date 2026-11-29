"""Simulação prévia REAL para ativos sem agente (SSH/WMI): dry-run do gestor de pacotes, espaço, reinício e KB — sem instalar."""
from __future__ import annotations

import json

from omxpatch.engine import ansible_runner, deploy, native_patch, preflight
from omxpatch.extensions import db
from omxpatch.models import Patch, Preflight, Task
from omxpatch.transports import Result, TransportError
from tests.test_native_inventory import _asset
from tests.test_native_patch import FakeApt, FakeWinPatch, _task, _use


class SimApt(FakeApt):
    def __init__(self, *a, free_mb=50000, removes=False, **k):
        super().__init__(*a, **k)
        self.free_mb, self.removes = free_mb, removes

    def run(self, cmd, stdin=None, timeout=300):
        if "apt-get -s install --only-upgrade" in cmd:
            pkg = cmd.replace(" 2>&1", "").split()[-1].strip("'")
            self.cmds.append(cmd)
            if pkg not in self.ver or self.ver[pkg] == self.new[pkg]:
                return Result(0, b"Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
            extra = "Remv libold [1.0]\n" if self.removes else ""
            return Result(0, f"Inst {pkg} [{self.ver[pkg]}] ({self.new[pkg]} Ubuntu:24.04/noble-security [amd64])\nInst libssl3 [3.0.13-1] (3.0.13-4 Ubuntu [amd64])\n{extra}".encode())
        if cmd.startswith("df -Pm") or " df -Pm" in cmd:
            self.cmds.append(cmd)
            return Result(0, f"Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 1000 {self.free_mb} 2% /\n".encode())
        return super().run(cmd, stdin, timeout)


def test_linux_dry_run_reports_versions_changes_and_never_installs(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l-sim", os_family="linux", ip="10.3.0.1")
        fake = SimApt()
        _use(monkeypatch, fake)
        t = _task(a, "simulate", {"package": "openssl", "installer": "apt", "reboot_policy": "if_needed"})
        assert native_patch.supports(t)
        r = ansible_runner.run_task(t)
        by = {c["id"]: c for c in r["checks"]}
        assert r["status"] == "succeeded" and r["predicted"]["version_before"] == "3.0.13-1" and r["predicted"]["version_after"] == "3.0.13-4", r
        assert by["applicability"]["status"] == "ok" and by["disk_space"]["status"] == "ok" and by["privileges"]["status"] == "ok" and by["pending_reboot"]["status"] == "ok"
        assert "libssl3" in by["dependencies"]["detail"]
        assert not any("--only-upgrade" in c and "-s " not in c for c in fake.cmds) and not any("apt-get install -y" in c for c in fake.cmds)            # nada foi instalado
        assert fake.ver["openssl"] == "3.0.13-1"
        assert preflight.classify(r["checks"], r["predicted"]) == "ready"


def test_linux_dry_run_blocks_on_removals_low_disk_and_no_root_and_flags_noop(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l-sim2", os_family="linux", ip="10.3.0.2")
        for kw, cid in [({"removes": True}, "removals"), ({"free_mb": 100}, "disk_space"), ({"root": False, "sudo": False}, "privileges")]:
            _use(monkeypatch, SimApt(**kw))
            r = ansible_runner.run_task(_task(a, "simulate", {"package": "openssl", "installer": "apt"}))
            assert {c["id"]: c["status"] for c in r["checks"]}[cid] == "block", (cid, r["checks"])
            assert preflight.classify(r["checks"], r["predicted"]) == "blocked"
        up = SimApt()
        up.ver["openssl"] = up.new["openssl"]
        _use(monkeypatch, up)
        r = ansible_runner.run_task(_task(a, "simulate", {"package": "openssl", "installer": "apt"}))
        assert r["predicted"]["noop"] and preflight.classify(r["checks"], r["predicted"]) == "noop"
        bad = ansible_runner.run_task(_task(a, "simulate", {"package": "x; rm -rf /", "installer": "apt"}))
        assert bad["checks"][-1]["status"] == "block" and "inválido" in bad["checks"][-1]["detail"]
        reb = SimApt(reboot=True)
        _use(monkeypatch, reb)
        r = ansible_runner.run_task(_task(a, "simulate", {"package": "openssl", "installer": "apt"}))
        assert {c["id"]: c["status"] for c in r["checks"]}["pending_reboot"] == "warn" and preflight.classify(r["checks"], r["predicted"]) == "warning"


class SimWin(FakeWinPatch):
    def __init__(self, data):
        super().__init__()
        self.data = data

    def get(self, remote):
        if "omx-ws-" in remote:
            return json.dumps(self.data).encode("utf-8-sig")
        raise TransportError("inexistente")


def test_windows_dry_run_checks_admin_disk_reboot_and_installed_kb(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "w-sim", os_family="windows", ip="10.3.0.3")
        ok = {"admin": True, "free_mb": 50000, "reboot": False, "kb_installed": False, "wuauserv": "Running"}
        _use(monkeypatch, SimWin(ok), "wmi")
        r = ansible_runner.run_task(_task(a, "simulate", {"installer": "wua", "package": "KB5037771", "version_fixed": "KB5037771"}))
        assert r["status"] == "succeeded" and preflight.classify(r["checks"], r["predicted"]) == "ready", r
        assert r["predicted"]["reboot"] is True
        for patch, cid, want in [({"admin": False}, "privileges", "block"), ({"free_mb": 100}, "disk_space", "block"), ({"reboot": True}, "pending_reboot", "warn")]:
            _use(monkeypatch, SimWin({**ok, **patch}), "wmi")
            r = ansible_runner.run_task(_task(a, "simulate", {"installer": "wua", "package": "KB5037771"}))
            assert {c["id"]: c["status"] for c in r["checks"]}[cid] == want
        _use(monkeypatch, SimWin({**ok, "kb_installed": True}), "wmi")
        r = ansible_runner.run_task(_task(a, "simulate", {"installer": "wua", "package": "KB5037771"}))
        assert r["predicted"]["noop"] and preflight.classify(r["checks"], r["predicted"]) == "noop"
        _use(monkeypatch, SimWin(ok), "wmi")
        r = ansible_runner.run_task(_task(a, "simulate", {"installer": "msi", "package": "Chrome", "has_file": False}))
        assert {c["id"]: c["status"] for c in r["checks"]}["applicability"] == "block"                       # instalador ainda não está no repositório


def test_preflight_for_agentless_asset_runs_a_real_task_and_classifies(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "l-e2e", os_family="linux", ip="10.3.0.9")
        p = Patch(tenant_id=tenant.id, patch_uid="apt:openssl", title="openssl", os_family="linux", installer="apt", package_name="openssl", severity="high", status="approved")
        db.session.add(p)
        db.session.flush()
        pf = preflight.start(tenant, p, a)
        t = db.session.get(Task, pf.task_id)
        assert t is not None and t.type == "simulate" and t.mode == "ansible" and pf.outcome == "pending"           # já não fica «limitada»: há tarefa real
        _use(monkeypatch, SimApt())
        rep = ansible_runner.run_task(t)
        deploy.complete_task(t, rep)
        pf = db.session.get(Preflight, pf.id)
        warns = {c["id"] for c in pf.check_list if c["status"] == "warn"}
        assert pf.outcome == "warning" and warns == {"patch_intelligence"}, warns          # só o aviso «sem histórico» da Patch Intelligence; nada bloqueia
        assert pf.predicted_data["version_before"] == "3.0.13-1" and pf.predicted_data["version_after"] == "3.0.13-4"
        assert "limited" not in {c["id"] for c in pf.check_list}

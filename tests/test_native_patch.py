"""Aplicar patches, validar e atualizar sem agente e sem Ansible (SSH/WMI): transportes simulados com estado."""
from __future__ import annotations

import json
import re

from omxpatch.engine import agent_deploy, ansible_runner, native_patch
from omxpatch.extensions import db
from omxpatch.models import Task
from omxpatch.transports import Result
from tests.test_native_inventory import _asset


class FakeApt:
    """Linux com apt: estado de versões instaladas e atualizações pendentes; responde aos comandos que o executor emite."""
    def __init__(self, root=True, sudo=True, fail_install=False, reboot=False):
        self.root, self.sudo, self.fail_install, self.reboot = root, sudo, fail_install, reboot
        self.ver = {"openssl": "3.0.13-1", "vim": "9.1.0-1"}
        self.new = {"openssl": "3.0.13-4", "vim": "9.1.0-2"}
        self.cmds, self.files = [], {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def _pending(self):
        return [p for p in self.ver if self.ver[p] != self.new[p]]

    def run(self, cmd, stdin=None, timeout=300):
        self.cmds.append(cmd)
        c = cmd
        if "@@ports" in c:
            return Result(0, b"@@ports\n22\n443\n@@ages\n10\n@@sw\nopenssl\t3.0.13-4\nlibssl3\t3.0.13-4\n@@end\n")
        if c == "id -u":
            return Result(0, b"0\n" if self.root else b"1000\n")
        if c == "sudo -n true":
            return Result(0 if self.sudo else 1)
        if c.startswith("command -v"):
            return Result(0 if any(x in c for x in ("apt-get", "apt-cache", "dpkg-query")) else 1)
        if c.startswith("test -f /var/run/reboot-required"):
            return Result(0 if self.reboot else 1)
        if "dpkg-query -W -f" in c and "${Version}" in c:
            pkg = re.sub(r"\s+2>&1$", "", c).split()[-1]
            return Result(0 if pkg in self.ver else 1, (self.ver.get(pkg, f"dpkg-query: no packages found matching {pkg}")).encode())
        if "apt-get" in c and " update" in c:
            return Result(0, b"Hit:1 http://archive\n")
        if "apt-get -s dist-upgrade" in c:
            return Result(0, "".join(f"Inst {p} [{self.ver[p]}] ({self.new[p]} Ubuntu:24.04/noble-{'security' if p == 'openssl' else 'updates'} [amd64])\n" for p in self._pending()).encode())
        if "apt-get install" in c and "--only-upgrade" in c:
            if self.fail_install:
                return Result(100, b"E: Unable to locate package")
            for p in re.sub(r"\s+2>&1$", "", c).split("--only-upgrade")[1].split():
                if p in self.ver:
                    self.ver[p] = self.new[p]
            return Result(0, b"Setting up ...")
        if "apt-get dist-upgrade -y" in c:
            self.ver = dict(self.new)
            return Result(0, b"Upgraded all")
        if c.startswith("shutdown") or " shutdown " in c:
            return Result(0)
        return Result(0, b"")


def _task(a, ttype, payload):
    t = Task(tenant_id=a.tenant_id, type=ttype, asset_id=a.id, mode="ansible", status="queued", payload=json.dumps(payload))
    db.session.add(t)
    db.session.flush()
    return t


def _use(monkeypatch, fake, kind="ssh"):
    monkeypatch.setattr(agent_deploy, "_conn", lambda asset: (kind, {}))
    monkeypatch.setattr(agent_deploy, "_transport", lambda k, v: fake)


def test_linux_patch_installs_verifies_and_schedules_reboot(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "p1", os_family="linux", ip="10.1.0.1")
        fake = FakeApt(root=False, sudo=True, reboot=True)
        _use(monkeypatch, fake)
        t = _task(a, "patch", {"package": "openssl", "version_fixed": "3.0.13-4", "installer": "apt", "reboot_policy": "if_needed", "reboot_notice_min": 7})
        assert native_patch.supports(t)
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded" and rep["previous_version"] == "3.0.13-1" and rep["installed_version"] == "3.0.13-4", rep
        assert any(c.startswith("sudo -n env DEBIAN_FRONTEND=noninteractive") and "--only-upgrade openssl" in c for c in fake.cmds)       # root via sudo, variáveis do apt
        assert any("shutdown -r +7" in c for c in fake.cmds) and "Reinício agendado para daqui a 7" in rep["output"]
        # política «never»: não reinicia
        fake2 = FakeApt(reboot=True)
        _use(monkeypatch, fake2)
        rep2 = ansible_runner.run_task(_task(a, "patch", {"package": "vim", "installer": "apt", "reboot_policy": "never"}))
        assert rep2["status"] == "succeeded" and not any("shutdown" in c for c in fake2.cmds)


def test_linux_patch_failures_are_explicit(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "p2", os_family="linux", ip="10.1.0.2")
        _use(monkeypatch, FakeApt(root=False, sudo=False))
        r = ansible_runner.run_task(_task(a, "patch", {"package": "openssl"}))
        assert r["status"] == "failed" and "exige root" in r["output"] and "NOPASSWD" in r["output"]
        _use(monkeypatch, FakeApt(fail_install=True))
        r = ansible_runner.run_task(_task(a, "patch", {"package": "openssl"}))
        assert r["status"] == "succeeded" or "Falhou" in r["output"]
        fake = FakeApt(fail_install=True)
        fake.ver.pop("openssl")
        _use(monkeypatch, fake)
        r = ansible_runner.run_task(_task(a, "patch", {"package": "openssl"}))
        assert r["status"] == "failed" and "Falhou (apt-get, código 100)" in r["output"]
        _use(monkeypatch, FakeApt())
        bad = ansible_runner.run_task(_task(a, "patch", {"package": "x; rm -rf /"}))
        assert bad["status"] == "failed" and "inválido" in bad["output"]                      # nunca chega ao shell


def test_linux_os_update_assess_then_apply_security_only(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "p3", os_family="linux", ip="10.1.0.3")
        fake = FakeApt()
        _use(monkeypatch, fake)
        r = ansible_runner.run_task(_task(a, "os_update", {"mode": "assess", "omx_scope": "os"}))
        assert r["status"] == "succeeded" and r["pending_count"] == 2 and {i["name"] for i in r["pending"]} == {"openssl", "vim"} and any(i["security"] for i in r["pending"])
        r = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "omx_scope": "os", "security_only": True, "reboot_policy": "never"}))
        assert r["status"] == "succeeded" and [i["name"] for i in r["applied"]] == ["openssl"] and fake.ver["vim"] == "9.1.0-1"          # só a de segurança
        r = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "omx_scope": "os", "reboot_policy": "never"}))
        assert r["status"] == "succeeded" and [i["name"] for i in r["applied"]] == ["vim"] and fake.ver["vim"] == "9.1.0-2"


def test_linux_validate_closed_loop(app, tenant, monkeypatch):
    with app.app_context():
        a = _asset(tenant, "p4", os_family="linux", ip="10.1.0.4")
        fake = FakeApt()
        fake.ver["openssl"] = "3.0.13-4"
        _use(monkeypatch, fake)
        import time
        recent = int(time.time()) - 5                                                        # patch há 5 s; o processo tem 10 s → não reiniciou
        r = ansible_runner.run_task(_task(a, "validate", {"software": "openssl 3.0", "patched_at_epoch": recent, "patch": {"package": "openssl", "version_fixed": "3.0.13-2"}}))
        assert r["status"] == "succeeded" and r["checks"]["patch_installed"] is True and r["checks"]["service_restarted"] is False
        r = ansible_runner.run_task(_task(a, "validate", {"software": "openssl 3.0", "patched_at_epoch": 1700000000, "patch": {"package": "openssl", "version_fixed": "3.0.13-2"}}))
        assert r["checks"]["service_restarted"] is True                                      # patch há muito; processo recente → reiniciado
        assert r["ports_open"] == ["22", "443"] and any(s["name"] == "openssl" for s in r["software"])
        fake.ver["openssl"] = "3.0.13-1"
        r = ansible_runner.run_task(_task(a, "validate", {"software": "openssl", "patched_at_epoch": 1700000000, "patch": {"package": "openssl", "version_fixed": "3.0.13-2"}}))
        assert r["checks"]["patch_installed"] is False


class FakeWinPatch:
    """WMI simulado: schtasks, PowerShell e ficheiros; o resultado JSON aparece depois de «correr» a tarefa agendada."""
    def __init__(self, wua=None, rc_inst=0):
        self.wua, self.rc_inst, self.files, self.cmds, self.ran = wua or {}, rc_inst, {}, [], False

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass

    def put(self, local, remote):
        self.files[remote] = open(local, "rb").read()

    def run(self, cmd, stdin=None, timeout=300):
        self.cmds.append(cmd)
        if cmd.startswith("schtasks /Run"):
            self.ran = True
        if "msiexec" in cmd or cmd.startswith('"C:\\Windows\\Temp\\omxpatch-installer'):
            return Result(self.rc_inst, b"installing")
        return Result(0)

    def get(self, remote):
        from omxpatch.transports import TransportError
        if "omx-wi-" in remote and self.ran:
            return json.dumps(self.wua).encode("utf-8-sig")
        if "omx-wv-" in remote:
            return json.dumps({"patch_installed": True, "ports": ["445", "3389"]}).encode()
        raise TransportError("inexistente")


def test_windows_patch_wua_runs_as_system_via_scheduled_task(app, tenant, monkeypatch):
    monkeypatch.setattr(native_patch, "POLL_S", 0.01)
    with app.app_context():
        a = _asset(tenant, "w1", os_family="windows", ip="10.2.0.1")
        fake = FakeWinPatch({"status": "succeeded", "installed": [{"title": "2024-05 CU (KB5037771)", "code": 2}], "reboot": True, "message": "ResultCode 2"})
        _use(monkeypatch, fake, "wmi")
        t = _task(a, "patch", {"installer": "wua", "uid": "KB5037771", "reboot_policy": "if_needed", "reboot_notice_min": 3})
        assert native_patch.supports(t)
        r = ansible_runner.run_task(t)
        assert r["status"] == "succeeded" and r["installed_version"] == "KB5037771" and "Reinício agendado para daqui a 3" in r["output"], r
        assert any("/RU SYSTEM" in c and "schtasks /Create" in c for c in fake.cmds) and any(c.startswith("schtasks /Delete") for c in fake.cmds)
        script = next(v for k, v in fake.files.items() if k.endswith(".ps1")).decode("utf-8-sig")
        assert "'KB5037771'" in script and "Microsoft.Update.Session" in script and "@@" not in script
        assert any("shutdown /r /t 180" in c for c in fake.cmds)
        bad = ansible_runner.run_task(_task(a, "patch", {"installer": "wua", "uid": "KB1; calc"}))
        assert bad["status"] == "failed" and "KB inválido" in bad["output"]
        fail = FakeWinPatch({"status": "failed", "installed": [], "message": "WUA_ERROR 0x80240437"})
        _use(monkeypatch, fail, "wmi")
        r = ansible_runner.run_task(_task(a, "patch", {"installer": "wua", "uid": "KB5037771"}))
        assert r["status"] == "failed" and "0x80240437" in r["output"]


def test_windows_msi_checks_sha256_and_unsupported_installers_are_not_native(app, tenant, monkeypatch, tmp_path):
    import hashlib
    f = tmp_path / "app.msi"
    f.write_bytes(b"msi-bytes")
    with app.app_context():
        a = _asset(tenant, "w2", os_family="windows", ip="10.2.0.2")
        fake = FakeWinPatch(rc_inst=3010)
        _use(monkeypatch, fake, "wmi")
        t = _task(a, "patch", {"installer": "msi", "package": "app", "sha256": hashlib.sha256(b"msi-bytes").hexdigest(), "reboot_policy": "never"})
        monkeypatch.setattr(native_patch, "run", native_patch.run)
        p = t.payload_data
        p["local_file"] = str(f)
        t.payload = json.dumps(p)
        monkeypatch.setattr("omxpatch.engine.patches.local_path", lambda patch, tenant: None)
        r = native_patch.windows_patch(fake, p)
        assert r["status"] == "succeeded" and r["reboot_pending"] is True and any("msiexec /i" in c and "/qn /norestart" in c for c in fake.cmds)
        p["sha256"] = "0" * 64
        assert "SHA-256" in native_patch.windows_patch(fake, p)["output"]
        assert not native_patch.supports(_task(a, "patch", {"installer": "winget", "package": "x"}))          # winget: agente/Ansible
        assert not native_patch.supports(_task(a, "os_update", {"mode": "apply", "omx_scope": "software"}))


def test_windows_validate_and_os_update_apply(app, tenant, monkeypatch):
    monkeypatch.setattr(native_patch, "POLL_S", 0.01)
    with app.app_context():
        a = _asset(tenant, "w3", os_family="windows", ip="10.2.0.3")
        fake = FakeWinPatch({"status": "succeeded", "installed": [{"title": "KB1", "code": 2}, {"title": "KB2", "code": 2}], "reboot": False, "message": "ResultCode 2"})
        _use(monkeypatch, fake, "wmi")
        v = ansible_runner.run_task(_task(a, "validate", {"patch": {"package": "KB5037771", "version_fixed": ""}, "software": "windows"}))
        assert v["status"] == "succeeded" and v["checks"]["patch_installed"] is True and v["ports_open"] == ["445", "3389"]
        r = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "omx_scope": "os", "security_only": True, "reboot_policy": "never"}))
        assert r["status"] == "succeeded" and len(r["applied"]) == 2 and "$true" in next(v for k, v in fake.files.items() if "omx-wi-" in k).decode("utf-8-sig")


def test_worker_runs_native_patch_without_ansible(app, tenant, monkeypatch):
    from omxpatch.worker import Worker
    with app.app_context():
        app.config["ANSIBLE_ENABLED"] = False
        a = _asset(tenant, "p9", os_family="linux", ip="10.1.0.9")
        t = _task(a, "patch", {"package": "openssl", "installer": "apt"})
        other = _task(a, "control", {})
        db.session.commit()
        w = Worker(app)
        started = []
        monkeypatch.setattr(w._pool, "submit", lambda fn, tid: started.append(tid))
        w._run_ansible_tasks(tenant)
        db.session.refresh(t)
        db.session.refresh(other)
        assert t.status == "running" and started == [t.id]                                    # patch avança sem Ansible
        assert other.status == "failed" and "Ansible está desativado" in other.output         # o que exige Ansible falha logo, explicado


from tests.test_transports import needs_sshd, sshd  # noqa: E402,F401  (fixture)


@needs_sshd
def test_real_ssh_assess_and_validate_work_without_root_and_apply_is_refused(app, tenant, sshd):
    app.config["ANSIBLE_SSH_ACCEPT_NEW"] = True
    with app.app_context():
        a = _asset(tenant, "real1", user=sshd["user"], password="Senha-Teste-1", os_family="linux", ip="127.0.0.1", ansible_port=sshd["port"])
        r = ansible_runner.run_task(_task(a, "os_update", {"mode": "assess", "omx_scope": "os"}))
        assert r["status"] == "succeeded" and r["mode"] == "assess" and isinstance(r["pending"], list), r["output"]
        v = ansible_runner.run_task(_task(a, "validate", {"software": "bash", "patched_at_epoch": 1700000000, "patch": {"package": "bash", "version_fixed": "1.0"}}))
        assert v["status"] == "succeeded" and v["checks"]["patch_installed"] is True and "bash" in v["output"], v
        p = ansible_runner.run_task(_task(a, "patch", {"package": "bash", "installer": "apt"}))
        assert p["status"] == "failed" and "exige root" in p["output"]                          # o utilizador de teste não é root nem tem sudo

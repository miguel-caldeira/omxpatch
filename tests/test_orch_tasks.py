"""Tarefas de updates pelo motor de playbooks (Ansible local e Semaphore REAL) num Linux real (este), mais o Windows por scripts verificados."""
from __future__ import annotations

import json
import os
import stat
import textwrap

import pytest

from omxpatch.connectors import store
from omxpatch.engine import ansible_engine, ansible_runner, orch_tasks, orchestrator as orch
from omxpatch.extensions import db
from omxpatch.models import Connector, Task, UpdateScan
from tests.orch_fixtures import needs_semaphore, semaphore  # noqa: F401
from tests.test_native_inventory import _asset

HAS_ANSIBLE = ansible_runner.binary("ansible-playbook") is not None or os.path.exists("/tmp/venv/bin/ansible-playbook")
pytestmark = pytest.mark.skipif(not HAS_ANSIBLE, reason="ansible-core não instalado")


@pytest.fixture(autouse=True)
def local_target(app, monkeypatch):
    """O «equipamento» é esta máquina (ligação local do Ansible, sem become: o PATH do teste, com os falsos gestores, tem de ser o do script)."""
    app.config["UPDATE_ENGINE"] = "ansible"
    app.config["ANSIBLE_ENABLED"] = True
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = True
    monkeypatch.setattr(ansible_engine, "connection_problems", lambda a, transport=None: [])
    real = ansible_engine.build_inventory

    def local_inv(assets, transports=None, windows_transport_override=None):
        inv = real(assets, transports, windows_transport_override)
        for key, v in inv["all"]["hosts"].items():
            for k in [k for k in v if k.startswith("ansible_") or k == "omx_asset_id"]:
                v.pop(k)
            v.update(ansible_connection="local", ansible_become=False, ansible_python_interpreter="/usr/bin/python3")
        return inv
    monkeypatch.setattr(ansible_engine, "build_inventory", local_inv)
    monkeypatch.setattr(orch_tasks.ansible_engine, "build_inventory", local_inv)
    yield
    app.config["UPDATE_ENGINE"] = "auto"
    app.config["ALLOW_LOOPBACK_OUTBOUND"] = False


def _task(a, ttype, payload=None):
    t = Task(tenant_id=a.tenant_id, type=ttype, asset_id=a.id, mode="ansible", status="queued", payload=json.dumps(payload or {}))
    db.session.add(t)
    db.session.flush()
    return t


def _linux(tenant, name="real1", ip="10.9.9.1"):
    return _asset(tenant, name, os_family="linux", ip=ip)


# --------------------------------------------------------------------------- Linux REAL via Ansible local


def test_real_inventory_through_ansible(app, tenant):
    with app.app_context():
        t = _task(_linux(tenant), "inventory")
        assert orch_tasks.supports(t)
        rep = ansible_runner.run_task(t)
        assert rep["status"] == "succeeded", rep.get("output")
        assert "Ubuntu" in rep["os_name"] and len(rep["software"]) > 50 and any(s["name"] == "bash" for s in rep["software"]) and rep["hardware"]["cpu_count"] >= 1
        assert "por ansible" in rep["output"]


def test_real_update_scan_ingests_into_updates(app, tenant):
    with app.app_context():
        a = _linux(tenant, "real2", "10.9.9.2")
        rep = ansible_runner.run_task(_task(a, "update_scan"))
        assert rep["status"] == "succeeded", rep.get("output")
        assert "[via ansible]" in rep["output"] and rep["updates"] >= 0
        assert UpdateScan.query.filter_by(asset_id=a.id).count() == 1                      # a descoberta ficou registada como a de um agente


def test_real_simulation_uses_the_real_package_manager_dry_run(app, tenant):
    with app.app_context():
        a = _linux(tenant, "real3", "10.9.9.3")
        rep = ansible_runner.run_task(_task(a, "simulate", {"package": "bash", "installer": "apt"}))
        assert rep["status"] == "succeeded", rep.get("output")
        by = {c["id"]: c for c in rep["checks"]}
        assert by["privileges"]["status"] == "ok" and by["disk_space"]["status"] == "ok" and by["applicability"]["status"] in ("ok", "info")
        assert rep["predicted"]["version_before"]                                         # versão real do bash lida do dpkg
        bad = ansible_runner.run_task(_task(a, "simulate", {"package": "x; rm -rf /"}))
        assert bad["status"] == "failed" and "inválido" in bad["output"]


# --------------------------------------------------------------------------- patch/reversão com gestor de pacotes FALSO (nunca instala nada a sério)

FAKE_APT = """#!/bin/sh
S="$OMX_STATE"
case "$1" in
  update) exit 0 ;;
  install)
    for a in "$@"; do pkg="$a"; done
    case "$*" in
      *--only-upgrade*) echo "3.0.13-4" > "$S/$pkg.ver"; echo "Setting up $pkg (3.0.13-4)" ;;
      *--allow-downgrades*) n="${pkg%%=*}"; v="${pkg#*=}"; if [ "$v" = 9.9.9 ]; then echo "E: Version not found"; exit 100; fi; echo "$v" > "$S/$n.ver"; echo "downgraded $n" ;;
    esac ;;
esac
echo "$@" >> "$S/apt.log"
"""
FAKE_DPKG = """#!/bin/sh
for a in "$@"; do p="$a"; done
[ -f "$OMX_STATE/$p.ver" ] && { printf '%s' "$(cat "$OMX_STATE/$p.ver")"; exit 0; }
exit 1
"""
FAKE_SHUTDOWN = '#!/bin/sh\necho "$@" >> "$OMX_STATE/shutdown.log"\n'


@pytest.fixture
def fake_pm(tmp_path, monkeypatch):
    bin_, st = tmp_path / "bin", tmp_path / "state"
    bin_.mkdir()
    st.mkdir()
    for name, body in (("apt-get", FAKE_APT), ("dpkg-query", FAKE_DPKG), ("shutdown", FAKE_SHUTDOWN)):
        f = bin_ / name
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    monkeypatch.setenv("OMX_STATE", str(st))
    (st / "openssl.ver").write_text("3.0.13-1")
    return st


def test_patch_script_runs_pre_install_post_and_schedules_the_reboot(app, tenant, fake_pm):
    with app.app_context():
        a = _linux(tenant, "real4", "10.9.9.4")
        rep = ansible_runner.run_task(_task(a, "patch", {"package": "openssl", "installer": "apt", "pre_script": "echo preparado > \"$OMX_STATE/pre.txt\"",
                                                         "post_script": "echo feito > \"$OMX_STATE/post.txt\"", "reboot_policy": "force", "reboot_notice_min": 3}))
        assert rep["status"] == "succeeded", rep["output"]
        assert rep["previous_version"] == "3.0.13-1" and rep["installed_version"] == "3.0.13-4" and rep["post_script_ok"] is True
        assert (fake_pm / "pre.txt").read_text().strip() == "preparado" and (fake_pm / "post.txt").read_text().strip() == "feito"
        assert "+3" in (fake_pm / "shutdown.log").read_text() and "Reinício agendado para daqui a 3" in rep["output"]
        assert "--only-upgrade" in (fake_pm / "apt.log").read_text()


def test_failing_pre_script_blocks_the_install(app, tenant, fake_pm):
    with app.app_context():
        rep = ansible_runner.run_task(_task(_linux(tenant, "real5", "10.9.9.5"), "patch", {"package": "openssl", "installer": "apt", "pre_script": "exit 7"}))
        assert rep["status"] == "failed" and rep["pre_script_failed"] and "código 7" in rep["output"] and "NÃO foi instalado" in rep["output"]
        assert (fake_pm / "openssl.ver").read_text() == "3.0.13-1" and not (fake_pm / "apt.log").exists()


def test_failing_post_script_is_only_a_warning_and_if_needed_policy_does_not_reboot(app, tenant, fake_pm):
    with app.app_context():
        rep = ansible_runner.run_task(_task(_linux(tenant, "real6", "10.9.9.6"), "patch", {"package": "openssl", "installer": "apt", "post_script": "exit 3", "reboot_policy": "if_needed"}))
        assert rep["status"] == "succeeded" and rep["post_script_ok"] is False and "Pós-script falhou (código 3)" in rep["output"] and rep["installed_version"] == "3.0.13-4"
        assert not (fake_pm / "shutdown.log").exists()                                     # sem /var/run/reboot-required: não reinicia


def test_rollback_downgrades_and_reports_unavailable_versions(app, tenant, fake_pm):
    with app.app_context():
        a = _linux(tenant, "real7", "10.9.9.7")
        ansible_runner.run_task(_task(a, "patch", {"package": "openssl", "installer": "apt", "reboot_policy": "none"}))
        ok = ansible_runner.run_task(_task(a, "rollback", {"package": "openssl", "target_version": "3.0.13-1"}))
        assert ok["status"] == "succeeded" and ok["installed_version"] == "3.0.13-1" and "3.0.13-4 → 3.0.13-1" in ok["output"]
        bad = ansible_runner.run_task(_task(a, "rollback", {"package": "openssl", "target_version": "9.9.9"}))
        assert bad["status"] == "failed" and "não está disponível nos repositórios" in bad["output"]
        inv = ansible_runner.run_task(_task(a, "rollback", {"package": "openssl", "target_version": "1; reboot"}))
        assert inv["status"] == "failed" and "inválidos" in inv["output"]


# --------------------------------------------------------------------------- erros explícitos e escolha do motor


def test_unreachable_target_gives_an_actionable_message(app, tenant, monkeypatch):
    with app.app_context():
        monkeypatch.setattr(ansible_runner, "run_playbook", lambda *a, **k: {"rc": 4, "output": 'fatal: [asset1]: UNREACHABLE! => {"msg": "Failed to connect to the host via ssh: Permission denied (publickey,password)."}', "result": None})
        rep = ansible_runner.run_task(_task(_linux(tenant, "real8", "10.9.9.8"), "inventory"))
        assert rep["status"] == "failed" and ("Sem ligação" in rep["output"] or "Autenticação recusada" in rep["output"]) and "[motor: ansible]" in rep["output"]
        monkeypatch.setattr(ansible_runner, "run_playbook", lambda *a, **k: {"rc": 1, "output": "Motor semaphore: token recusado (401).", "result": None, "engine_error": True})
        rep = ansible_runner.run_task(_task(_linux(tenant, "real9", "10.9.9.9"), "inventory"))
        assert rep["status"] == "failed" and "token recusado" in rep["output"]


def test_why_not_explains_the_fallbacks(app, tenant):
    with app.app_context():
        mac = _asset(tenant, "mac1", os_family="macos", ip="10.9.8.1")
        win = _asset(tenant, "win1", os_family="windows", ip="10.9.8.2")
        assert "macos" in orch_tasks.why_not(_task(mac, "inventory"))
        assert "só no repositório local" in orch_tasks.why_not(_task(win, "patch", {"installer": "msi"}))
        assert orch_tasks.why_not(_task(win, "patch", {"installer": "wua", "uid": "KB5037771"})) == ""
        assert orch_tasks.why_not(_task(win, "validate")) == "tipo de tarefa fora do motor de playbooks"
        app.config["UPDATE_ENGINE"] = "native"
        assert orch_tasks.why_not(_task(win, "inventory")) == "motor nativo escolhido"


# --------------------------------------------------------------------------- Windows: scripts e interpretação (sem Windows real aqui)


def test_windows_scripts_are_rendered_without_leftovers_and_escape_nothing_dangerous():
    s = orch_tasks.windows_patch_script(["KB5037771"], "Stop-Service Spooler", "Start-Service Spooler", "if_needed", 3)
    assert "@@" not in s.replace("@@OMXJSON", "") and "'KB5037771'" in s and "Microsoft.Update.Session" in s and "shutdown.exe /r /t 180" in s
    assert s.count("omx_pre") >= 2 and "if (-not $omx_skip)" in s and "post_script_ok" in s
    with pytest.raises(ValueError, match="fim de texto"):
        orch_tasks.windows_patch_script(["KB5037771"], "x\n'@\nEvil", "", "none", 2)
    i = orch_tasks.windows_installer_script("https://dl.exemplo.com/a.msi", "A" * 64, "msi", "/qn /norestart")
    assert "Get-FileHash" in i and "'" + "a" * 64 + "'" in i and "@@" not in i.replace("@@OMXJSON", "")
    assert "wusa.exe" in orch_tasks.windows_rollback_script("KB5037771") and "/kb:5037771" in orch_tasks.windows_rollback_script("KB5037771")


def test_windows_results_are_interpreted(app, tenant, monkeypatch):
    with app.app_context():
        w = _asset(tenant, "win2", os_family="windows", ip="10.9.8.3")
        sent = {}

        def fake_exec(task, script, system=False, timeout=1800):
            sent.update(script=script, system=system)
            return {"rc": 0, "out": "ruído\n@@OMXJSON\n" + json.dumps({"status": "succeeded", "installed": [{"title": "KB5037771", "code": 2}], "reboot": True, "message": "ResultCode 2", "scheduled": 180}),
                    "err": "", "engine": "awx"}, ""
        monkeypatch.setattr(orch_tasks, "_exec", fake_exec)
        rep = orch_tasks._patch(_task(w, "patch", {"installer": "wua", "uid": "KB5037771", "reboot_policy": "if_needed", "reboot_notice_min": 3}))
        assert rep["status"] == "succeeded" and rep["installed_version"] == "KB5037771" and sent["system"] is True and "[via awx]" in rep["output"] and "Reinício agendado para daqui a 3" in rep["output"]
        monkeypatch.setattr(orch_tasks, "_exec", lambda *a, **k: ({"rc": 0, "out": "@@OMXJSON\n" + json.dumps({"status": "failed", "pre_script_failed": True, "message": "Pré-script falhou (5): x"}), "err": "", "engine": "awx"}, ""))
        rep = orch_tasks._patch(_task(w, "patch", {"installer": "wua", "uid": "KB5037771", "pre_script": "exit 5"}))
        assert rep["status"] == "failed" and rep["pre_script_failed"]
        monkeypatch.setattr(orch_tasks, "_exec", lambda *a, **k: ({"rc": 0, "out": "@@OMXJSON\n" + json.dumps({"rc": 2359302}), "err": "", "engine": "ansible"}, ""))
        rb = orch_tasks._rollback(_task(w, "rollback", {"package": "KB5037771"}))
        assert rb["status"] == "succeeded" and "já não estava instalado" in rb["output"]
        monkeypatch.setattr(orch_tasks, "_exec", lambda *a, **k: ({"rc": 0, "out": "sem marcador", "err": "", "engine": "ansible"}, ""))
        assert "não devolveu" in orch_tasks._inventory(_task(w, "inventory"))["output"]


# --------------------------------------------------------------------------- Semaphore REAL a executar as tarefas do OMXPatch


@needs_semaphore
def test_tasks_run_end_to_end_through_a_real_semaphore(app, tenant, semaphore):
    with app.app_context():
        c = Connector(tenant_id=tenant.id, kind="semaphore", base_url=semaphore["url"], verify_tls=False, enabled=True,
                      options=json.dumps({"repo_url": semaphore["repo_url"], "repo_branch": "main", "poll_seconds": 0.5, "skip_galaxy_install": True}))
        store.set_secrets(c, {"token": semaphore["token"]})
        db.session.add(c)
        app.config["UPDATE_ENGINE"] = "auto"
        assert orch.engine_for(tenant.id) == "semaphore"                                   # configurado e ativo: é o motor
        a = _linux(tenant, "semreal", "10.9.9.20")
        inv = ansible_runner.run_task(_task(a, "inventory"))
        assert inv["status"] == "succeeded" and "Ubuntu" in inv["os_name"] and "por semaphore" in inv["output"], inv.get("output")
        sim = ansible_runner.run_task(_task(a, "simulate", {"package": "bash", "installer": "apt"}))
        assert sim["status"] == "succeeded" and sim["predicted"]["version_before"], sim.get("output")
        scan = ansible_runner.run_task(_task(a, "update_scan"))
        assert scan["status"] == "succeeded" and "[via semaphore]" in scan["output"], scan.get("output")


def test_replay_transport_understands_sudo_prefixed_commands():
    """Fora de root os comandos chegam com «sudo -n env …»: a simulação tem de os reconhecer (defeito apanhado no CI, que corre sem root)."""
    sec = {"uid": "1001", "tools": "apt-get\ndpkg", "ver": "1.2-3", "df": "Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 1000 50000 2% /",
           "o_apt": "Inst bash [1.2-3] (1.2-4 Ubuntu [amd64])", "r_apt": "0", "reboot": "no"}
    t = orch_tasks.ReplayTransport(sec)
    assert t.run("id -u").out.strip() == "1001" and t.run("sudo -n true").rc == 0
    assert "50000" in t.run("sudo -n df -Pm / 2>&1").out and "50000" in t.run("df -Pm / 2>&1").out
    assert t.run("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -s install --only-upgrade bash 2>&1").out.startswith("Inst bash")
    assert t.run("sudo -n dpkg-query -W -f '${Version}' bash 2>&1").out.strip() == "1.2-3"
    assert t.run("command -v apt-get").rc == 0 and t.run("command -v dnf").rc == 1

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
case "$*" in
  *"-s dist-upgrade"*) [ -f "$S/pending" ] && echo "Inst openssl [3.0.13-1] (3.0.13-4 Ubuntu:24.04/noble-security [amd64])"; exit 0 ;;
  *dist-upgrade*) rm -f "$S/pending"; echo "dist-upgrade ok"; echo "3.0.13-4" > "$S/openssl.ver"; exit 0 ;;
esac
case "$1" in
  update) exit 0 ;;
  install)
    for a in "$@"; do pkg="$a"; done
    case "$*" in
      *--only-upgrade*) echo "3.0.13-4" > "$S/$pkg.ver"; rm -f "$S/pending"; echo "Setting up $pkg (3.0.13-4)" ;;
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
    # fora de root (CI) o script usa «sudo -n», que repõe o PATH e correria o apt-get verdadeiro: um sudo falso mantém o PATH com os falsos
    FAKE_SUDO = "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n"
    for name, body in (("apt-get", FAKE_APT), ("dpkg-query", FAKE_DPKG), ("shutdown", FAKE_SHUTDOWN), ("sudo", FAKE_SUDO)):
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


def test_why_not_explains_the_fallbacks(app, tenant, monkeypatch):
    monkeypatch.setattr(orch, "missing_collections", lambda: [])
    with app.app_context():
        mac = _asset(tenant, "mac1", os_family="macos", ip="10.9.8.1")
        win = _asset(tenant, "win1", os_family="windows", ip="10.9.8.2")
        assert "macos" in orch_tasks.why_not(_task(mac, "inventory"))
        assert "só no repositório local" in orch_tasks.why_not(_task(win, "patch", {"installer": "msi"}))
        assert orch_tasks.why_not(_task(win, "patch", {"installer": "wua", "uid": "KB5037771"})) == ""
        assert orch_tasks.why_not(_task(win, "validate")) == "" and orch_tasks.why_not(_task(win, "os_update")) == ""
        assert "winget" in orch_tasks.why_not(_task(win, "sw_update")) and orch_tasks.why_not(_task(win, "control")) == "tipo de tarefa fora do motor de playbooks"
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
    sec = {"uid": "1001", "sudo": "yes", "tools": "apt-get\ndpkg", "ver": "1.2-3", "df": "Filesystem 1048576-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 1000 50000 2% /",
           "o_apt": "Inst bash [1.2-3] (1.2-4 Ubuntu [amd64])", "r_apt": "0", "reboot": "no"}
    t = orch_tasks.ReplayTransport(sec)
    assert t.run("id -u").out.strip() == "1001" and t.run("sudo -n true").rc == 0
    assert "50000" in t.run("sudo -n df -Pm / 2>&1").out and "50000" in t.run("df -Pm / 2>&1").out
    assert t.run("sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -s install --only-upgrade bash 2>&1").out.startswith("Inst bash")
    assert t.run("sudo -n dpkg-query -W -f '${Version}' bash 2>&1").out.strip() == "1.2-3"
    assert t.run("command -v apt-get").rc == 0 and t.run("command -v dnf").rc == 1
    assert orch_tasks.ReplayTransport({**sec, "sudo": "no"}).run("sudo -n true").rc == 1                  # sem sudo: a simulação marca «sem privilégios»


def test_not_root_without_sudo_is_explicit_for_mutating_tasks(app, tenant, monkeypatch):
    """Patch/reversão sem root nem sudo: mensagem clara (e nada é instalado), em vez de «sem ligação»."""
    with app.app_context():
        a = _linux(tenant, "noroot", "10.9.7.1")
        monkeypatch.setattr(orch_tasks, "_exec", lambda *x, **k: ({"rc": 0, "out": "@@noroot\n@@end\n", "err": "", "engine": "ansible"}, ""))
        for t in (_task(a, "patch", {"package": "openssl", "installer": "apt"}), _task(a, "rollback", {"package": "openssl", "target_version": "1.0"})):
            rep = ansible_runner.run_task(t)
            assert rep["status"] == "failed" and "não é root" in rep["output"] and "NOPASSWD" in rep["output"]


def test_sudo_password_failures_are_not_reported_as_connection_problems():
    msg = orch_tasks._explain('fatal: [asset1]: FAILED! => {"changed": false, "msg": "Task failed: Missing sudo password"}', 2)
    assert "sudo pede palavra-passe" in msg and "Sem ligação" not in msg
    assert "Sem ligação" in orch_tasks._explain('fatal: [a]: UNREACHABLE! => {"msg": "Connection timed out"}', 4)


def test_real_validation_and_os_update_assess(app, tenant):
    """Validação e avaliação do sistema por scripts (sem módulos Ansible no destino): num Ubuntu real."""
    with app.app_context():
        a = _linux(tenant, "real10", "10.9.9.10")
        val = ansible_runner.run_task(_task(a, "validate", {"software": "bash", "patched_at_epoch": 1, "patch": {"package": "bash", "version_fixed": "1.0"}}))
        assert val["status"] == "succeeded" and val["checks"]["patch_installed"] is True and "pacote bash =" in val["output"], val.get("output")
        low = ansible_runner.run_task(_task(a, "validate", {"patch": {"package": "bash", "version_fixed": "999.0"}}))
        assert low["checks"]["patch_installed"] is False
        ass = ansible_runner.run_task(_task(a, "os_update", {"mode": "assess", "security_only": True}))
        assert ass["status"] == "succeeded" and ass["mode"] == "assess" and isinstance(ass["pending"], list) and ass["pending_count"] == len(ass["pending"]), ass.get("output")


def test_os_update_apply_installs_only_security_and_reports_what_was_applied(app, tenant, fake_pm):
    with app.app_context():
        a = _linux(tenant, "real11", "10.9.9.11")
        (fake_pm / "pending").write_text("1")
        rep = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "security_only": True, "reboot_policy": "none"}))
        assert rep["status"] == "succeeded" and rep["mode"] == "apply", rep.get("output")
        assert [x["package"] for x in rep["applied"]] == ["openssl"] and "1 atualizada(s)" in rep["output"] and (fake_pm / "openssl.ver").read_text().strip() == "3.0.13-4"
        assert "--only-upgrade" in (fake_pm / "apt.log").read_text()                       # só segurança: nunca um dist-upgrade geral
        again = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "security_only": True}))
        assert again["status"] == "succeeded" and again["applied"] == [] and "Nada a instalar" in again["output"]
        (fake_pm / "pending").write_text("1")
        full = ansible_runner.run_task(_task(a, "os_update", {"mode": "apply", "reboot_policy": "force", "reboot_notice_min": 4}))
        assert full["status"] == "succeeded" and "+4" in (fake_pm / "shutdown.log").read_text() and "Reinício agendado para daqui a 4" in full["output"]


def test_windows_falls_back_to_native_when_the_local_ansible_lacks_its_collection(app, tenant, monkeypatch):
    """Sem a coleção ansible.windows o Ansible local não corre PowerShell: usa-se o motor nativo e diz-se porquê (em vez de «módulo não encontrado»)."""
    with app.app_context():
        win = _asset(tenant, "winlocal", os_family="windows", ip="10.9.6.1")
        lin = _linux(tenant, "linlocal", "10.9.6.2")
        monkeypatch.setattr(orch, "missing_collections", lambda: ["ansible.windows", "community.general"])
        assert "ansible.windows" in orch_tasks.why_not(_task(win, "inventory")) and "ansible-doctor --fix" in orch_tasks.why_not(_task(win, "patch", {"installer": "wua", "uid": "KB5037771"}))
        assert orch_tasks.why_not(_task(lin, "inventory")) == ""                         # Linux só usa módulos nativos do Ansible
        monkeypatch.setattr(orch, "missing_collections", lambda: [])
        assert orch_tasks.why_not(_task(win, "inventory")) == ""


def test_auto_does_not_pick_a_broken_local_ansible(app, tenant, monkeypatch):
    with app.app_context():
        from omxpatch.engine import ansible_doctor
        app.config["UPDATE_ENGINE"] = "auto"
        monkeypatch.setattr(ansible_runner, "available", lambda: True)
        monkeypatch.setattr(ansible_doctor, "diagnose", lambda *a, **k: {"ok": False, "reason": "broken"})
        assert orch.engine_for(tenant.id) == "native"
        monkeypatch.setattr(ansible_doctor, "diagnose", lambda *a, **k: {"ok": True, "reason": "missing_collections", "missing_collections": ["ansible.windows"]})
        assert orch.engine_for(tenant.id) == "ansible"


def test_windows_over_local_ansible_wmi_uses_the_validated_native_engine(app, tenant, monkeypatch):
    """O Windows por WMI pelo Ansible local não está validado num Windows real; o motor nativo WMI está: fica nativo, com a razão."""
    with app.app_context():
        win = _asset(tenant, "winwmi", os_family="windows", ip="10.9.5.1")
        monkeypatch.setattr(orch, "missing_collections", lambda: [])
        monkeypatch.setattr(orch_tasks.ansible_engine, "build_inventory", lambda assets, *a, **k: {"all": {"hosts": {f"asset{assets[0].id}": {"ansible_connection": "omx_wmi"}}}})
        assert "ainda não foi validado" in orch_tasks.why_not(_task(win, "inventory"))
        monkeypatch.setattr(orch_tasks.ansible_engine, "build_inventory", lambda assets, *a, **k: {"all": {"hosts": {f"asset{assets[0].id}": {"ansible_connection": "winrm"}}}})
        assert orch_tasks.why_not(_task(win, "inventory")) == ""                       # WinRM/SSH: playbooks


def test_sshpass_missing_is_explained(app):
    msg = orch_tasks._explain("to use the 'ssh' connection type with passwords or pkcs11_provider, you must install the sshpass program", 2)
    assert "sshpass" in msg and "apt-get install sshpass" in msg


def test_exec_linux_playbook_is_python_and_json_independent():
    """O executor Linux usa «raw» (sem Python no destino, sem JSON): banners/MOTD/perfis ruidosos não o fazem falhar
    com «Module result deserialization failed: No start of json char found»."""
    from pathlib import Path
    pb = (Path(__file__).resolve().parent.parent / "ansible" / "exec_linux.yml").read_text()
    assert "ansible.builtin.raw" in pb and "ansible.builtin.shell" not in pb and "b64encode" in pb


FAKE_YUM = """#!/bin/sh
S="$OMX_STATE"
case "$*" in
  *clean*) touch "$S/cleaned"; exit 0 ;;
  *upgrade*) pkg=""; for a in "$@"; do pkg="$a"; done
    if [ "$PM_ALWAYS_404" = 1 ] || [ ! -f "$S/cleaned" ]; then
      echo "https://repo.example/rpms/$pkg.rpm: [Errno 14] HTTPS Error 404 - Not Found"; echo "Error downloading packages: No more mirrors to try."; exit 1
    fi
    echo "3.0.13-4" > "$S/$pkg.ver"; echo "Updated $pkg" ;;
esac
"""
FAKE_RPM = """#!/bin/sh
for a in "$@"; do p="$a"; done
[ -f "$OMX_STATE/$p.ver" ] && { printf '%s' "$(cat "$OMX_STATE/$p.ver")"; exit 0; }
echo "package $p is not installed"; exit 1
"""


def _yum_only(fake_pm, monkeypatch):
    """Um PATH onde só existem o yum/rpm falsos como gestores de pacotes (o apt-get real e o falso ficam de fora)."""
    only = fake_pm.parent / "yumonly"
    only.mkdir()
    import shutil
    extra = [os.path.dirname(w) for w in (shutil.which("ansible-playbook"), shutil.which("python3"), shutil.which("sshpass")) if w]
    for d in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] + extra:             # o ansible/python podem estar num venv fora destes diretórios
        if os.path.isdir(d):
            for n in os.listdir(d):
                if n not in ("apt-get", "dnf", "zypper", "yum", "rpm", "dpkg-query", "shutdown", "sudo") and not (only / n).exists():
                    os.symlink(os.path.join(d, n), only / n)
    for n, body in (("yum", FAKE_YUM), ("rpm", FAKE_RPM), ("shutdown", FAKE_SHUTDOWN), ("sudo", "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n")):
        f = only / n
        f.write_text(body)
        f.chmod(f.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", str(only))
    return only


def test_yum_404_is_retried_once_after_cleaning_metadata(app, tenant, fake_pm, monkeypatch):
    _yum_only(fake_pm, monkeypatch)
    with app.app_context():
        a = _linux(tenant, "real7", "10.9.9.7")
        rep = ansible_runner.run_task(_task(a, "patch", {"package": "openssl", "installer": "yum"}))
        assert rep["status"] == "succeeded" and rep["installed_version"] == "3.0.13-4", rep["output"]
        assert "a limpar a cache e a repetir" in rep["output"] and (fake_pm / "cleaned").exists()


def test_yum_404_that_persists_explains_the_probable_cause(app, tenant, fake_pm, monkeypatch):
    _yum_only(fake_pm, monkeypatch)
    monkeypatch.setenv("PM_ALWAYS_404", "1")
    with app.app_context():
        a = _linux(tenant, "real8", "10.9.9.8")
        rep = ansible_runner.run_task(_task(a, "patch", {"package": "openssl", "installer": "yum"}))
        assert rep["status"] == "failed" and "CAUSA PROVÁVEL" in rep["output"] and "yum clean all" in rep["output"]

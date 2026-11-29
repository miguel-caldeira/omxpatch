"""``omxpatch lab-check``: validação só de leitura em equipamentos reais (aqui: SSH real, firewalls e Windows simulados)."""
from __future__ import annotations

import json

import pytest

from omxpatch import cli, labcheck
from tests.fake_fw import Fake
from tests.test_native_inventory import FakeWin
from tests.test_transports import needs_sshd, sshd  # noqa: F401  (fixture)


def _states(rep):
    return {r["name"]: r["state"] for r in rep.rows}


@needs_sshd
def test_linux_host_check_against_real_ssh(app, sshd):
    rep = labcheck.Report("t")
    labcheck.check_host(rep, "ssh", "127.0.0.1", sshd["user"], "Senha-Teste-1", port=sshd["port"])
    st = _states(rep)
    assert st[f"Porta {sshd['port']} — SSH"] == "ok" and st["Autenticação"] == "ok" and st["Inventário"] == "ok" and st["Descoberta de atualizações"] in ("ok",)
    assert st["Root ou sudo sem palavra-passe (necessário para aplicar patches)"] == "warn"           # utilizador de teste: sem sudo → aviso, não falha
    assert rep.ok() and "| ✔ | Inventário |" in rep.markdown() and rep.data()["ok"] is True
    bad = labcheck.Report("t")
    labcheck.check_host(bad, "ssh", "127.0.0.1", sshd["user"], "errada", port=sshd["port"])
    assert not bad.ok() and "Confirme utilizador" in bad.markdown()
    closed = labcheck.Report("t")
    labcheck.check_host(closed, "ssh", "127.0.0.1", "u", "p", port=1)
    assert not closed.ok() and "Abra a porta" in closed.markdown()


@needs_sshd
def test_cli_writes_report_without_secrets_and_exit_code(app, sshd, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(cli, "_app", lambda *a, **k: app)
    out = tmp_path / "rel"
    rc = cli.main(["lab-check", "--linux", f"{sshd['user']}:Senha-Teste-1@127.0.0.1:{sshd['port']}", "--out", str(out)])
    assert rc == 0
    md, js = (tmp_path / "rel.md").read_text(), json.loads((tmp_path / "rel.json").read_text())
    assert "Senha-Teste-1" not in md and "Senha-Teste-1" not in json.dumps(js) and js["ok"] is True
    assert cli.main(["lab-check", "--linux", f"{sshd['user']}:errada@127.0.0.1:{sshd['port']}"]) == 1
    assert cli.main(["lab-check"]) == 2


def test_parse_target():
    assert labcheck.parse_target("root:S3nha@srv.corp:2222") == {"user": "root", "password": "S3nha", "host": "srv.corp", "port": 2222}
    assert labcheck.parse_target("DOM\\admin@10.0.0.5")["user"] == "DOM\\admin"
    with pytest.raises(ValueError):
        labcheck.parse_target("")


class _Win(FakeWin):
    def connect(self):
        return self


def test_windows_host_check_with_deep_creates_and_deletes_the_probe_task(app, monkeypatch):
    payload = json.dumps({"status": "succeeded", "os_name": "Windows Server 2022", "os_version": "10.0", "fqdn": "w", "ip": "10.0.0.9", "reboot_pending": False,
                          "hotfixes": [], "software": [{"name": "7-Zip", "version": "23"}], "open_ports": [135, 445], "hardware": {}}).encode()
    fake = _Win(payload)
    monkeypatch.setattr(labcheck, "make_transport", lambda kind, **kw: fake)
    monkeypatch.setattr(labcheck, "_tcp", lambda h, p: (True, "aberta"))
    # a descoberta WUA devolve JSON de lista; o fake devolve sempre o mesmo ficheiro: usa lista vazia para a descoberta
    from omxpatch.engine import native_exec
    monkeypatch.setattr(native_exec, "_wua_scan", lambda t: ([], "wua", "0 atualização(ões) do Windows Update"))
    rep = labcheck.Report("t")
    labcheck.check_host(rep, "wmi", "10.0.0.9", "DOM\\admin", "pw", deep=True)
    st = _states(rep)
    assert st["Inventário"] == "ok" and st["Descoberta de atualizações"] == "ok" and st["Criar tarefa agendada como SYSTEM (necessário para instalar KB)"] == "ok"
    assert any("schtasks /Create /TN OMXPatchLabCheck" in c and "/RU SYSTEM" in c for c in fake.cmds) and any(c.startswith("schtasks /Delete /TN OMXPatchLabCheck") for c in fake.cmds)
    shallow = labcheck.Report("t")
    labcheck.check_host(shallow, "wmi", "10.0.0.9", "DOM\\admin", "pw", deep=False)
    assert _states(shallow)["Criar tarefa agendada como SYSTEM"] == "warn"


def test_firewall_check_reports_missing_group_with_the_fix(app, tmp_path):
    f = Fake("forti", tmp_path / "x") if (tmp_path / "x").mkdir() is None else None
    try:
        rep = labcheck.Report("t")
        labcheck.check_firewall(rep, "fortios", f"https://127.0.0.1:{f.port}", "TOK", verify=False)
        assert rep.ok() and sum(1 for r in rep.rows if r["state"] == "ok") == 3                 # porta + 2 grupos
        f.groups.pop("OMX-ISOLATE")
        rep2 = labcheck.Report("t")
        labcheck.check_firewall(rep2, "fortios", f"https://127.0.0.1:{f.port}", "TOK", verify=False)
        assert not rep2.ok() and "19.13" in rep2.markdown()
        rep3 = labcheck.Report("t")
        labcheck.check_firewall(rep3, "fortios", f"https://127.0.0.1:{f.port}", "ERRADO", verify=False)
        assert not rep3.ok()
    finally:
        f.stop()


def test_omxvuln_check_uses_the_diagnostic(app, monkeypatch):
    from omxpatch.connectors import omxvuln
    monkeypatch.setattr(omxvuln, "diagnose", lambda c: {"ok": False, "steps": [{"name": "URL de destino", "ok": True, "detail": c.base_url, "hint": ""},
                                                                                 {"name": "Autenticação (token)", "ok": False, "detail": "HTTP 401", "hint": "Token recusado"}]})
    rep = labcheck.Report("t")
    labcheck.check_omxvuln(rep, "https://omxvuln.lab", "TK")
    assert not rep.ok() and "Token recusado" in rep.markdown() and "https://omxvuln.lab" in rep.markdown()


def test_closed_ports_are_all_reported_with_the_firewall_hint_and_nothing_else_is_skipped_silently(app, monkeypatch):
    monkeypatch.setattr(labcheck, "_tcp", lambda h, p: (True, "aberta") if p == 135 else (False, "timed out"))
    rep = labcheck.Report("t")
    labcheck.check_host(rep, "wmi", "10.0.0.5", "adm", "pw")
    st = _states(rep)
    assert st["Porta 135 — RPC/DCOM"] == "ok" and st["Porta 445 — SMB"] == "fail" and st["Restantes verificações"] == "warn"
    md = rep.markdown()
    assert "FPS-SMB-In-TCP" in md and "WMI-RPCSS-In-TCP" in md and "Abra as portas 445" in md


def test_cli_lab_check_leaves_no_files_behind(app, tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setattr(cli, "_app", lambda *a, **k: seen.update(k) or app)
    assert cli.main(["lab-check", "--linux", "u:p@127.0.0.1:1"]) == 1
    assert seen["DATA_DIR"].startswith("/tmp/omxpatch-lab-") or "omxpatch-lab-" in seen["DATA_DIR"]
    import os
    assert not os.path.exists(seen["DATA_DIR"])                      # a pasta temporária foi apagada

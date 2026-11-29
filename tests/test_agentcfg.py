"""Definições de ligação dos agentes: servidor/porta, diagnóstico de certificado «não reconhecido», rotação, importação, comandos."""
from __future__ import annotations

import socket
import ssl
import threading

import pytest

from omxpatch import installers, tls
from omxpatch.engine import agentcfg, settings as st


@pytest.fixture
def cfg(app, tmp_path):
    c = dict(app.config)
    c.update(DATA_DIR=str(tmp_path), TLS_ENABLED=True, AGENT_TLS_CERT="", AGENT_TLS_KEY="", AGENT_SERVER_IP="10.1.2.3", AGENT_SERVER_URLS="https://10.1.2.3:4444,https://omxpatchcli.oramix.local:4444",
             AGENT_BASE_URL="https://omxpatchcli.oramix.local:4444", AGENT_PORT=4444)
    return c


def _tls_server(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)

    def run():
        for _ in range(2):
            try:
                c, _a = srv.accept()
                with ctx.wrap_socket(c, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass
    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


def test_settings_accept_valid_connection_values_and_reject_bad_ones():
    ok, errs = st.validate({"AGENT_BASE_URL": "https://10.0.0.5:4444", "AGENT_SERVER_URLS": "https://a.example:4444, https://[fd00::1]:4444", "AGENT_SERVER_IP": "10.0.0.5,fd00::1", "AGENT_PORT": "4455"})
    assert not errs and ok["AGENT_PORT"] == 4455 and ok["AGENT_SERVER_IP"] == "10.0.0.5,fd00::1"
    _, errs = st.validate({"AGENT_BASE_URL": "https://x/path", "AGENT_SERVER_URLS": "http://insegura:4444", "AGENT_SERVER_IP": "não-ip", "AGENT_PORT": "70000"})
    assert len(errs) == 4
    assert not st.validate({"AGENT_BASE_URL": ""})[1]                      # vazio = automático


def test_san_problem_is_the_unrecognized_certificate_cause(cfg):
    cert, key, _m = tls.paths(cfg, "agent")
    info = tls.generate(cfg, cert, key, "agent")
    assert agentcfg.san_problems(cfg, info) == []                          # os nomes/IPs configurados entram no SAN
    cfg["AGENT_SERVER_URLS"] = "https://10.9.9.9:4444,https://outro.exemplo.pt:4444"
    probs = agentcfg.san_problems(cfg, info)
    assert "o IP 10.9.9.9 não consta no certificado" in probs and "o nome outro.exemplo.pt não consta no certificado" in probs
    assert agentcfg.view(cfg)["problems"] == probs


def test_probe_recognizes_published_pin_and_flags_a_foreign_certificate(cfg, tmp_path):
    cert, key, _m = tls.paths(cfg, "agent")
    info = tls.generate(cfg, cert, key, "agent")
    srv, port = _tls_server(cert, key)
    r = agentcfg.probe(f"https://127.0.0.1:{port}", [info["sha256"]])
    assert r["ok"] and "reconhecido" in r["steps"][-1]["detail"] and r["sha256"] == info["sha256"].replace(":", "").lower()
    srv.close()
    other = tmp_path / "o"
    ocert, okey = other / "c.crt", other / "c.key"
    tls.generate(cfg, ocert, okey, "agent")
    srv2, port2 = _tls_server(ocert, okey)
    bad = agentcfg.probe(f"https://127.0.0.1:{port2}", [info["sha256"]])
    assert not bad["ok"] and "NÃO RECONHECIDO" in bad["steps"][-1]["detail"]
    srv2.close()
    closed = agentcfg.probe(f"https://127.0.0.1:{port2}", [])
    assert not closed["ok"] and closed["steps"][0]["ok"] is False


def test_rotation_prepare_publishes_both_pins_and_promote_switches(cfg):
    cert, key, _m = tls.paths(cfg, "agent")
    cur = tls.generate(cfg, cert, key, "agent")
    nxt = agentcfg.prepare_next(cfg)
    pins = tls.agent_pins(cfg)
    assert pins == [cur["sha256"].replace(":", "").lower(), nxt["sha256"].replace(":", "").lower()]       # os agentes passam a conhecer as duas
    assert agentcfg.promote_now(cfg)
    assert tls.info(cert)["sha256"] == nxt["sha256"] and tls.agent_pins(cfg) == [nxt["sha256"].replace(":", "").lower()]
    assert not agentcfg.promote_now(cfg)                                    # nada a promover


def test_import_own_certificate_validates_pair(cfg, tmp_path):
    ocert, okey = tmp_path / "x" / "c.crt", tmp_path / "x" / "c.key"
    info = tls.generate(cfg, ocert, okey, "agent")
    got = agentcfg.import_next(cfg, ocert.read_bytes(), okey.read_bytes())
    assert got["sha256"] == info["sha256"] and tls.next_paths(cfg, "agent")[0].is_file()
    ocert2, okey2 = tmp_path / "y" / "c.crt", tmp_path / "y" / "c.key"
    tls.generate(cfg, ocert2, okey2, "agent")
    with pytest.raises(ValueError, match="não corresponde"):
        agentcfg.import_next(cfg, ocert.read_bytes(), okey2.read_bytes())
    with pytest.raises(ValueError, match="PEM inválido"):
        agentcfg.import_next(cfg, b"lixo", b"lixo")


def test_install_commands_use_the_agent_port_for_powershell_and_ssh():
    c = agentcfg.commands("https://10.1.2.3:4455")
    assert c["port"] == 4455 and "Test-NetConnection 10.1.2.3 -Port 4455" in c["ps_test"] and "nc -zv 10.1.2.3 4455" in c["ssh_test"]
    assert c["ps_remote"].startswith("Invoke-Command") and c["ssh_remote"].startswith("ssh root@")


def test_installer_explains_connection_and_certificate_failures():
    boot = installers.BOOT_PY
    for text in ("sem resposta de", "ligação recusada", "NÃO RECONHECIDO", "Definições do agente"):
        assert text in boot
    compile(boot, "boot", "exec")


def test_settings_page_save_and_test(app, tenant, alpha_admin):
    page = alpha_admin.get("/agents/settings").get_data(as_text=True)
    assert "Definições do agente" in page and "Porta de escuta dos agentes" in page and "Test-NetConnection" in page
    r = alpha_admin.post("/agents/settings/save", data={"val_AGENT_SERVER_URLS": "https://10.8.8.8:4444", "val_AGENT_PORT": "4444"}, follow_redirects=True).get_data(as_text=True)
    assert "gravada" in r
    assert app.config["AGENT_SERVER_URLS"] == "https://10.8.8.8:4444"
    bad = alpha_admin.post("/agents/settings/save", data={"val_AGENT_BASE_URL": "ftp://x"}, follow_redirects=True).get_data(as_text=True)
    assert "URL do servidor de agentes" in bad and "https://nome-ou-ip" in bad
    t = alpha_admin.post("/agents/settings/test", data={"url": "https://127.0.0.1:1"}).get_data(as_text=True)
    assert "TCP 127.0.0.1:1" in t
    assert alpha_admin.post("/agents/settings/cert", data={"action": "promote"}, follow_redirects=True).status_code == 200

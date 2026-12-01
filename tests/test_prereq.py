"""Verificação dos pré-requisitos da instalação: níveis, mensagens de correção, códigos de saída do comando e deteção de faltas reais."""
from __future__ import annotations

import argparse
import json

from omxpatch import cli
from omxpatch.engine import prereq


def _by(rows):
    return {r["id"]: r for r in rows}


def test_checks_report_missing_tools_with_a_fix(monkeypatch):
    monkeypatch.setattr(prereq, "_bin", lambda n: "" if n in ("sshpass", "curl") else f"/usr/bin/{n}")
    monkeypatch.setattr(prereq, "_lib", lambda m: m not in ("jmespath", "impacket"))
    rows = _by(prereq.checks({"ANSIBLE_ENABLED": False, "DATA_DIR": "/tmp"}))
    assert not rows["bin:sshpass"]["ok"] and rows["bin:sshpass"]["level"] == prereq.OPTIONAL and "apt-get install sshpass" in rows["bin:sshpass"]["fix"]       # sem Ansible: opcional
    assert not rows["lib:impacket"]["ok"] and rows["lib:impacket"]["level"] == prereq.CRITICAL and "ansible-doctor --fix" in rows["lib:impacket"]["fix"]
    assert rows["lib:jmespath"]["level"] == prereq.RECOMMENDED and not rows["lib:jmespath"]["ok"] and rows["python"]["ok"] and rows["data-dir"]["ok"]
    rows = _by(prereq.checks({"ANSIBLE_ENABLED": True, "DATA_DIR": "/tmp"}))
    assert rows["bin:sshpass"]["level"] == prereq.CRITICAL                                                  # com Ansible, o sshpass é obrigatório (SSH com palavra-passe)


def test_postgres_url_requires_its_driver(monkeypatch):
    monkeypatch.setattr(prereq, "_bin", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(prereq, "_lib", lambda m: m != "psycopg")
    rows = _by(prereq.checks({"ANSIBLE_ENABLED": False, "DATA_DIR": "/tmp", "DATABASE_URL": "postgresql+psycopg://u@h/db"}))
    assert not rows["db-driver"]["ok"] and rows["db-driver"]["level"] == prereq.CRITICAL and "pip install psycopg" in rows["db-driver"]["fix"] and "libpq5" in rows["db-driver"]["fix"]
    assert "db-driver" not in _by(prereq.checks({"ANSIBLE_ENABLED": False, "DATA_DIR": "/tmp", "DATABASE_URL": "sqlite:////tmp/x.db"}))


def test_collections_are_reported_from_the_ansible_doctor(monkeypatch):
    from omxpatch.engine import ansible_doctor
    monkeypatch.setattr(prereq, "_bin", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(ansible_doctor, "diagnose", lambda *a, **k: {"ok": True, "reason": "missing_collections", "version": "2.22", "missing_collections": ["ansible.windows", "community.general"], "fix": "x"})
    rows = _by(prereq.checks({"ANSIBLE_ENABLED": True, "DATA_DIR": "/tmp"}))
    assert rows["ansible"]["ok"] and not rows["collections:windows"]["ok"] and "community.general" in rows["collections:other"]["detail"]
    monkeypatch.setattr(ansible_doctor, "diagnose", lambda *a, **k: {"ok": False, "reason": "broken", "fix": "reinstale", "missing_collections": []})
    assert not _by(prereq.checks({"ANSIBLE_ENABLED": True, "DATA_DIR": "/tmp"}))["ansible"]["ok"]


def test_exit_codes_strict_and_strict_all(app, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_app", lambda *a, **k: app)
    rows = [prereq._row("a", "crítico ok", prereq.CRITICAL, True), prereq._row("b", "rec em falta", prereq.RECOMMENDED, False, "x", "corrija")]
    monkeypatch.setattr(prereq, "checks", lambda cfg=None: rows)
    ns = lambda **k: argparse.Namespace(**{"strict": False, "strict_all": False, "json": False, **k})  # noqa: E731
    assert cli.cmd_prereq(ns()) == 0 and "corrija" in capsys.readouterr().out
    assert cli.cmd_prereq(ns(strict=True)) == 0                                   # só o recomendado falta
    assert cli.cmd_prereq(ns(strict_all=True)) == 1
    rows.append(prereq._row("c", "crítico em falta", prereq.CRITICAL, False, "", "instale"))
    assert cli.cmd_prereq(ns(strict=True)) == 1 and cli.cmd_prereq(ns()) == 0
    capsys.readouterr()
    cli.cmd_prereq(ns(json=True))
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["critical_failed"] == ["c"] and data["summary"]["recommended_failed"] == ["b"] and len(data["checks"]) == 3


def test_real_environment_has_the_python_prerequisites(app):
    """Neste ambiente de teste (pacote completo instalado) os pré-requisitos críticos de Python e SSH existem."""
    rows = _by(prereq.checks({"ANSIBLE_ENABLED": False, "DATA_DIR": str(app.config["DATA_DIR"])}))
    import importlib.util as iu
    # paramiko/impacket só existem no pacote completo (o job de testes do CI instala apenas requirements.txt)
    extra = tuple(f"lib:{m}" for m in ("paramiko", "impacket") if iu.find_spec(m))
    for cid in ("python", "lib:flask", "lib:cryptography", "data-dir", "bin:ssh") + extra:
        assert rows[cid]["ok"], rows[cid]

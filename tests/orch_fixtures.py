"""Servidores reais/simulados para testar os motores de execução: um Semaphore REAL (binário compilado) e um AWX simulado."""
from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
SEM_BIN = os.environ.get("OMX_SEMAPHORE_BIN") or "/tmp/semaphore_bin"
needs_semaphore = pytest.mark.skipif(not (os.path.isfile(SEM_BIN) and os.access(SEM_BIN, os.X_OK)),
                                     reason="binário do Semaphore não encontrado (OMX_SEMAPHORE_BIN ou /tmp/semaphore_bin)")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_repo(dest: Path, extra: dict | None = None) -> str:
    """Repositório Git local com a pasta ``ansible/`` do OMXPatch (mais ficheiros de teste)."""
    shutil.copytree(ROOT / "ansible", dest / "ansible", ignore=shutil.ignore_patterns("__pycache__"))
    for name, text in (extra or {}).items():
        (dest / "ansible" / name).write_text(text)
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    for cmd in (["git", "init", "-q", "-b", "main"], ["git", "add", "-A"], ["git", "commit", "-q", "-m", "playbooks"]):
        subprocess.run(cmd, cwd=dest, env=env, check=True, capture_output=True)
    return f"file://{dest}"


@pytest.fixture(scope="session")
def semaphore(tmp_path_factory):
    """Semaphore UI real, com SQLite, a correr numa porta livre. Devolve {url, token, repo_url}."""
    if not (os.path.isfile(SEM_BIN) and os.access(SEM_BIN, os.X_OK)):
        pytest.skip("sem binário do Semaphore")
    base = tmp_path_factory.mktemp("semaphore")
    port = free_port()
    b = lambda: base64.b64encode(os.urandom(32)).decode()  # noqa: E731
    cfg = {"sqlite": {"host": str(base / "db.sqlite")}, "dialect": "sqlite", "port": f":{port}", "interface": "127.0.0.1", "tmp_path": str(base / "tmp"),
           "cookie_hash": b(), "cookie_encryption": b(), "access_key_encryption": b(), "web_host": f"http://127.0.0.1:{port}"}
    (base / "config.json").write_text(json.dumps(cfg))
    env = {**os.environ, "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"], "HOME": str(base)}
    subprocess.run([SEM_BIN, "user", "add", "--admin", "--login", "admin", "--name", "Admin", "--email", "a@b.c", "--password", "Sem-Test-1!", "--config", str(base / "config.json")],
                   check=True, capture_output=True, env=env)
    log = open(base / "server.log", "w")
    proc = subprocess.Popen([SEM_BIN, "server", "--config", str(base / "config.json")], stdout=log, stderr=log, env=env)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            try:
                if requests.get(url + "/api/ping", timeout=2).text.strip().strip('"') == "pong":
                    break
            except requests.RequestException:
                pass
            time.sleep(0.5)
        else:
            pytest.fail("o Semaphore não arrancou: " + (base / "server.log").read_text()[-500:])
        s = requests.Session()
        assert s.post(url + "/api/auth/login", json={"auth": "admin", "password": "Sem-Test-1!"}).status_code == 204
        token = s.post(url + "/api/user/tokens").json()["id"]
        repo = make_repo(base / "repo", {"hello.yml": HELLO})
        yield {"url": url, "token": token, "repo_url": repo, "dir": base}
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()


HELLO = """---
- name: hello
  hosts: all
  gather_facts: false
  tasks:
    - ansible.builtin.debug:
        msg: 'OMXPATCH_RESULT={{ {"status": "succeeded", "who": inventory_hostname, "x": omx_x | default(""), "pw": (ansible_password | default("")) } | to_json }}'
"""


# --------------------------------------------------------------------------- AWX simulado (API v2 documentada)

AWX_STDOUT = ('PLAY [x] ***\n\nTASK [r] ***\nok: [asset7] => {\n    "msg": "OMXPATCH_RESULT={\\"status\\": \\"succeeded\\", \\"who\\": \\"asset7\\", \\"x\\": \\"ola\\"}"\n}\n\nPLAY RECAP ***\n')


class FakeAWX:
    def __init__(self):
        self.calls, self.deleted, self.state = [], [], {"project_status": "successful", "job_status": ["running", "successful"], "has_org": True, "token": "tok"}
        self.credentials, self.inventories, self.hosts, self.templates, self.launches = {}, {}, {}, {}, []
        self._id = 100


def awx_app(fake: FakeAWX):
    from flask import Flask, jsonify, request
    app = Flask("fake-awx")

    def nid():
        fake._id += 1
        return fake._id

    @app.before_request
    def auth():
        fake.calls.append((request.method, request.path))
        if request.headers.get("Authorization") != f"Bearer {fake.state['token']}":
            return jsonify({"detail": "Authentication credentials were not provided."}), 401

    @app.get("/api/v2/me/")
    def me():
        return jsonify({"results": [{"username": "omxpatch"}]})

    @app.get("/api/v2/organizations/")
    def orgs():
        return jsonify({"results": [{"id": 1, "name": request.args["name"]}] if fake.state["has_org"] else []})

    @app.get("/api/v2/projects/")
    def projects():
        return jsonify({"results": [{"id": 5, "name": "OMXPatch", "scm_url": "x", "scm_branch": "main"}] if fake.state.get("project_exists") else []})

    @app.post("/api/v2/projects/")
    def project_new():
        fake.state["project_exists"], fake.state["project_body"] = True, request.get_json()
        return jsonify({"id": 5}), 201

    @app.get("/api/v2/projects/<int:pid>/")
    def project(pid):
        return jsonify({"id": pid, "status": fake.state["project_status"]})

    @app.get("/api/v2/credential_types/")
    def ctypes():
        return jsonify({"results": [{"id": 1, "name": "Machine"}]})

    @app.post("/api/v2/credentials/")
    def cred_new():
        i = nid()
        fake.credentials[i] = request.get_json()
        return jsonify({"id": i}), 201

    @app.post("/api/v2/inventories/")
    def inv_new():
        i = nid()
        fake.inventories[i] = request.get_json()
        fake.hosts[i] = []
        return jsonify({"id": i}), 201

    @app.post("/api/v2/inventories/<int:iid>/hosts/")
    def host_new(iid):
        fake.hosts[iid].append(request.get_json())
        return jsonify({"id": nid()}), 201

    @app.get("/api/v2/job_templates/")
    def tpls():
        n = request.args["name"]
        return jsonify({"results": [dict(t, id=i) for i, t in fake.templates.items() if t["name"] == n]})

    @app.post("/api/v2/job_templates/")
    def tpl_new():
        i = nid()
        fake.templates[i] = request.get_json()
        return jsonify({"id": i}), 201

    @app.post("/api/v2/job_templates/<int:tid>/launch/")
    def launch(tid):
        fake.launches.append(dict(request.get_json(), template=tid))
        fake.state["polls"] = 0
        return jsonify({"job": 77, "status": "pending"}), 201

    @app.get("/api/v2/jobs/<int:jid>/")
    def job(jid):
        seq = fake.state["job_status"]
        st = seq[min(fake.state["polls"], len(seq) - 1)]
        fake.state["polls"] += 1
        return jsonify({"id": jid, "status": st})

    @app.get("/api/v2/jobs/<int:jid>/stdout/")
    def stdout(jid):
        return AWX_STDOUT, 200, {"Content-Type": "text/plain"}

    @app.delete("/api/v2/<kind>/<int:rid>/")
    def delete(kind, rid):
        fake.deleted.append((kind, rid))
        return "", 204
    return app


@pytest.fixture
def fake_awx():
    from werkzeug.serving import make_server
    import threading
    fake = FakeAWX()
    srv = make_server("127.0.0.1", free_port(), awx_app(fake))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    fake.url = f"http://127.0.0.1:{srv.server_port}"
    yield fake
    srv.shutdown()

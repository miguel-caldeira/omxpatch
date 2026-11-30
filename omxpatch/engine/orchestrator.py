"""Motor de execução das atualizações: **Ansible local**, **Semaphore** ou **AWX** (e, como último recurso, o motor nativo SSH/WMI).

Toda a mecânica de updates (inventário, descoberta, simulação, patch, validação, reversão, atualização do SO) é expressa em *playbooks*
(``ansible/``) com um contrato único — o último ``OMXPATCH_RESULT=<json>`` da saída. O que muda é **quem os executa**:

* ``ansible``   — ``ansible-playbook`` no próprio servidor (o que já existia);
* ``semaphore`` — a API REST do Semaphore UI (token): cria chave/inventário/ambiente/*template* efémeros, lança a tarefa, espera e lê a saída;
* ``awx``       — a API REST do AWX / Ansible Automation Platform (token OAuth2): inventário e credencial efémeros, *job template* persistente;
* ``native``    — SSH/WMI do próprio OMXPatch (sem Ansible), só se nenhum dos anteriores existir ou for escolhido.

``UPDATE_ENGINE = auto`` escolhe, por organização: Semaphore ou AWX se configurados e ativos → Ansible local se instalado → nativo.
Os segredos (palavras-passe, chaves SSH) **nunca** vão no texto do inventário: seguem como segredos do ambiente (Semaphore) ou como credencial (AWX)."""
from __future__ import annotations

import json
import re
import time
import uuid
from urllib.parse import quote

import requests
from flask import current_app

from ..security import OutboundURLError, check_outbound_url
from . import ansible_runner

ENGINES = ("auto", "ansible", "semaphore", "awx", "native")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# variáveis do inventário que são segredos: saem do texto do inventário e vão pelo canal seguro de cada motor
SECRET_VARS = ("ansible_password", "ansible_become_password", "ansible_ssh_pass", "ansible_ssh_private_key_passphrase", "omx_api_token", "omx_secret")
KEY_VAR = "__ssh_key__"
TERMINAL = {"semaphore": ("success", "error", "stopped"), "awx": ("successful", "failed", "error", "canceled")}


class OrchError(RuntimeError):
    """Falha do motor de execução (ligação, autenticação, configuração) — com a causa e o que fazer."""


# --------------------------------------------------------------------------- configuração e escolha do motor


def _connector(tenant_id: int | None, kind: str):
    if tenant_id is None:
        return None
    from ..connectors import store
    c = store.for_tenant(tenant_id, kind)
    return c if c is not None and c.enabled else None


def configured(tenant_id: int | None) -> list[str]:
    return [k for k in ("semaphore", "awx") if _connector(tenant_id, k) is not None]


def _local_ok() -> bool:
    """O ``ansible-playbook`` local existe E executa (não está partido)."""
    try:
        from . import ansible_doctor
        d = ansible_doctor.diagnose()
        return bool(d.get("ok")) or d.get("reason") not in ("broken", "windows")
    except Exception:  # noqa: BLE001 - nunca impede a escolha do motor
        return True


def missing_collections() -> list[str]:
    """Coleções que o Ansible local não tem (o diagnóstico fica em cache 60 s)."""
    try:
        from . import ansible_doctor
        return list(ansible_doctor.diagnose().get("missing_collections") or [])
    except Exception:  # noqa: BLE001
        return []


def engine_for(tenant_id: int | None) -> str:
    """Motor efetivo (nunca ``auto``)."""
    want = str(current_app.config.get("UPDATE_ENGINE") or "auto").lower()
    if want not in ENGINES:
        want = "auto"
    if want in ("semaphore", "awx"):
        return want
    if want == "auto":
        cfg = configured(tenant_id)
        if cfg:
            return cfg[0]
        return "ansible" if (ansible_runner.available() and _local_ok()) else "native"
    if want == "ansible":
        return "ansible"
    return "native"


def windows_override(tenant_id: int | None) -> str | None:
    """Semaphore/AWX não têm o plugin WMI do OMXPatch (impacket): o Windows liga por WinRM, o padrão desses motores."""
    return "winrm" if engine_for(tenant_id) in ("semaphore", "awx") else None


def uses_playbooks(tenant_id: int | None) -> bool:
    return engine_for(tenant_id) != "native"


# --------------------------------------------------------------------------- inventário sem segredos


def split_secrets(inventory: dict) -> tuple[dict, dict]:
    """(inventário sem segredos, {host: {variável: valor}}). Referências Jinja ficam no inventário; o valor segue como segredo."""
    inv = json.loads(json.dumps(inventory))
    secrets: dict[str, dict] = {}
    for host, v in (inv.get("all", {}).get("hosts", {}) or {}).items():
        for k in list(v):
            if k in SECRET_VARS or k == KEY_VAR:
                if v[k] not in (None, ""):
                    secrets.setdefault(host, {})[k] = v[k]
                v.pop(k, None)
        for k in SECRET_VARS:
            if k in secrets.get(host, {}):
                v[k] = "{{ (omx_host_secrets | from_json)['" + host + "']['" + k + "'] }}"
    return inv, secrets


def _single_host(inventory: dict) -> str | None:
    hosts = list((inventory.get("all", {}).get("hosts", {}) or {}))
    return hosts[0] if len(hosts) == 1 else None


def _clean(text: str) -> str:
    return ANSI.sub("", text or "")


def _result(rc: int, output: str) -> dict:
    out = _clean(output)
    return {"rc": rc, "output": out[-60000:], "result": ansible_runner.parse_result(out)}


# --------------------------------------------------------------------------- HTTP comum


class Api:
    def __init__(self, base: str, token: str, verify: bool, kind: str, timeout: int = 30):
        self.base, self.verify, self.timeout, self.kind = base.rstrip("/"), verify, timeout, kind
        self.h = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        try:
            check_outbound_url(self.base, require_https=False)
        except OutboundURLError as exc:
            raise OrchError(f"URL do {kind} recusado: {exc} (se o {kind} corre no mesmo servidor, ative [security] allow_loopback_outbound = true)") from exc

    def call(self, method: str, path: str, ok=(200, 201, 202, 204), **kw):
        try:
            r = requests.request(method, self.base + path, headers=self.h, timeout=self.timeout, verify=self.verify, allow_redirects=False, **kw)
        except requests.exceptions.SSLError as exc:
            raise OrchError(f"{self.kind}: certificado HTTPS não confiável ({exc.__class__.__name__}). Instale a CA no servidor OMXPatch ou desative «validar certificado» (só em laboratório).") from exc
        except requests.exceptions.ConnectTimeout as exc:
            raise OrchError(f"{self.kind}: sem resposta de {self.base} (tempo excedido): firewall ou URL errado?") from exc
        except requests.exceptions.ConnectionError as exc:
            raise OrchError(f"{self.kind}: não foi possível ligar a {self.base}: serviço parado, porta ou URL errados?") from exc
        except requests.RequestException as exc:
            raise OrchError(f"{self.kind}: {exc.__class__.__name__}: {exc}") from exc
        if r.status_code in (301, 302, 307, 308):
            raise OrchError(f"{self.kind}: {self.base} redireciona para {r.headers.get('Location', '?')}: use o URL final (https://…).")
        if r.status_code == 401:
            raise OrchError(f"{self.kind}: token recusado (401). Crie um novo token no {self.kind} e atualize-o em Administração → Motor de atualizações.")
        if r.status_code == 403:
            raise OrchError(f"{self.kind}: o token não tem permissão para {method} {path} (403): use um utilizador com acesso ao projeto/organização.")
        if r.status_code == 404:
            raise OrchError(f"{self.kind}: {path} não existe (404): confirme o URL base e o identificador do projeto/organização.")
        if r.status_code not in ok:
            raise OrchError(f"{self.kind}: {method} {path} → HTTP {r.status_code}: {r.text.strip()[:300]}")
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {"_text": r.text}


# --------------------------------------------------------------------------- Semaphore


class Semaphore:
    """Semaphore UI (API REST). Recursos: projeto, repositório e *templates* persistentes; chave/inventário/ambiente efémeros por execução."""
    kind = "semaphore"

    def __init__(self, c, secrets: dict):
        o = c.opts
        self.api = Api(c.base_url, secrets.get("token", ""), c.verify_tls, "Semaphore")
        self.project_name = o.get("project") or "OMXPatch"
        self.repo_url = o.get("repo_url") or current_app.config["ORCH_REPO_URL"]
        self.repo_branch = o.get("repo_branch") or current_app.config["ORCH_REPO_BRANCH"]
        self.workdir = o.get("playbook_dir") or current_app.config["ORCH_PLAYBOOK_DIR"]
        self.repo_key = int(o.get("repo_key_id") or 0)
        self.poll = float(o.get("poll_seconds") or 2)
        self.skip_galaxy = bool(o.get("skip_galaxy_install", False))      # coleções já instaladas no Semaphore (imagem completa/offline)
        self._pid: int | None = None

    # --- recursos persistentes
    def project(self) -> int:
        if self._pid:
            return self._pid
        for p in self.api.call("GET", "/api/projects") or []:
            if p.get("name") == self.project_name:
                self._pid = int(p["id"])
                return self._pid
        self._pid = int(self.api.call("POST", "/api/projects", json={"name": self.project_name, "max_parallel_tasks": 0})["id"])
        return self._pid

    def _find(self, path: str, name: str) -> dict | None:
        for it in self.api.call("GET", path) or []:
            if it.get("name") == name:
                return it
        return None

    def _none_key(self, pid: int) -> int:
        if self.repo_key:
            return self.repo_key
        k = self._find(f"/api/project/{pid}/keys", "omxpatch-none") or self.api.call("POST", f"/api/project/{pid}/keys", json={"name": "omxpatch-none", "type": "none", "project_id": pid})
        return int(k["id"])

    def repository(self, pid: int) -> int:
        body = {"name": "omxpatch-playbooks", "project_id": pid, "git_url": self.repo_url, "git_branch": self.repo_branch, "ssh_key_id": self._none_key(pid)}
        cur = self._find(f"/api/project/{pid}/repositories", "omxpatch-playbooks")
        if cur is None:
            return int(self.api.call("POST", f"/api/project/{pid}/repositories", json=body)["id"])
        if cur.get("git_url") != self.repo_url or cur.get("git_branch") != self.repo_branch:
            self.api.call("PUT", f"/api/project/{pid}/repositories/{cur['id']}", json={**body, "id": cur["id"]})
        return int(cur["id"])

    # --- execução
    def run(self, playbook: str, inventory: dict, extra_vars: dict, limit: str, timeout_min: int, check: bool, task_id: int | None) -> dict:
        pid = self.project()
        repo = self.repository(pid)
        inv, secrets = split_secrets(inventory)
        made: list[tuple[str, int]] = []
        key_id = self._none_key(pid)
        try:
            pem = next((s[KEY_VAR] for s in secrets.values() if s.get(KEY_VAR)), "")
            if pem:
                user = next((v.get("ansible_user", "") for v in inv["all"]["hosts"].values()), "")
                k = self.api.call("POST", f"/api/project/{pid}/keys", json={"name": f"omx-run-{uuid.uuid4().hex[:10]}", "type": "ssh", "project_id": pid,
                                                                            "ssh": {"login": user, "private_key": pem, "passphrase": next((s.get("ansible_ssh_private_key_passphrase", "") for s in secrets.values()), "")}})
                key_id = int(k["id"])
                made.append(("keys", key_id))
            run = uuid.uuid4().hex[:10]
            envsecrets = [{"name": "omx_host_secrets", "secret": json.dumps({h: {k: v for k, v in s.items() if k != KEY_VAR} for h, s in secrets.items()}), "type": "var", "operation": "create"}] if secrets else []
            env = self.api.call("POST", f"/api/project/{pid}/environment", json={"name": f"omx-env-{run}", "project_id": pid, "json": json.dumps(extra_vars or {}), "env": "{}", "secrets": envsecrets})
            made.append(("environment", int(env["id"])))
            iv = self.api.call("POST", f"/api/project/{pid}/inventory", json={"name": f"omx-inv-{run}", "project_id": pid, "type": "static-yaml", "inventory": json.dumps(inv), "ssh_key_id": key_id})
            made.append(("inventory", int(iv["id"])))
            tpl = self.api.call("POST", f"/api/project/{pid}/templates", json={
                "project_id": pid, "inventory_id": iv["id"], "repository_id": repo, "environment_id": env["id"], "name": f"omx:{playbook}:{run}", "app": "ansible",
                "playbook": f"{self.workdir.strip('/')}/{playbook}" if self.workdir else playbook, "working_directory": self.workdir or None, "arguments": "[]", "type": "",
                "description": f"OMXPatch — tarefa {task_id or '-'}", "git_branch": self.repo_branch, "task_params": {"skip_galaxy_install": self.skip_galaxy}})
            made.append(("templates", int(tpl["id"])))
            task = self.api.call("POST", f"/api/project/{pid}/tasks", json={"template_id": tpl["id"], "limit": limit or "", "dry_run": bool(check), "message": f"OMXPatch tarefa {task_id or ''}".strip()})
            tid = int(task["id"])
            deadline = time.time() + timeout_min * 60
            st = task.get("status", "waiting")
            while st not in TERMINAL["semaphore"]:
                if time.time() > deadline:
                    try:
                        self.api.call("POST", f"/api/project/{pid}/tasks/{tid}/stop", json={})
                    except OrchError:
                        pass
                    return {"rc": 124, "output": f"Semaphore: tempo excedido ({timeout_min} min); a tarefa #{tid} foi parada.", "result": None}
                time.sleep(self.poll)
                st = self.api.call("GET", f"/api/project/{pid}/tasks/{tid}").get("status", st)
            text = ""
            for _ in range(15):                    # o Semaphore marca a tarefa como terminada antes de gravar toda a saída: espera pelo resultado
                out = self.api.call("GET", f"/api/project/{pid}/tasks/{tid}/output") or []
                text = "\n".join(x.get("output", "") for x in out if isinstance(x, dict))
                if "OMXPATCH_RESULT=" in text or st != "success" or "PLAY RECAP" in text:
                    break
                time.sleep(1)
            res = _result(0 if st == "success" else 2, text)
            res["output"] = f"[Semaphore · projeto {pid} · tarefa #{tid} · {st}]\n" + res["output"]
            return res
        finally:
            for kind, rid in reversed(made):
                try:
                    self.api.call("DELETE", f"/api/project/{pid}/{kind}/{rid}", ok=(200, 204, 404))
                except OrchError:
                    pass

    def ping(self) -> str:
        self.api.call("GET", "/api/ping")
        me = self.api.call("GET", "/api/user")
        pid = self.project()
        return f"Semaphore OK · utilizador {me.get('username') or me.get('name')} · projeto «{self.project_name}» (#{pid})"


# --------------------------------------------------------------------------- AWX


class AWX:
    """AWX / Ansible Automation Platform (API v2). *Job template* persistente por playbook; inventário e credencial efémeros por execução."""
    kind = "awx"

    def __init__(self, c, secrets: dict):
        o = c.opts
        self.api = Api(c.base_url, secrets.get("token", ""), c.verify_tls, "AWX")
        self.org_name = o.get("organization") or "Default"
        self.project_name = o.get("project") or "OMXPatch"
        self.repo_url = o.get("repo_url") or current_app.config["ORCH_REPO_URL"]
        self.repo_branch = o.get("repo_branch") or current_app.config["ORCH_REPO_BRANCH"]
        self.workdir = (o.get("playbook_dir") or current_app.config["ORCH_PLAYBOOK_DIR"]).strip("/")
        self.scm_cred = int(o.get("scm_credential_id") or 0)
        self.poll = float(o.get("poll_seconds") or 3)
        self._org: int | None = None
        self._proj: int | None = None

    def _first(self, path: str, **params):
        res = self.api.call("GET", path + "?" + "&".join(f"{k}={quote(str(v))}" for k, v in params.items())).get("results") or []
        return res[0] if res else None

    def org(self) -> int:
        if self._org:
            return self._org
        o = self._first("/api/v2/organizations/", name=self.org_name)
        if o is None:
            raise OrchError(f"AWX: a organização «{self.org_name}» não existe: indique uma existente em Administração → Motor de atualizações.")
        self._org = int(o["id"])
        return self._org

    def project(self) -> int:
        if self._proj:
            return self._proj
        p = self._first("/api/v2/projects/", name=self.project_name)
        body = {"name": self.project_name, "organization": self.org(), "scm_type": "git", "scm_url": self.repo_url, "scm_branch": self.repo_branch, "scm_update_on_launch": True}
        if self.scm_cred:
            body["credential"] = self.scm_cred
        if p is None:
            p = self.api.call("POST", "/api/v2/projects/", json=body)
        elif p.get("scm_url") != self.repo_url or p.get("scm_branch") != self.repo_branch:
            p = self.api.call("PATCH", f"/api/v2/projects/{p['id']}/", json=body)
        self._proj = int(p["id"])
        deadline = time.time() + 300
        while time.time() < deadline:                                      # espera a 1.ª sincronização do repositório
            st = self.api.call("GET", f"/api/v2/projects/{self._proj}/").get("status", "")
            if st == "successful":
                return self._proj
            if st in ("failed", "error", "canceled"):
                raise OrchError(f"AWX: a sincronização do repositório {self.repo_url} falhou ({st}). Confirme o URL, o ramo e a credencial Git do projeto.")
            time.sleep(self.poll)
        raise OrchError("AWX: a sincronização do projeto demorou mais de 5 min.")

    def template(self, playbook: str) -> int:
        name = f"omx:{playbook}"
        pb = f"{self.workdir}/{playbook}" if self.workdir else playbook
        t = self._first("/api/v2/job_templates/", name=name)
        body = {"name": name, "job_type": "run", "project": self.project(), "playbook": pb, "ask_inventory_on_launch": True, "ask_credential_on_launch": True,
                "ask_variables_on_launch": True, "ask_limit_on_launch": True, "ask_job_type_on_launch": True, "verbosity": 0, "allow_simultaneous": True}
        if t is None:
            t = self.api.call("POST", "/api/v2/job_templates/", json=body)
        elif t.get("playbook") != pb:
            t = self.api.call("PATCH", f"/api/v2/job_templates/{t['id']}/", json=body)
        return int(t["id"])

    def run(self, playbook: str, inventory: dict, extra_vars: dict, limit: str, timeout_min: int, check: bool, task_id: int | None) -> dict:
        inv_plain, secrets = split_secrets(inventory)
        host = _single_host(inventory)
        if host is None and secrets:
            raise OrchError("AWX: uma execução com vários ativos de credenciais diferentes não é suportada: o OMXPatch cria uma tarefa por ativo.")
        tpl = self.template(playbook)
        made: list[tuple[str, int]] = []
        try:
            run = uuid.uuid4().hex[:10]
            ctype = self._first("/api/v2/credential_types/", name="Machine")
            if ctype is None:
                raise OrchError("AWX: o tipo de credencial «Machine» não existe.")
            hv = (inv_plain["all"]["hosts"].get(host, {}) if host else {})
            sec = secrets.get(host, {}) if host else {}
            inputs = {"username": hv.get("ansible_user", "")}
            if sec.get("ansible_password"):
                inputs["password"] = sec["ansible_password"]
            if sec.get(KEY_VAR):
                inputs["ssh_key_data"] = sec[KEY_VAR]
                if sec.get("ansible_ssh_private_key_passphrase"):
                    inputs["ssh_key_unlock"] = sec["ansible_ssh_private_key_passphrase"]
            if sec.get("ansible_become_password"):
                inputs["become_password"] = sec["ansible_become_password"]
            cred = self.api.call("POST", "/api/v2/credentials/", json={"name": f"omx-run-{run}", "organization": self.org(), "credential_type": ctype["id"], "inputs": inputs})
            made.append(("credentials", int(cred["id"])))
            iv = self.api.call("POST", "/api/v2/inventories/", json={"name": f"omx-inv-{run}", "organization": self.org()})
            made.append(("inventories", int(iv["id"])))
            for h, v in (inv_plain.get("all", {}).get("hosts", {}) or {}).items():
                v = {k: x for k, x in v.items() if k not in ("ansible_user",) and not (isinstance(x, str) and x.startswith("{{ (omx_host_secrets"))}
                self.api.call("POST", f"/api/v2/inventories/{iv['id']}/hosts/", json={"name": h, "variables": json.dumps(v)})
            job = self.api.call("POST", f"/api/v2/job_templates/{tpl}/launch/", json={
                "inventory": iv["id"], "credentials": [cred["id"]], "extra_vars": json.dumps(extra_vars or {}), "limit": limit or "", "job_type": "check" if check else "run"})
            jid = int(job.get("job") or job.get("id"))
            deadline = time.time() + timeout_min * 60
            st = job.get("status", "pending")
            while st not in TERMINAL["awx"]:
                if time.time() > deadline:
                    try:
                        self.api.call("POST", f"/api/v2/jobs/{jid}/cancel/", json={}, ok=(200, 202, 204, 405))
                    except OrchError:
                        pass
                    return {"rc": 124, "output": f"AWX: tempo excedido ({timeout_min} min); o job #{jid} foi cancelado.", "result": None}
                time.sleep(self.poll)
                st = self.api.call("GET", f"/api/v2/jobs/{jid}/").get("status", st)
            text = self.api.call("GET", f"/api/v2/jobs/{jid}/stdout/?format=txt").get("_text", "")
            res = _result(0 if st == "successful" else 2, text)
            res["output"] = f"[AWX · job #{jid} · {st}]\n" + res["output"]
            return res
        finally:
            for kind, rid in reversed(made):
                try:
                    self.api.call("DELETE", f"/api/v2/{kind}/{rid}/", ok=(200, 202, 204, 404))
                except OrchError:
                    pass

    def ping(self) -> str:
        me = (self.api.call("GET", "/api/v2/me/").get("results") or [{}])[0]
        self.org()
        return f"AWX OK · utilizador {me.get('username', '?')} · organização «{self.org_name}»"


# --------------------------------------------------------------------------- ponto único de execução


def backend(tenant_id: int | None, engine: str | None = None):
    from ..connectors import store
    eng = engine or engine_for(tenant_id)
    if eng not in ("semaphore", "awx"):
        return None
    c = _connector(tenant_id, eng)
    if c is None:
        raise OrchError(f"Motor «{eng}» escolhido mas não configurado/ativo para esta organização (Administração → Motor de atualizações).")
    return (Semaphore if eng == "semaphore" else AWX)(c, store.get_secrets(c))


def run_playbook(playbook: str, inventory: dict, extra_vars: dict | None = None, limit: str = "", timeout_minutes: int | None = None, check: bool = False,
                 tenant_id: int | None = None, task_id: int | None = None) -> dict:
    """Executa ``playbook`` no motor efetivo. Devolve ``{rc, output, result}``; erros do motor viram ``rc=1`` com a causa (nunca exceção)."""
    eng = engine_for(tenant_id)
    timeout = int(timeout_minutes or current_app.config["ANSIBLE_TIMEOUT_MINUTES"])
    if eng in ("semaphore", "awx"):
        try:
            be = backend(tenant_id, eng)
            return be.run(playbook, inventory, extra_vars or {}, limit, timeout, check, task_id)
        except OrchError as exc:
            return {"rc": 1, "output": f"Motor {eng}: {exc}", "result": None, "engine_error": True}
    return ansible_runner.run_local_playbook(playbook, inventory, extra_vars, limit, timeout, check)


def test_connection(tenant_id: int, kind: str) -> tuple[bool, str]:
    try:
        be = backend(tenant_id, kind)
        return True, be.ping()
    except OrchError as exc:
        return False, str(exc)

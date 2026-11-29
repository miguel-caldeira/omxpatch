"""Validação em equipamentos REAIS (só leitura): ``omxpatch lab-check``.

Corre, contra um servidor Linux/Windows, uma firewall (FortiGate, Palo Alto, Check Point) e/ou o OMXVuln do seu laboratório, tudo o que o OMXPatch faz sem
agente — ligação, inventário, descoberta de atualizações, permissões para aplicar — e produz um relatório (Markdown e JSON) com ✔/✘/⚠, a causa e o que fazer.
Não altera nada nos equipamentos (a única escrita opcional, ``--deep`` no Windows, cria e apaga logo uma tarefa agendada inofensiva para provar a permissão SYSTEM)."""
from __future__ import annotations

import json
import re
import socket
import time
from datetime import datetime, timezone

from .transports import AuthError, ConnectError, TransportError, make_transport

OK, WARN, FAIL = "ok", "warn", "fail"
ICON = {OK: "✔", WARN: "⚠", FAIL: "✘"}


class Report:
    def __init__(self, title: str):
        self.title, self.rows, self.t0 = title, [], time.time()

    def add(self, section: str, name: str, state: str, detail: str = "", hint: str = "") -> bool:
        self.rows.append({"section": section, "name": name, "state": state, "detail": str(detail)[:600], "hint": hint})
        return state != FAIL

    def ok(self) -> bool:
        return all(r["state"] != FAIL for r in self.rows)

    def markdown(self) -> str:
        out = [f"# {self.title}", "", f"Gerado em {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC · duração {time.time() - self.t0:.0f}s · resultado: **{'OK' if self.ok() else 'COM FALHAS'}**", ""]
        sec = None
        for r in self.rows:
            if r["section"] != sec:
                sec = r["section"]
                out += ["", f"## {sec}", "", "| | Passo | Resultado | O que fazer |", "|---|---|---|---|"]
            out.append(f"| {ICON[r['state']]} | {r['name']} | {r['detail'].replace('|', '/').replace(chr(10), ' ')} | {r['hint'].replace('|', '/')} |")
        return "\n".join(out) + "\n"

    def data(self) -> dict:
        return {"title": self.title, "ok": self.ok(), "rows": self.rows}


def _tcp(host: str, port: int) -> tuple[bool, str]:
    try:
        socket.create_connection((host, port), timeout=6).close()
        return True, "aberta"
    except OSError as exc:
        return False, str(exc)


def check_host(rep: Report, kind: str, host: str, user: str, password: str = "", key: str = "", port: int = 0, domain: str = "", deep: bool = False, apply: bool = False) -> None:
    """kind: ssh (Linux/macOS) | wmi (Windows). ``apply``: ALTERA o equipamento (instala 1 atualização pendente) — só em VM/contentor descartável."""
    from .engine import native_exec
    from .engine.native_patch import _wua_system  # noqa: F401  (existência do caminho de instalação)
    sec = f"Servidor {host} ({'Windows · WMI' if kind == 'wmi' else 'Linux/macOS · SSH'})"
    ports = [(135, "RPC/DCOM"), (445, "SMB")] if kind == "wmi" else [(port or 22, "SSH")]
    closed = []
    for p, label in ports:
        ok, d = _tcp(host, p)
        hint = ""
        if not ok:
            closed.append(p)
            if kind == "wmi":
                hint = ("Descartado por firewall (timed out): no Windows, Set-NetFirewallRule -Name FPS-SMB-In-TCP -Enabled True -Profile Domain,Private -RemoteAddress <IP do servidor OMXPatch>; "
                        "WMI: Enable-NetFirewallRule -Name WMI-RPCSS-In-TCP,WMI-WINMGMT-In-TCP; e abra também a firewall de rede entre os dois." if "timed out" in d
                        else "Recusada: o serviço não está a escutar (Windows: «Servidor» / «Partilha de ficheiros» e WMI ativos).")
            else:
                hint = "Abra a porta SSH na firewall entre o servidor OMXPatch e o equipamento e confirme que o sshd está ativo."
        rep.add(sec, f"Porta {p} — {label}", OK if ok else FAIL, d, hint)
    if closed:
        rep.add(sec, "Restantes verificações", WARN, "não executadas", f"Abra as portas {', '.join(map(str, closed))} e repita: autenticação, inventário, atualizações e permissões só correm com a ligação estabelecida.")
        return
    try:
        if kind == "wmi":
            t = make_transport("wmi", host=host, user=user, password=password, domain=domain, timeout=30)
        else:

            from .engine import ansible_runner
            t = make_transport("ssh", host=host, user=user, password=password, key_pem=key, port=port or 22, known_hosts=str(ansible_runner.ansible_home() / "known_hosts"),
                               accept_new=True, timeout=20)
    except Exception as exc:  # noqa: BLE001
        rep.add(sec, "Preparar a ligação", FAIL, exc, "sudo /opt/omxpatch/venv/bin/omxpatch ansible-doctor --fix")
        return
    try:
        with t:
            t.connect()
            rep.add(sec, "Autenticação", OK, f"{user}@{host}")
            r = t.run("ver" if kind == "wmi" else "uname -sr; id -u", timeout=60)
            lines = r.out.strip().splitlines()
            rep.add(sec, "Executar um comando", OK if r.rc == 0 else FAIL, " · ".join(lines)[:160] or r.err.strip()[:160])
            if kind == "ssh":
                root = bool(lines) and lines[-1].strip() == "0"
                sudo = root or t.run("sudo -n true", timeout=30).rc == 0
                rep.add(sec, "Root ou sudo sem palavra-passe (necessário para aplicar patches)", OK if sudo else WARN, "root" if root else ("sudo OK" if sudo else "não"),
                        "" if sudo else "Inventário e avaliação funcionam; para aplicar atualizações adicione NOPASSWD ao sudoers ou use root.")
            inv = native_exec.collect_inventory(t, kind)
            if inv.get("status") == "failed":
                rep.add(sec, "Inventário", FAIL, inv.get("output", ""), "Veja a causa acima.")
            else:
                rep.add(sec, "Inventário", OK, f"{inv.get('os_name', '')} · {len(inv.get('software', []))} itens de software · IP {inv.get('ip', '')} · {len(inv.get('open_ports', []))} portas à escuta")
            items = []
            try:
                items, src, note = native_exec.collect_updates(t, kind)
                sec_n = sum(1 for i in items if i.get("category") == "security")
                rep.add(sec, "Descoberta de atualizações", OK, f"{note} ({src}; {sec_n} de segurança)")
            except Exception as exc:  # noqa: BLE001
                rep.add(sec, "Descoberta de atualizações", FAIL, exc, "Windows: serviço Windows Update/WSUS e acesso à rede; Linux: gestor de pacotes e repositórios.")
            _simulate_and_apply(rep, sec, t, kind, items, apply)
            if kind == "wmi":
                svc = t.run('powershell -NoProfile -Command "(Get-Service wuauserv).Status"', timeout=60)
                rep.add(sec, "Serviço Windows Update (wuauserv)", OK if svc.rc == 0 else WARN, svc.out.strip()[:80], "")
                if deep:
                    tn = "OMXPatchLabCheck"
                    c = t.run(f'schtasks /Create /TN {tn} /TR "cmd.exe /c exit 0" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /F', timeout=60)
                    t.run(f"schtasks /Delete /TN {tn} /F", timeout=60)
                    rep.add(sec, "Criar tarefa agendada como SYSTEM (necessário para instalar KB)", OK if c.rc == 0 else FAIL, (c.out + c.err).strip()[:200],
                            "" if c.rc == 0 else "A conta precisa de ser administrador local; sem isto o Windows Update não instala remotamente.")
                else:
                    rep.add(sec, "Criar tarefa agendada como SYSTEM", WARN, "não testado", "Repita com --deep para provar a permissão (cria e apaga logo uma tarefa inofensiva).")
    except AuthError as exc:
        rep.add(sec, "Autenticação", FAIL, exc, "Confirme utilizador e palavra-passe/chave (Windows: DOMINIO\\utilizador; conta de administrador).")
    except (ConnectError, TransportError) as exc:
        rep.add(sec, "Ligação", FAIL, exc, "Veja a mensagem; portas, firewall e serviços (Windows: WMI e Partilha de ficheiros).")
    except Exception as exc:  # noqa: BLE001
        rep.add(sec, "Erro inesperado", FAIL, f"{type(exc).__name__}: {exc}", "Envie este relatório para análise.")


def _simulate_and_apply(rep: Report, sec: str, t, kind: str, items: list, apply: bool) -> None:
    """Simulação prévia real (sem instalar) e, só com ``apply``, a instalação de 1 atualização pendente com verificação da versão."""
    from .engine import native_patch
    try:
        if kind == "wmi":
            sim = native_patch.windows_simulate(t, {"installer": "wua", "package": "", "reboot_policy": "if_needed"})
        else:
            cand = next((i for i in items if i.get("category") == "security" and i.get("package")), None) or next((i for i in items if i.get("package")), None)
            if cand is None:
                rep.add(sec, "Simulação prévia (dry-run)", OK, "sem atualizações pendentes para simular")
                return
            sim = native_patch.linux_simulate(t, {"installer": cand.get("installer") or "apt", "package": cand["package"], "reboot_policy": "if_needed"})
        chk = sim.get("checks", [])
        worst = ("block" if any(c["status"] == "block" and c["id"] != "privileges" for c in chk)
                 else "warn" if any(c["status"] in ("warn", "block") for c in chk) else "ok")          # sem privilégios já é avisado acima: não reprova a validação só de leitura
        pr = sim.get("predicted") or {}
        rep.add(sec, "Simulação prévia (dry-run real, sem instalar)", FAIL if worst == "block" else (WARN if worst == "warn" else OK),
                f"{pr.get('version_before') or '—'} → {pr.get('version_after') or '—'} · " + "; ".join(f"{c['id']}={c['status']}" for c in sim.get("checks", [])),
                "" if worst != "block" else "Veja o bloqueio indicado (privilégios, espaço, remoção de pacotes…).")
        if kind == "ssh" and apply and worst != "block" and not pr.get("noop") and not any(c["id"] == "privileges" and c["status"] == "block" for c in chk):
            res = native_patch.linux_patch(t, {"package": cand["package"], "reboot_policy": "none"})
            ok = res.get("status") == "succeeded"
            rep.add(sec, f"Instalar a atualização de {cand['package']} (altera o equipamento)", OK if ok else FAIL,
                    f"{res.get('previous_version') or '—'} → {res.get('installed_version') or '—'}", "" if ok else res.get("output", "")[-300:])
            if ok and pr.get("version_after") and str(pr["version_after"]).split(":")[-1] not in str(res.get("installed_version")):
                rep.add(sec, "Versão instalada = versão prevista pela simulação", WARN, f"prevista {pr['version_after']}, instalada {res.get('installed_version')}", "")
            val = native_patch.linux_validate(t, {"patch": {"package": cand["package"], "version_fixed": pr.get("version_after") or ""}})
            rep.add(sec, "Validação pós-instalação", OK if val.get("checks", {}).get("patch_installed") is not False else FAIL, val.get("output", ""))
            prev = res.get("previous_version") or ""
            if ok and prev:
                rb = native_patch.linux_rollback(t, {"package": cand["package"], "target_version": prev})
                rep.add(sec, f"Reverter {cand['package']} para {prev} (altera o equipamento)", OK if rb.get("status") == "succeeded" else WARN,
                        f"{rb.get('previous_version') or '—'} → {rb.get('installed_version') or '—'}",
                        "" if rb.get("status") == "succeeded" else "A versão anterior já não está nos repositórios (normal quando só mantêm a última): a reversão exige uma origem que a guarde ou uma cópia local. " + rb.get("output", "")[-200:])
    except Exception as exc:  # noqa: BLE001
        rep.add(sec, "Simulação prévia (dry-run)", FAIL, f"{type(exc).__name__}: {exc}", "Envie este relatório para análise.")


def check_firewall(rep: Report, platform: str, url: str, token: str, verify: bool = True, opts: dict | None = None) -> None:
    from urllib.parse import urlsplit

    from .engine import netcontrol
    sec = f"Firewall {platform} ({url})"
    u = urlsplit(url)
    host, port = u.hostname or "", u.port or 443
    ok, d = _tcp(host, port)
    rep.add(sec, f"Porta {port} (API)", OK if ok else FAIL, d, "" if ok else "Abra a API de gestão para o servidor OMXPatch.")
    if not ok:
        return
    cls = {"fortios": netcontrol.FortiGate, "panos": netcontrol.PaloAlto, "checkpoint": netcontrol.CheckPoint}[platform]
    drv = cls(host, port, token, verify, opts or {})
    for kind, label in (("block", "bloqueio"), ("isolate", "isolamento")):
        try:
            good, detail = drv.check(kind)
            rep.add(sec, f"Grupo/etiqueta de {label} existe e é acessível (leitura)", OK if good else FAIL, detail,
                    "" if good else "Crie o grupo (OMX-BLOCK / OMX-ISOLATE) e a regra de recusa que o usa — manual, capítulo 19.13.")
        except Exception as exc:  # noqa: BLE001
            rep.add(sec, f"Verificar {label}", FAIL, f"{type(exc).__name__}: {exc}", "Token, permissões da API e certificado (--insecure só em laboratório).")


def check_omxvuln(rep: Report, url: str, token: str, tenant_id: str = "", verify: bool = True) -> None:
    from .connectors import omxvuln
    from .connectors.store import set_secrets
    from .models import Connector
    c = Connector(kind="omxvuln", base_url=url, verify_tls=verify, enabled=True, options=json.dumps({"tenant_id": tenant_id} if tenant_id else {}))
    set_secrets(c, {"token": token})
    res = omxvuln.diagnose(c)
    for s in res["steps"]:
        rep.add(f"OMXVuln ({url})", s["name"], OK if s["ok"] else FAIL, s["detail"], s["hint"])


def parse_target(spec: str) -> dict:
    """``user:password@host[:port]`` → partes (a palavra-passe pode vir de --password)."""
    m = re.fullmatch(r"(?:(?P<u>[^:@]*)(?::(?P<p>[^@]*))?@)?(?P<h>[^:]+)(?::(?P<port>\d+))?", spec)
    if not m:
        raise ValueError(f"alvo inválido: {spec!r} (use utilizador[:palavra-passe]@host[:porta])")
    return {"user": m.group("u") or "", "password": m.group("p") or "", "host": m.group("h"), "port": int(m.group("port") or 0)}

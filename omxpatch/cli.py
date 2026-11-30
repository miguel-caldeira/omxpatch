"""Linha de comandos do OMXPatch (também é o ponto de entrada do executável compilado).

    omxpatch serve   [--host H] [--port 4434] [--agent-port 4444] [--prefix /omxpatch] [--no-worker] [--no-tls]
    omxpatch worker
    omxpatch tls     info|generate [--hostname omxpatch.oramix.local] [--days 730]
    omxpatch init    --email admin@exemplo.pt [--password ...] [--tenant "Empresa"]
    omxpatch create-tenant --name "Empresa" --admin-email a@b.pt
    omxpatch reset-admin [--email admin@omxpatch.local] [--reset-mfa]
    omxpatch initial-password
    omxpatch check
    omxpatch intel-sync | correlate --tenant slug
    omxpatch import-intel ficheiro.json
    omxpatch agent-token --tenant slug [--ring 4] [--days 30] [--name ansible]
    omxpatch ansible-vars --tenant slug      (variáveis para os playbooks de instalação dos agentes)
"""
from __future__ import annotations

import argparse
import getpass
import os
import secrets
import signal
import sys
import threading
from pathlib import Path


def _app(start_worker=False, **overrides):
    from .app import create_app
    return create_app(overrides or None, start_worker=start_worker)


def _port_free(host: str, port: int) -> bool:
    import socket
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def port_guard(app, mode: str, prefix: str = ""):
    """Separa as duas portas: a **consola** (4434) não serve ``/agent/``; a porta dos **agentes** (4444) só serve ``/agent/``
    (e ``/healthz``) — o ambiente gráfico nunca fica exposto aos postos clientes e vice-versa."""
    def wsgi(environ, start_response):
        path = environ.get("PATH_INFO", "")
        if prefix and (path == prefix or path.startswith(prefix + "/")):
            path = path[len(prefix):] or "/"
        is_agent = path.startswith("/agent/")
        if (mode == "console" and is_agent) or (mode == "agent" and not (is_agent or path == "/healthz")):
            body = b'{"error": "Nao encontrado"}'
            start_response("404 Not Found", [("Content-Type", "application/json"), ("Content-Length", str(len(body)))])
            return [body]
        return app(environ, start_response)
    return wsgi


def cmd_serve(args) -> int:
    from .config import load_config
    overrides = {}
    if args.prefix is not None:
        overrides["URL_PREFIX"] = args.prefix
    if args.port:
        overrides["PORT"] = args.port
    if args.agent_port:
        overrides["AGENT_PORT"] = args.agent_port
    base = load_config(overrides)
    platform_port = os.environ.get("HTTP_PLATFORM_PORT")
    use_tls = bool(base["TLS_ENABLED"]) and not args.no_tls and not platform_port
    if use_tls:
        overrides["TRUSTED_PROXIES"] = 0
        overrides["SESSION_COOKIE_SECURE"] = True
    if args.no_tls:
        overrides["TLS_ENABLED"] = False
    app = _app(start_worker=False, **overrides)
    cfg = app.config
    host = args.host or cfg["HOST"] or ("0.0.0.0" if use_tls else "127.0.0.1")  # nosec B104
    port = int(platform_port or cfg["PORT"])
    agent_port = int(cfg["AGENT_PORT"])
    from . import admin_reset
    admin_reset.on_startup(app, log=lambda m: print(m, flush=True))
    admin_reset.ensure_primary(app, log=lambda m: print(m, flush=True))
    if cfg["EMBEDDED_WORKER"] and not args.no_worker:
        from .worker import Worker
        app.extensions["omxpatch_worker"] = Worker(app)
        app.extensions["omxpatch_worker"].start()
    prefix = cfg["URL_PREFIX"]
    console_app, agent_app = port_guard(app, "console", prefix), port_guard(app, "agent", prefix)
    threads, maxbody = int(cfg["THREADS"]), int(cfg["MAX_CONTENT_LENGTH"]) + 1024 * 1024
    run_agents = not platform_port                      # atrás do IIS (HttpPlatformHandler) só existe a porta de gestão
    stoppers = []
    if not use_tls:
        from waitress import create_server
        console = create_server(console_app, host=host, port=port, threads=threads, ident="OMXPatch", max_request_body_size=maxbody,
                                clear_untrusted_proxy_headers=not int(cfg["TRUSTED_PROXIES"]))
        print(f"OMXPatch — consola em http://{host}:{port}{prefix or '/'}  (dados: {cfg['DATA_DIR']})", flush=True)
        if run_agents:
            agents = create_server(agent_app, host=host, port=agent_port, threads=threads, ident="OMXPatch-Agent",
                                   max_request_body_size=maxbody, clear_untrusted_proxy_headers=not int(cfg["TRUSTED_PROXIES"]))
            print(f"OMXPatch — agentes em http://{host}:{agent_port}/agent/v1", flush=True)
            threading.Thread(target=agents.run, daemon=True, name="omxpatch-agents").start()
            stoppers.append(agents.close)
        try:
            console.run()
        except KeyboardInterrupt:
            pass
        finally:
            for st in stoppers:
                st()
        return 0
    from cheroot import wsgi
    from cheroot.ssl.builtin import BuiltinSSLAdapter

    from . import tls

    def make(profile: str, application, listen_port: int, name: str):
        cert = tls.ensure(cfg, log=lambda m: print(m, flush=True), profile=profile)
        cert_path, key_path, _ = tls.paths(cfg, profile)
        adapter = BuiltinSSLAdapter(str(cert_path), str(key_path))
        adapter.context = tls.context(cfg, profile)
        srv = wsgi.Server((host, listen_port), application, numthreads=threads, server_name=name, max=-1, request_queue_size=64,
                          timeout=60, shutdown_timeout=10, accepted_queue_timeout=10)
        srv.max_request_body_size = maxbody
        srv.ssl_adapter = adapter
        return srv, cert

    console, ccert = make("console", console_app, port, "OMXPatch")
    print(f"OMXPatch — consola de gestão em https://{host}:{port}{prefix or '/'}  (acesso: https://{cfg['TLS_HOSTNAME']}:{port}/; "
          f"TLS ≥ {cfg.get('TLS_MIN_VERSION', '1.2')}; dados: {cfg['DATA_DIR']})", flush=True)
    print(f"  Certificado da consola ({cfg['TLS_HOSTNAME']}) válido até {ccert['not_after']:%Y-%m-%d}; SHA-256 {ccert['sha256']}", flush=True)
    if run_agents:
        agents, acert = make("agent", agent_app, agent_port, "OMXPatch-Agent")
        print(f"OMXPatch — agentes → consola em https://{host}:{agent_port}/agent/v1  (nome: {cfg['AGENT_TLS_HOSTNAME']})", flush=True)
        print(f"  Certificado dos agentes válido até {acert['not_after']:%Y-%m-%d}; SHA-256 {acert['sha256']}", flush=True)
        threading.Thread(target=agents.start, daemon=True, name="omxpatch-agents").start()
        stoppers.append(agents.stop)

    def _terminate(*_):
        raise KeyboardInterrupt

    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _terminate)
    try:
        console.start()
    except KeyboardInterrupt:
        pass
    finally:
        console.stop()
        for st in stoppers:
            st()
    return 0


def cmd_tls(args) -> int:
    """Certificados TLS: consola (omxpatch.oramix.local, porta 4434) e agentes (omxpatchcli.oramix.local, porta 4444)."""
    from . import tls
    from .config import load_config
    cfg = load_config()
    if args.hostname:
        cfg["TLS_HOSTNAME"] = args.hostname
    if args.agent_hostname:
        cfg["AGENT_TLS_HOSTNAME"] = args.agent_hostname
    if args.days:
        cfg["TLS_DAYS"] = args.days
    for profile, port in (("console", cfg["PORT"]), ("agent", cfg["AGENT_PORT"])):
        data = tls.ensure(cfg, force=args.action == "generate", profile=profile)
        print(f"[{tls.PROFILES[profile]['label']} — porta {port}]\n  Certificado: {data['path']}\n  Nomes: {', '.join(data['dns'])}\n  IPs:   {', '.join(data['ips'])}")
        print(f"  Válido de {data['not_before']:%Y-%m-%d} a {data['not_after']:%Y-%m-%d} ({data['days_left']} dias)\n  SHA-256: {data['sha256']}")
    return 0


def cmd_capacity(args) -> int:
    """Estado de capacidade; com --benchmark corre antes o teste de carga (agentes simulados) na organização indicada."""
    import json as _json
    from .engine import capacity
    from .models import Tenant
    app = _app(start_worker=False)
    with app.app_context():
        if args.benchmark:
            tenant = Tenant.query.filter_by(slug=args.tenant).first() if args.tenant else Tenant.query.filter_by(active=True).first()
            if tenant is None:
                print("Organização não encontrada.", file=sys.stderr)
                return 2
            n, secs = max(1, min(args.agents, capacity.BENCH_MAX_AGENTS)), max(3, min(args.seconds, capacity.BENCH_MAX_SECONDS))
            print(f"Teste de carga: {n} agentes simulados durante {secs}s…", flush=True)
            capacity._bench_lock.acquire()
            capacity._run_benchmark(app, tenant.id, n, secs)
        snap = capacity.snapshot(app)
        est = capacity.estimate(snap)
        recs = capacity.recommendations(snap, est)
        if args.json:
            print(_json.dumps({"snapshot": snap, "estimate": est, "recommendations": recs}, indent=2, default=str))
        else:
            print(f"Agentes: {snap['fleet']['agents']} ({snap['fleet']['online']} online) · pico previsto {est['peak_rps']} req/s · capacidade {est['capacity_rps']} req/s "
                  f"({est['basis']}) · utilização {est['utilization']:.0%} · máx. ~{est['max_agents']} agentes")
            b = snap["benchmark"]
            if b:
                print(f"Último teste: {b['rps']} req/s, p95 {b['p95']} ms, {b['errors']} erros em {b['requests']} pedidos ({b['agents']} agentes, {b['engine']})")
            for r in recs:
                print(f"  [{r['level']}] {r['text']}")
    return 0


def cmd_backup(args) -> int:
    from .engine import backup
    app = _app(start_worker=False)
    with app.app_context():
        if args.action == "list":
            for b in backup.listing(app.config):
                print(f"{b['at']}  {b['size'] / 1048576:8.1f} MB  {b['name']}")
            return 0
        res = backup.create(app)
        print(f"Cópia criada: {res['file']} ({res['size'] / 1048576:.1f} MB, {res['engine']}); {res['pruned']} antiga(s) removida(s).")
        print("AVISO: contém chaves privadas e a chave de sessão — guarde-a cifrada e fora deste servidor.")
    return 0


def cmd_restore(args) -> int:
    """Repõe uma cópia (serviço parado)."""
    from .config import load_config
    from .engine import backup
    cfg = load_config()
    try:
        res = backup.restore(args.file, cfg["DATA_DIR"], force=args.force)
    except (ValueError, FileExistsError, OSError) as exc:
        print(f"Não foi possível restaurar: {exc}", file=sys.stderr)
        return 2
    print(f"Cópia reposta em {res['restored']}. Arranque o serviço de novo.")
    return 0


def cmd_db(args) -> int:
    from . import migrations
    app = _app(start_worker=False)
    with app.app_context():
        if args.action == "upgrade":
            done = migrations.upgrade(backup_dir=Path(app.config["DATA_DIR"]) / "backups")
            print("Migrações aplicadas: " + (", ".join(done) or "nenhuma (já está atualizado)"))
        st = migrations.status()
        print(f"Aplicadas: {len(st['applied'])} · pendentes: {', '.join(st['pending']) or 'nenhuma'} · última: {st['latest']}")
    return 0


def cmd_signing(args) -> int:
    from . import signing
    app = _app(start_worker=False)
    if args.action == "rotate":
        res = signing.rotate(app.config)
        print(f"Chave de assinatura rodada. Atual: {res['current']}  (a anterior continua publicada: {res['previous']})")
        print("Os agentes adotam a nova lista no contacto seguinte; só depois remova task.prev.pub.")
    else:
        for i, k in enumerate(signing.public_keys(app.config)):
            print(("atual   " if i == 0 else "anterior"), k)
    return 0


def cmd_worker(args) -> int:
    from .worker import Worker
    app = _app(start_worker=False)
    worker = Worker(app)
    stop = threading.Event()

    def _stop(*_):
        worker.stop()
        stop.set()

    signal.signal(signal.SIGINT, _stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop)
    worker.start()
    print("Worker OMXPatch em execução (Ctrl+C para terminar)", flush=True)
    while not stop.is_set():
        stop.wait(1)
    return 0


def _slug(name: str) -> str:
    import re
    return re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")[:64]


def _password(args) -> str:
    from .security import password_problems
    pw = args.password or getpass.getpass("Password: ")
    app = _app()
    with app.test_request_context():
        problems = password_problems(pw)
    if problems:
        sys.exit("Password fraca: " + "; ".join(problems))
    return pw


def cmd_init(args) -> int:
    from datetime import date, timedelta

    from .engine import rings
    from .extensions import db
    from .models import Tenant, User
    app = _app()
    with app.app_context():
        if User.query.filter(db.func.lower(User.email) == args.email.lower()).first():
            print("Utilizador já existe.")
            return 1
        u = User(email=args.email.lower(), name="Super-administrador", role="admin", is_superadmin=True)
        u.set_password(_password(args))
        db.session.add(u)
        if args.tenant and not Tenant.query.filter_by(slug=_slug(args.tenant)).first():
            t = Tenant(name=args.tenant, slug=_slug(args.tenant), license_expires_on=date.today() + timedelta(days=365))
            db.session.add(t)
            db.session.flush()
            rings.ensure_policies(t)
        db.session.commit()
        print(f"Super-administrador {args.email} criado. Base de dados: {app.config['SQLALCHEMY_DATABASE_URI']}")
    return 0


def cmd_create_tenant(args) -> int:
    from datetime import date, timedelta

    from .engine import rings
    from .extensions import db
    from .models import Tenant, User
    app = _app()
    with app.app_context():
        slug = _slug(args.slug or args.name)
        if Tenant.query.filter_by(slug=slug).first():
            print("Organização já existe.")
            return 1
        until = date.fromisoformat(args.license_until) if args.license_until else date.today() + timedelta(days=365)
        t = Tenant(name=args.name, slug=slug, license_expires_on=until)
        db.session.add(t)
        db.session.flush()
        rings.ensure_policies(t)
        if args.admin_email:
            pw = secrets.token_urlsafe(12) + "!A1"
            u = User(tenant_id=t.id, email=args.admin_email.lower(), role="admin", must_change_password=True)
            u.set_password(pw)
            db.session.add(u)
            print(f"Administrador {args.admin_email} — password temporária: {pw}")
        db.session.commit()
        print(f"Organização '{args.name}' criada (id={t.id}, slug={slug}); licença até {until:%Y-%m-%d}.")
    return 0


def cmd_reset_admin(args) -> int:
    from . import admin_reset
    app = _app(start_worker=False)
    try:
        email, password = admin_reset.reset(app, args.email or "", reset_mfa=args.reset_mfa)
    except ValueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 2
    print(f"Password reposta para {email}: {password}")
    return 0


def cmd_initial_password(args) -> int:
    from . import admin_reset
    app = _app(start_worker=False)
    admin_reset.ensure_primary(app, log=lambda m: None)
    email, password, message = admin_reset.initial_password(app)
    print(f"utilizador: {email}")
    print(f"password:   {password}" if password else message)
    return 0 if password else 1


def cmd_check(args) -> int:
    from .engine import ansible_runner, intel
    app = _app()
    print(f"Configuração: {app.config.get('CONFIG_FILE') or '(omissão)'}\nDados: {app.config['DATA_DIR']}")
    print(f"Base de dados: {app.config['SQLALCHEMY_DATABASE_URI'].split('@')[-1]}")
    with app.app_context():
        print(f"  [{'OK' if ansible_runner.available() else '--'}] ansible-playbook: {ansible_runner.binary() or 'não encontrado'} "
              f"(playbooks em {app.config['ANSIBLE_DIR']})")
        st = intel.stats()
        print(f"  [OK] inteligência: {st['total']} CVE, {st['kev']} KEV, {st['with_epss']} com EPSS")
        for kind in ("OMXVULN", "OMXGRC"):
            print(f"  [{'OK' if app.config[kind + '_URL'] else '--'}] {kind}: {app.config[kind + '_URL'] or 'não configurado'}")
    return 0


def _tenant(app, slug):
    from .models import Tenant
    t = Tenant.query.filter_by(slug=slug).first()
    if t is None:
        sys.exit(f"Organização '{slug}' não encontrada")
    return t


def cmd_intel_sync(args) -> int:
    from .engine import intel
    app = _app()
    with app.app_context():
        for k, v in intel.sync_all().items():
            print(f"  {k}: {v}")
    return 0


def cmd_correlate(args) -> int:
    from .engine import correlate
    app = _app()
    with app.app_context():
        res = correlate.correlate_tenant(_tenant(app, args.tenant))
        res.pop("new_ids", None)
        print(res)
    return 0


def cmd_import_intel(args) -> int:
    from .engine import intel
    app = _app()
    with app.app_context():
        print(intel.import_file(Path(args.file).read_text(encoding="utf-8-sig")))
    return 0


def cmd_agent_token(args) -> int:
    from .extensions import db
    from .web.api import new_enrollment_token
    app = _app()
    with app.app_context():
        t = _tenant(app, args.tenant)
        raw, tok = new_enrollment_token(t, args.name, args.ring, args.days, args.max_uses)
        db.session.commit()
        print(raw)
        print(f"(token de registo '{tok.name}', anel {tok.ring}, válido até {tok.expires_at:%Y-%m-%d})", file=sys.stderr)
    return 0


def cmd_ansible_doctor(args) -> int:
    """Diagnostica o Ansible deste servidor e, com --fix, instala-o (ansible-core, WinRM e coleções) e ativa-o na configuração.
    Não abre a base de dados nem cria pastas (pode correr como root sem estragar as permissões dos dados)."""
    import subprocess  # nosec B404
    from .config import DEFAULTS, _find_ansible_dir, _load_toml
    from .engine import ansible_doctor
    cfgfile = os.environ.get("OMXPATCH_CONFIG") or next((p for p in ("/etc/omxpatch/omxpatch.toml", r"C:\ProgramData\OMXPatch\omxpatch.toml") if Path(p).is_file()), "")
    cfg = dict(DEFAULTS)
    if cfgfile and Path(cfgfile).is_file():
        cfg.update({k: v for k, v in _load_toml(Path(cfgfile)).items() if k in DEFAULTS})
    cfg["CONFIG_FILE"] = cfgfile
    if not cfg.get("ANSIBLE_DIR"):
        cfg["ANSIBLE_DIR"] = str(_find_ansible_dir())
    d = ansible_doctor.diagnose(fresh=True, cfg=cfg)
    print(f"Python {d['python']} ({d['executable']}) em {d['platform']}\nAnsible ativo na configuração: {d['enabled']}   ansible-playbook: {d['found'] or 'NÃO ENCONTRADO'} {d['version']}")
    print(f"Estado: {d['reason']}" + (f"\n  {d['fix']}" if d.get("fix") else ""))
    if not args.fix:
        return 0 if d["reason"] in ("ok", "missing_collections", "missing_libs") else 1
    if d["reason"] == "windows":
        return 2
    venv = Path(sys.executable).parent
    pkgs = ["ansible-core>=2.15", "pywinrm>=0.4", "requests-credssp", "jmespath", "impacket>=0.11", "paramiko>=3.4"]
    cmd = [str(venv / "pip"), "install", "-q", "--upgrade"] + (["--no-index", "--find-links", args.wheels] if args.wheels else []) + pkgs
    print("A instalar:", " ".join(cmd))
    if subprocess.run(cmd).returncode != 0 and (not args.wheels or subprocess.run(cmd[:6] + pkgs).returncode != 0):  # nosec B603
        print("ERRO: a instalação do Ansible falhou (sem acesso ao PyPI? use --wheels <pasta wheels-ansible do pacote>).", file=sys.stderr)
        return 1
    gal = venv / "ansible-galaxy"
    target = Path(sys.prefix) / "share" / "omxpatch" / "ansible" / "collections"
    req = Path(cfg["ANSIBLE_DIR"]) / "requirements.yml"
    tarballs = sorted(str(p) for p in Path(args.collections).glob("*.tar.gz")) if args.collections else []
    if gal.is_file():
        if tarballs:
            print(f"A instalar {len(tarballs)} coleção(ões) do pacote (offline)")
            ok = subprocess.run([str(gal), "collection", "install", *tarballs, "-p", str(target), "--no-deps", "--force"]).returncode == 0  # nosec B603
        else:
            ok = req.is_file() and subprocess.run([str(gal), "collection", "install", "-r", str(req), "-p", str(target)]).returncode == 0  # nosec B603
        if not ok:
            print("AVISO: coleções não instaladas (sem acesso ao Galaxy e sem coleções no pacote). Repita com acesso ao Galaxy.", file=sys.stderr)
    if cfgfile:
        changed = ansible_doctor.enable_in_config(cfgfile, str(venv / "ansible-playbook"))
        print(f"Configuração {cfgfile}: {'atualizada' if changed else 'já estava correta'} ([ansible] enabled = true)")
    else:
        print("Sem ficheiro de configuração: defina [ansible] enabled = true.")
    print("Reinicie o serviço:  sudo systemctl restart omxpatch omxpatch-worker")
    return 0


def cmd_ansible_vars(args) -> int:
    """Mostra as variáveis (``-e``) dos playbooks de instalação dos agentes, com um novo token de registo."""
    from .extensions import db
    from .web.api import new_enrollment_token
    app = _app()
    with app.app_context():
        t = _tenant(app, args.tenant)
        raw, tok = new_enrollment_token(t, "ansible-" + secrets.token_hex(3), args.ring, args.days, 0)
        db.session.commit()
        print(f"omxpatch_server_url={app.config['BASE_URL']} omxpatch_enrollment_token={raw}")
    return 0


def cmd_prereq(args) -> int:
    """Verifica os pré-requisitos desta instalação (Python, SSH/sshpass, Ansible e coleções, bibliotecas, driver da base de dados, pasta de dados)."""
    import json as _json

    from .engine import prereq
    app = _app()
    with app.app_context():
        rows = prereq.checks(dict(app.config))
    s = prereq.summary(rows)
    if args.json:
        print(_json.dumps({"summary": s, "checks": rows}, ensure_ascii=False, indent=1))
    else:
        print("Pré-requisitos do OMXPatch:\n" + prereq.report(rows))
    if getattr(args, "strict_all", False):
        return 1 if (s["critical_failed"] or s["recommended_failed"]) else 0
    return 1 if (args.strict and s["critical_failed"]) else 0


def cmd_reset_assets(args) -> int:
    """Reposição de fábrica dos dados de ativos (e mitigações) de uma organização — com cópia de segurança e confirmação expressa (--yes)."""
    from .engine import backup, factory_reset
    from .extensions import db
    from .models import Tenant
    from .security import audit
    app = _app()
    with app.app_context():
        tenant = Tenant.query.filter_by(slug=args.tenant).first()
        if tenant is None:
            print(f"Organização «{args.tenant}» não existe.")
            return 2
        pv = factory_reset.preview(tenant)
        print(f"Organização: {tenant.name} — {pv['total']} registo(s) de ativos seriam apagados:")
        for k, n in sorted(pv["counts"].items()):
            print(f"  {pv['labels'][k]:45s} {n}")
        if pv["applied_controls"]:
            print(f"ATENÇÃO: {pv['applied_controls']} mitigação(ões) aplicada(s) em equipamentos NÃO serão revertidas lá.")
        if not args.yes:
            print("Nada foi apagado. Repita com --yes para confirmar (é irreversível sem a cópia de segurança).")
            return 1
        if pv["applied_controls"] and not args.ack_controls:
            print("Recusado: há mitigações aplicadas; confirme com --ack-controls depois de as reverter nos equipamentos.")
            return 1
        if not args.no_backup:
            try:
                res = backup.create(app, label="antes-da-reposicao")
                print("Cópia de segurança:", res.get("file") or res.get("path"))
            except Exception as exc:  # noqa: BLE001
                print(f"Sem cópia de segurança ({exc}): nada foi apagado.")
                return 1
        out = factory_reset.reset(tenant)
        audit("factory_reset_assets", f"CLI {tenant.name}: {out['total']} registos", tenant_id=tenant.id)
        db.session.commit()
        print(f"Reposição concluída: {out['total']} registo(s) apagado(s). Os agentes têm de ser inscritos de novo.")
    return 0


def cmd_lab_check(args) -> int:
    """Validação só de leitura em equipamentos reais (servidores, firewalls, OMXVuln): relatório Markdown/JSON."""
    import getpass
    import json as _json
    from pathlib import Path

    import tempfile

    from . import labcheck
    for stream in (sys.stdout, sys.stderr):                             # consolas Windows (cp1252) não imprimem ✔/✘: o relatório é sempre UTF-8
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    tmpdir = tempfile.mkdtemp(prefix="omxpatch-lab-")                   # nada é gravado no servidor: base de dados, chaves e known_hosts ficam aqui e desaparecem no fim
    app = _app(DATA_DIR=tmpdir, DATABASE_URL=f"sqlite:///{tmpdir}/lab.db", SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmpdir}/lab.db", TESTING=False)

    def cleanup() -> None:                                              # no Windows a base SQLite tem de ser fechada antes de apagar (defeito apanhado no CI real)
        import shutil
        try:
            with app.app_context():
                from .extensions import db
                db.session.remove()
                db.engine.dispose()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(tmpdir, ignore_errors=True)
    rep = labcheck.Report("OMXPatch — validação em equipamentos reais (só leitura)")
    with app.app_context():
        for kind, specs in (("ssh", args.linux), ("wmi", args.windows)):
            for spec in specs or []:
                t = labcheck.parse_target(spec)
                pw = t["password"] or args.password or (getpass.getpass(f"Palavra-passe de {t['user']}@{t['host']}: ") if not args.key else "")
                key = Path(args.key).read_text() if args.key else ""
                labcheck.check_host(rep, kind, t["host"], t["user"], pw, key, t["port"], args.domain, args.deep, args.apply)
        for spec in args.firewall or []:
            plat, _, rest = spec.partition("=")
            url, _, token = rest.partition("@")
            if plat not in ("fortios", "panos", "checkpoint") or not url.startswith("https://") or not token:
                cleanup()
                print(f"--firewall deve ser plataforma=https://host[:porta]@TOKEN (plataforma: fortios|panos|checkpoint): {spec!r}")
                return 2
            labcheck.check_firewall(rep, plat, url, token, verify=not args.insecure)
        if args.omxvuln:
            url, _, token = args.omxvuln.partition("@")
            labcheck.check_omxvuln(rep, url, token, args.omxvuln_tenant, verify=not args.insecure)
    if not rep.rows:
        cleanup()
        print("Nada a validar: indique --linux, --windows, --firewall e/ou --omxvuln (veja --help).")
        return 2
    print(rep.markdown())
    if args.out:
        Path(args.out + ".md").write_text(rep.markdown(), encoding="utf-8")
        Path(args.out + ".json").write_text(_json.dumps(rep.data(), ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"Relatório gravado em {args.out}.md e {args.out}.json (as palavras-passe e tokens não são gravados).")
    cleanup()
    return 0 if rep.ok() else 1


def cmd_status(args) -> int:
    """Diagnóstico num só ecrã: worker, Ansible, e cada ativo sem agente (como o servidor o vê) com as últimas tarefas."""
    from .engine import ansible_doctor, watchdog
    from .models import Asset, Task, Tenant
    app = _app()
    with app.app_context():
        ws = watchdog.worker_state(app)
        print("WORKER      :", "a correr" if ws["alive"] else ("NUNCA ARRANCOU" if ws.get("never") else f"PARADO há {ws['age_s'] // 60} min"),
              "(sudo systemctl restart omxpatch-worker)" if not ws["alive"] else "")
        d = ansible_doctor.diagnose(fresh=True)
        print("ANSIBLE     :", f"estado={d.get('reason')}", f"versão={d.get('version', '?')}", "· só é necessário para controlos, CyberArk, rede e winget/choco/brew")
        if d.get("missing_collections"):
            print("              coleções em falta:", ", ".join(d["missing_collections"]), "→ sudo omxpatch ansible-doctor --fix")
        if d.get("missing_libs"):
            print("              bibliotecas em falta:", ", ".join(d["missing_libs"]))
        for t in Tenant.query.filter_by(active=True):
            rows = [a for a in Asset.query.filter_by(tenant_id=t.id).order_by(Asset.name) if a.exec_mode == "ansible" or a.credential_id or a.ansible_user or a.connect_address]
            print(f"\nORGANIZAÇÃO {t.name}: {len(rows)} ativo(s) com acesso sem agente configurado")
            for a in rows:
                print(f"  - {a.name}: destino={a.address or '—'} modo={a.exec_mode} connection={a.connection} credencial={'sim' if a.credential_id else 'NÃO'} "
                      f"utilizador={a.ansible_user or '—'} agente={'sim' if a.live_agent else 'não'}")
                for tk in Task.query.filter_by(asset_id=a.id).order_by(Task.id.desc()).limit(3):
                    first = (tk.output or "").strip().splitlines()[0][:150] if tk.output else ""
                    print(f"      #{tk.id} {tk.type:<12} {tk.status:<9} {first}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="omxpatch", description="OMXPatch — gestão de patches e remediação contínua")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("serve"); s.add_argument("--host"); s.add_argument("--port", type=int); s.add_argument("--agent-port", type=int); s.add_argument("--prefix")
    s.add_argument("--no-worker", action="store_true"); s.add_argument("--no-tls", action="store_true"); s.set_defaults(fn=cmd_serve)
    sub.add_parser("worker").set_defaults(fn=cmd_worker)
    b = sub.add_parser("backup"); b.add_argument("action", nargs="?", choices=["create", "list"], default="create"); b.set_defaults(fn=cmd_backup)
    r_ = sub.add_parser("restore"); r_.add_argument("file"); r_.add_argument("--force", action="store_true"); r_.set_defaults(fn=cmd_restore)
    d_ = sub.add_parser("db"); d_.add_argument("action", choices=["status", "upgrade"]); d_.set_defaults(fn=cmd_db)
    sg = sub.add_parser("signing"); sg.add_argument("action", choices=["show", "rotate"]); sg.set_defaults(fn=cmd_signing)
    cp = sub.add_parser("capacity"); cp.add_argument("--benchmark", action="store_true"); cp.add_argument("--agents", type=int, default=50)
    cp.add_argument("--seconds", type=int, default=10); cp.add_argument("--tenant"); cp.add_argument("--json", action="store_true"); cp.set_defaults(fn=cmd_capacity)
    t = sub.add_parser("tls"); t.add_argument("action", choices=["info", "generate"]); t.add_argument("--hostname"); t.add_argument("--agent-hostname"); t.add_argument("--days", type=int)
    t.set_defaults(fn=cmd_tls)
    i = sub.add_parser("init"); i.add_argument("--email", required=True); i.add_argument("--password"); i.add_argument("--tenant"); i.set_defaults(fn=cmd_init)
    c = sub.add_parser("create-tenant"); c.add_argument("--name", required=True); c.add_argument("--slug"); c.add_argument("--admin-email")
    c.add_argument("--license-until"); c.set_defaults(fn=cmd_create_tenant)
    r = sub.add_parser("reset-admin"); r.add_argument("--email"); r.add_argument("--reset-mfa", action="store_true"); r.set_defaults(fn=cmd_reset_admin)
    sub.add_parser("initial-password").set_defaults(fn=cmd_initial_password)
    sub.add_parser("check").set_defaults(fn=cmd_check)
    sub.add_parser("status", help="diagnóstico: worker, Ansible e ativos sem agente").set_defaults(fn=cmd_status)
    pq = sub.add_parser("prereq", help="verificar os pré-requisitos desta instalação"); pq.add_argument("--strict", action="store_true", help="código de saída 1 se faltar algum pré-requisito crítico")
    pq.add_argument("--strict-all", action="store_true", help="código de saída 1 também se faltar algo recomendado (pacote completo)")
    pq.add_argument("--json", action="store_true"); pq.set_defaults(fn=cmd_prereq)
    rs = sub.add_parser("reset-assets", help="repor de fábrica os dados de ativos e mitigações de uma organização"); rs.add_argument("--tenant", required=True, help="slug da organização")
    rs.add_argument("--yes", action="store_true", help="confirma (sem isto só mostra o que seria apagado)"); rs.add_argument("--ack-controls", action="store_true", help="aceita que as mitigações aplicadas em equipamentos não são revertidas")
    rs.add_argument("--no-backup", action="store_true", help="não cria a cópia de segurança (não recomendado)"); rs.set_defaults(fn=cmd_reset_assets)
    lc = sub.add_parser("lab-check", help="validar em equipamentos reais (só leitura) e gerar relatório")
    lc.add_argument("--linux", action="append", metavar="UTIL[:SENHA]@HOST[:PORTA]", help="servidor Linux/macOS por SSH (repetível)")
    lc.add_argument("--windows", action="append", metavar="UTIL[:SENHA]@HOST", help="servidor Windows por WMI (repetível; use DOMINIO\\\\util)")
    lc.add_argument("--firewall", action="append", metavar="PLATAFORMA=https://HOST[:PORTA]@TOKEN", help="fortios|panos|checkpoint (leitura dos grupos)")
    lc.add_argument("--omxvuln", metavar="https://HOST@TOKEN", help="API do OMXVuln"); lc.add_argument("--omxvuln-tenant", default="")
    lc.add_argument("--password", default="", help="palavra-passe comum aos servidores (ou pedida)"); lc.add_argument("--key", default="", help="ficheiro da chave SSH privada")
    lc.add_argument("--domain", default=""); lc.add_argument("--deep", action="store_true", help="Windows: prova a permissão SYSTEM (cria e apaga uma tarefa agendada inofensiva)")
    lc.add_argument("--apply", action="store_true", help="Linux: ALTERA o equipamento — instala 1 atualização pendente e valida (só em VM/contentor descartável)"); lc.add_argument("--insecure", action="store_true", help="não validar certificados HTTPS (só em laboratório)"); lc.add_argument("--out", default="", help="prefixo dos ficheiros do relatório")
    lc.set_defaults(fn=cmd_lab_check)
    ad = sub.add_parser("ansible-doctor"); ad.add_argument("--fix", action="store_true"); ad.add_argument("--wheels", default=""); ad.add_argument("--collections", default=""); ad.set_defaults(fn=cmd_ansible_doctor)
    sub.add_parser("intel-sync").set_defaults(fn=cmd_intel_sync)
    co = sub.add_parser("correlate"); co.add_argument("--tenant", required=True); co.set_defaults(fn=cmd_correlate)
    ii = sub.add_parser("import-intel"); ii.add_argument("file"); ii.set_defaults(fn=cmd_import_intel)
    for name, fn in (("agent-token", cmd_agent_token), ("ansible-vars", cmd_ansible_vars)):
        a = sub.add_parser(name); a.add_argument("--tenant", required=True); a.add_argument("--ring", type=int, default=4)
        a.add_argument("--days", type=int, default=30); a.add_argument("--name", default="ansible"); a.add_argument("--max-uses", type=int, default=0)
        a.set_defaults(fn=fn)
    args = p.parse_args(argv)
    if not getattr(args, "fn", None):
        p.print_help()
        return 1
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

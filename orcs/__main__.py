"""CLI: python -m orcs <comando>"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import time

from pathlib import Path

from . import isolation, response


def _light_commands(args):
    """Comandos que não precisam do agente completo (nem do scikit-learn)."""
    from .store import DEFAULT_DIR
    root = Path(__file__).resolve().parent.parent
    home = Path(getattr(args, "home", None) or DEFAULT_DIR)

    if args.cmd == "keys":
        from .signing import KeyRing
        ring = KeyRing(home / "keys")
        if args.keys_cmd == "init":
            print("chave local:", ring.ensure_local_key())
        elif args.keys_cmd == "list":
            for kid in ring.trusted_keys():
                print(kid + ("  (local)" if ring.has_private() else ""))
            for w in ring.warnings:
                print("aviso:", w)
        elif args.keys_cmd == "export":
            print(ring.export_public().decode(), end="")
        elif args.keys_cmd == "trust":
            print("agora confio na chave", ring.trust(Path(args.file).read_bytes()))

    elif args.cmd == "integrity":
        from . import integrity
        from .signing import KeyRing
        if args.integrity_cmd == "build":
            ring = KeyRing(Path(args.key_dir) if args.key_dir else home / "keys")
            doc = integrity.sign_manifest(root, ring)
            print(f"manifesto assinado ({len(doc['files'])} arquivos, chave {doc['key_id']})")
        else:
            rep = integrity.verify(root, KeyRing(home / "keys"))
            print("OK: o código confere com o manifesto assinado" if rep.ok else "FALHOU:")
            for p in rep.problems:
                print("  ", p)
            if not rep.ok:
                sys.exit(1)

    elif args.cmd == "audit":
        from .audit import AuditLog
        log = AuditLog(home)
        if args.audit_cmd == "verify":
            rep = log.verify(anchor=args.anchor)
            print(f"{'OK' if rep.ok else 'ADULTERADO'}: {rep.entries} entradas válidas")
            for p in rep.problems:
                print("  ", p)
            if not rep.ok:
                sys.exit(1)
        elif args.audit_cmd == "anchor":
            print(log.anchor())
        else:
            for e in log.entries()[-args.n:]:
                print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["event"], e["data"])

    elif args.cmd == "doctor":
        from . import doctor
        checks = doctor.run_doctor(home, root)
        print(doctor.format_checks(checks))
        sys.exit(1 if any(c.level == doctor.FAIL for c in checks) else 0)

    elif args.cmd == "report":
        from . import report
        rep = report.build_report(home, days=args.days)
        print(report.report_json(rep) if args.json else report.format_report(rep))

    elif args.cmd == "selftest":
        from . import doctor
        res = doctor.run_selftest(firewall=args.firewall)
        print(doctor.format_selftest(res))
        sys.exit(1 if any(not ok for _, ok, _ in res) else 0)

    elif args.cmd == "notify-test":
        from .notifier import Notifier
        n = Notifier(sync=True, per_key_s=0)
        n.notify("ORCS: teste", "Se você está vendo isto, as notificações funcionam.")
        ok = bool(n.delivered)
        print("OK: notificação enviada" if ok else
              "FALHOU: nenhum método de notificação disponível (instale notify-send no Linux)")
        sys.exit(0 if ok else 1)

    elif args.cmd in ("block", "unblock", "blocks"):
        from . import ipblock
        if args.cmd == "blocks":
            st = ipblock.read_status(home)
            for b in st["blocked"]:
                print(f"{b['ip']}  (volta em {b['remaining_s']} s)  {b['reason']}")
            if not st["blocked"]:
                print("nenhum IP bloqueado")
            return
        if args.cmd == "block" and args.dry_run:
            import tempfile
            from .isolation import DryRunner
            dr = DryRunner()
            with tempfile.TemporaryDirectory() as tmp:
                res = ipblock.IpBlocker(Path(tmp), runner=dr, os_name="linux").block(
                    args.ips, args.timeout, "dry-run", protect=args.allow, check_system=False)
            for c in dr.commands:
                print(" ".join(c))
            print("\n(ensaio: nada foi alterado)" if res.ok else res.message)
            return
        blk = ipblock.IpBlocker(home)
        res = blk.block(args.ips, args.timeout, "manual", protect=args.allow) if args.cmd == "block" \
            else blk.unblock(args.ips or None)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        for ip, why in res.refused.items():
            print(f"  recusado {ip}: {why}")
        if not res.ok:
            sys.exit(1)

    elif args.cmd == "dashboard":
        from .dashboard_server import serve
        serve(home, port=args.port, root=root)

    elif args.cmd == "supervise":
        from .supervisor import Supervisor, SupervisorConfig
        rest = list(args.agent_args)
        if rest[:1] == ["--"]:
            rest = rest[1:]
        cfg = SupervisorConfig(
            root=root, home=home, agent_args=rest or ["run"], tamper_policy=args.tamper_policy,
            heartbeat_timeout_s=args.heartbeat_timeout, verify_interval_s=args.verify_interval,
            check_permissions=not args.no_perm_check,
            trusted_uids=(0,) if os.name != "posix" or os.geteuid() == 0 else (os.geteuid(),))
        Supervisor(cfg).run()

    elif args.cmd == "service":
        from . import service
        from .isolation import detect_platform
        osn = detect_platform()
        spec = service.ServiceSpec(
            install_dir=getattr(args, "install_dir", None) or service.default_install_dir(osn),
            home=getattr(args, "home", None) or service.default_home(osn),
            python=getattr(args, "python", sys.executable),
            watch=getattr(args, "watch", []), auto_respond=getattr(args, "auto_respond", False),
            auto_isolate=getattr(args, "auto_isolate", False),
            isolate_timeout=getattr(args, "isolate_timeout", 900),
            interval=getattr(args, "interval", 5.0),
            tamper_policy=getattr(args, "tamper_policy", "stop"),
            net_defense=getattr(args, "net_defense", "balanced"),
            net_response=getattr(args, "net_response", "graduated"),
            isolate_allow=getattr(args, "isolate_allow", []) or [])
        if args.service_cmd == "install":
            res = service.install(spec, dry_run=args.dry_run, copy=not args.no_copy,
                                  fix_permissions=args.fix_permissions)
        elif args.service_cmd == "uninstall":
            res = service.uninstall(spec, dry_run=args.dry_run, purge=args.purge)
        else:
            res = service.status()
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        for path, content in res.files.items():
            if args.service_cmd != "status" and getattr(args, "dry_run", False):
                print(f"\n--- {path} ---")
                text = content.decode("utf-16", "replace") if content[:2] in (b"\xff\xfe", b"\xfe\xff") \
                    else content.decode("utf-8", "replace")
                print(text)
        for c in res.commands:
            print("$", " ".join(map(str, c)))
        if not res.ok:
            sys.exit(1)


def main():
    ap = argparse.ArgumentParser(prog="orcs",
                                 description="ORCS - agente de segurança com IA")
    from . import __version__
    ap.add_argument("--version", action="version", version=f"orcs {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    l = sub.add_parser("learn", help="aprende o comportamento normal da máquina")
    l.add_argument("--minutes", type=float, default=10)
    l.add_argument("--interval", type=float, default=5)

    r = sub.add_parser("run", help="monitora continuamente")
    r.add_argument("--interval", type=float, default=5)
    r.add_argument("--auto-respond", action="store_true",
                   help="suspende automaticamente (reversível) ameaças críticas")
    r.add_argument("--watch", nargs="+", metavar="PASTA",
                   help="pastas a vigiar contra ransomware (cria arquivos-isca nelas)")
    r.add_argument("--auto-isolate", action="store_true",
                   help="isola a rede (com tempo limite) se detectar ransomware crítico")
    r.add_argument("--net-defense", choices=["off", "balanced", "max"], default="balanced",
                   help="quando conexões estranhas justificam isolar a rede (com --auto-isolate)")
    r.add_argument("--no-notify", action="store_true",
                   help="não mostra notificações na área de trabalho")
    r.add_argument("--net-response", choices=["graduated", "isolate", "block"], default="graduated",
                   help="graduated: bloqueia só os IPs do ataque e isola tudo se a evidência for forte; "
                        "isolate: sempre isola tudo; block: nunca isola tudo")
    r.add_argument("--block-timeout", type=int, default=3600, metavar="SEG",
                   help="duração do bloqueio automático de IPs (padrão 3600)")
    r.add_argument("--isolate-allow", nargs="*", default=[], metavar="IP",
                   help="IPs que continuam liberados no isolamento automático")
    r.add_argument("--isolate-timeout", type=int, default=900, metavar="SEG",
                   help="duração do isolamento automático (padrão 900)")

    bk = sub.add_parser("block", help="bloqueia só estes IPs (a máquina continua na rede)")
    bk.add_argument("ips", nargs="+", metavar="IP")
    bk.add_argument("--timeout", type=int, default=3600, metavar="SEG")
    bk.add_argument("--allow", nargs="*", default=[], metavar="IP", help="IPs que nunca devem ser bloqueados")
    bk.add_argument("--dry-run", action="store_true", help="só mostra os comandos")
    ub = sub.add_parser("unblock", help="remove bloqueios de IP (todos, se nenhum IP for dado)")
    ub.add_argument("ips", nargs="*", metavar="IP")
    dc = sub.add_parser("doctor", help="diagnóstico: o que está bom, o que falta e como consertar")
    dc.add_argument("--home", help="pasta de estado (padrão: $ORCS_HOME ou ~/.orcs)")
    rpt = sub.add_parser("report", help="relatório de eficácia: falsos alarmes, volume e se já dá para ligar respostas automáticas")
    rpt.add_argument("--home", help="pasta de estado (padrão: $ORCS_HOME ou ~/.orcs)")
    rpt.add_argument("--days", type=float, default=30.0, help="janela em dias (padrão: 30)")
    rpt.add_argument("--json", action="store_true", help="saída em JSON")
    stf = sub.add_parser("selftest", help="prova, com ataques simulados e inofensivos, que a proteção funciona aqui")
    stf.add_argument("--firewall", action="store_true",
                     help="também testa o firewall de verdade (bloqueia por segundos um IP de documentação)")
    sub.add_parser("notify-test", help="mostra uma notificação de teste (confirma que ela chega até você)")
    sub.add_parser("blocks", help="lista os IPs bloqueados")

    i = sub.add_parser("isolate", help="isola o computador da rede (volta sozinho após o prazo)")
    i.add_argument("--allow", nargs="*", default=[], metavar="IP",
                   help="IPs/redes que continuam liberados (ex.: 192.168.0.10 10.0.0.0/24)")
    i.add_argument("--timeout", type=int, default=900, metavar="SEG")
    i.add_argument("--keep-remote-sessions", action="store_true",
                   help="mantém liberados os IPs das sessões SSH/RDP abertas agora")
    i.add_argument("--dry-run", action="store_true", help="só mostra os comandos")
    i.add_argument("--yes", action="store_true", help="não pedir confirmação")
    sub.add_parser("restore-network", help="desfaz o isolamento de rede")
    sub.add_parser("isolation-status", help="mostra se a rede está isolada e por quanto tempo")
    f = sub.add_parser("failsafe-restore", help=argparse.SUPPRESS)
    f.add_argument("token")

    k = sub.add_parser("keys", help="chaves de assinatura (modelos e código)")
    ks = k.add_subparsers(dest="keys_cmd", required=True)
    ks.add_parser("init", help="cria a chave local (se ainda não existir)")
    ks.add_parser("list", help="lista as chaves em que este computador confia")
    ks.add_parser("export", help="imprime a chave pública local (para confiar em outro lugar)")
    kt = ks.add_parser("trust", help="passa a confiar numa chave pública (ex.: do fornecedor)")
    kt.add_argument("file")

    ig = sub.add_parser("integrity", help="integridade do código instalado")
    igs = ig.add_subparsers(dest="integrity_cmd", required=True)
    ib = igs.add_parser("build", help="gera e assina o manifesto de arquivos")
    ib.add_argument("--key-dir", help="chaveiro a usar na assinatura (ex.: o do fornecedor)")
    igs.add_parser("verify", help="confere o código contra o manifesto assinado")

    au = sub.add_parser("audit", help="log de auditoria à prova de adulteração")
    aus = au.add_subparsers(dest="audit_cmd", required=True)
    av = aus.add_parser("verify", help="verifica a cadeia de hashes")
    av.add_argument("--anchor", help="âncora guardada antes (detecta corte do final do log)")
    aus.add_parser("anchor", help="imprime a âncora atual (guarde fora deste computador)")
    at = aus.add_parser("tail", help="mostra as últimas entradas")
    at.add_argument("-n", type=int, default=20)

    db = sub.add_parser("dashboard", help="painel local (somente leitura) no navegador")
    db.add_argument("--home", help="pasta de estado (padrão: $ORCS_HOME ou ~/.orcs)")
    db.add_argument("--port", type=int, default=8765, help="porta em 127.0.0.1 (padrão 8765)")

    sv = sub.add_parser("supervise", help="supervisor: verifica, inicia e reinicia o agente")
    sv.add_argument("--home", help="pasta de estado (padrão: $ORCS_HOME ou ~/.orcs)")
    sv.add_argument("--tamper-policy", choices=["stop", "alert"], default="stop")
    sv.add_argument("--heartbeat-timeout", type=float, default=60.0, metavar="SEG")
    sv.add_argument("--verify-interval", type=float, default=30.0, metavar="SEG",
                    help="de quanto em quanto tempo o código é reverificado (padrão 30)")
    sv.add_argument("--no-perm-check", action="store_true",
                    help="não exige dono root/permissões fechadas (só para desenvolvimento)")
    sv.add_argument("agent_args", nargs=argparse.REMAINDER,
                    help="argumentos do agente, após '--' (padrão: run)")

    sc = sub.add_parser("service", help="instala o supervisor como serviço do sistema")
    scs = sc.add_subparsers(dest="service_cmd", required=True)
    si = scs.add_parser("install", help="instala e inicia o serviço")
    si.add_argument("--install-dir", help="onde o código fica instalado (cópia protegida)")
    si.add_argument("--home", help="pasta de estado do serviço")
    si.add_argument("--python", default=sys.executable)
    si.add_argument("--watch", nargs="*", default=[], metavar="PASTA")
    si.add_argument("--auto-respond", action="store_true")
    si.add_argument("--auto-isolate", action="store_true")
    si.add_argument("--isolate-timeout", type=int, default=900)
    si.add_argument("--net-defense", choices=["off", "balanced", "max"], default="balanced")
    si.add_argument("--net-response", choices=["graduated", "isolate", "block"], default="graduated")
    si.add_argument("--isolate-allow", nargs="*", default=[], metavar="IP")
    si.add_argument("--interval", type=float, default=5.0)
    si.add_argument("--tamper-policy", choices=["stop", "alert"], default="stop")
    si.add_argument("--no-copy", action="store_true", help="roda a partir da pasta atual")
    si.add_argument("--fix-permissions", action="store_true")
    si.add_argument("--dry-run", action="store_true", help="mostra os arquivos e comandos")
    su = scs.add_parser("uninstall", help="remove o serviço")
    su.add_argument("--home")
    su.add_argument("--install-dir")
    su.add_argument("--purge", action="store_true", help="apaga também chaves e auditoria")
    su.add_argument("--dry-run", action="store_true")
    scs.add_parser("status", help="mostra se o serviço está ativo")

    for nome, ajuda in (("suspend", "suspende o processo do alerta (reversível)"),
                        ("resume", "retoma o processo do alerta"),
                        ("kill", "encerra o processo do alerta e seus filhos")):
        x = sub.add_parser(nome, help=ajuda)
        x.add_argument("alert_id", type=int)
        if nome == "kill":
            x.add_argument("--yes", action="store_true", help="não pedir confirmação")

    sub.add_parser("scan", help="uma varredura única")
    sub.add_parser("update", help="força tentativa de atualização do modelo")
    sub.add_parser("rollback", help="volta ao modelo anterior")
    sub.add_parser("status", help="mostra versão do modelo e últimos alertas")

    v = sub.add_parser("verdict", help="marca um alerta como falso_positivo ou confirmado")
    v.add_argument("id", type=int)
    v.add_argument("veredito", choices=["falso_positivo", "confirmado"])

    a = sub.add_parser("allow", help="ignora um processo (nome, path:/caminho/abs ou sha256:<hex>)")
    a.add_argument("name")

    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    if args.cmd == "failsafe-restore":      # processo auxiliar; não precisa do agente completo
        from .store import DEFAULT_DIR
        isolation.failsafe_wait_and_restore(DEFAULT_DIR, args.token)
        return
    if args.cmd in ("keys", "integrity", "audit", "supervise", "service", "dashboard",
                    "block", "unblock", "blocks", "notify-test", "doctor", "selftest", "report"):
        return _light_commands(args)
    from .notifier import Notifier
    from .agent import Agent          # import pesado (sklearn): só depois do caso leve acima
    from .updater import try_update
    ag = Agent(auto_respond=getattr(args, "auto_respond", False),
               watch_dirs=getattr(args, "watch", None),
               auto_isolate=getattr(args, "auto_isolate", False),
               isolate_timeout_s=getattr(args, "isolate_timeout", 900),
               net_defense=getattr(args, "net_defense", "balanced"),
               net_response=getattr(args, "net_response", "graduated"),
               notifier=Notifier(enabled=args.cmd == "run" and not getattr(args, "no_notify", False)),
               block_timeout_s=getattr(args, "block_timeout", 3600),
               isolate_allow=getattr(args, "isolate_allow", []) or [],
               scan_interval_s=getattr(args, "interval", 5.0))

    if args.cmd == "learn":
        end = time.time() + args.minutes * 60
        n = 0
        while time.time() < end:
            n += ag.learn_once()
            time.sleep(args.interval)
        print(f"{n} amostras coletadas.")
        res = try_update(ag.store, ag.det)
        print(res.reason, res.metrics)
    elif args.cmd in ("suspend", "resume", "kill"):
        row = ag.store.alert_by_id(args.alert_id)
        if not row:
            print("alerta não encontrado")
            return
        _, pid, name, sev, rule = row
        print(f"Alerta {args.alert_id}: {name} (pid {pid}) — {rule}, severidade {sev}")
        if args.cmd == "kill" and not args.yes:
            if input("Encerrar é irreversível. Digite 'sim' para confirmar: ").strip().lower() != "sim":
                print("cancelado")
                return
        fn = {"suspend": response.suspend, "kill": response.kill}.get(args.cmd)
        res = fn(pid, expected_name=name) if fn else response.resume(pid)
        ag.store.log_action(res.action, pid, name, res.ok, res.message, args.alert_id)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
    elif args.cmd == "isolate":
        allow = list(args.allow)
        remotes = isolation.detect_remote_sessions()
        if remotes and args.keep_remote_sessions:
            allow += remotes
        if args.dry_run:
            # Estado num diretório temporário: o ensaio nunca encosta no estado real.
            import tempfile
            dr = isolation.DryRunner()
            with tempfile.TemporaryDirectory() as tmp:
                res = isolation.NetworkIsolator(Path(tmp), runner=dr).isolate(
                    allow=allow, timeout_s=args.timeout, reason="dry-run")
            for c in dr.commands:
                print(" ".join(c))
            print("\n(ensaio: nada foi alterado)" if res.ok else res.message)
            return
        if remotes and not args.keep_remote_sessions:
            print(f"ATENÇÃO: há sessões remotas abertas ({', '.join(remotes)}). "
                  "Isolar vai derrubá-las. Use --keep-remote-sessions para mantê-las.")
        if not args.yes and input("Isolar a rede agora? Digite 'sim': ").strip().lower() != "sim":
            print("cancelado")
            return
        res = ag.isolator.isolate(allow=allow, timeout_s=args.timeout, reason="manual")
        ag.store.log_action("isolate", 0, "rede", res.ok, res.message)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
    elif args.cmd == "restore-network":
        res = ag.isolator.restore()
        ag.store.log_action("restore-network", 0, "rede", res.ok, res.message)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
    elif args.cmd == "isolation-status":
        print(ag.isolator.status())
    elif args.cmd == "run":
        ag.run(interval=args.interval)
    elif args.cmd == "scan":
        for x in ag.scan_once():
            print(x)
    elif args.cmd == "update":
        res = try_update(ag.store, ag.det)
        print(res.reason, res.metrics)
    elif args.cmd == "rollback":
        print("ok" if ag.det.rollback() else "não há versão anterior")
    elif args.cmd == "status":
        print(f"modelo ativo: v{ag.det.version}  limiar: {ag.det.threshold:.3f}")
        for row in ag.store.recent_alerts():
            print(row)
        print("--- ações recentes ---")
        for row in ag.store.recent_actions():
            print(row)
    elif args.cmd == "verdict":
        try:
            changed = ag.store.set_verdict(args.id, args.veredito)
        except (ValueError, LookupError) as e:
            print(f"erro: {e}")
            return
        print("registrado" if changed else "já estava registrado (nada duplicado)")
    elif args.cmd == "allow":
        try:
            entry = ag.store.allow(args.name)
        except ValueError as e:
            print(f"erro: {e}")
            return
        print(f"ok: {entry}")


if __name__ == "__main__":
    main()

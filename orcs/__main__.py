"""CLI: python -m orcs <comando>

Códigos de saída (contrato para scripts e para quem chama):
  0    deu certo (inclui resultados válidos como "modelo não atualizado: baseline
       insuficiente" — a tentativa foi feita, o portão de qualidade decidiu);
  1    falha: comando não conseguiu fazer o que foi pedido (alerta não encontrado,
       FALHOU do firewall/serviço, estado corrompido, sem versão para rollback...);
  2    uso errado (argparse: opção desconhecida, valor fora da faixa);
  130  cancelado pelo usuário na confirmação (ou Ctrl+C).
Nenhuma falha retorna 0.

Pasta de estado (--home): vale em TODOS os comandos, antes ou depois do comando
(``orcs --home X status`` ou ``orcs status --home X``). Sem --home, a ordem é:
$ORCS_HOME > pasta do serviço instalado, se ela já tem estado (é onde o serviço
grava: ProgramData no Windows, /var/lib/orcs no Linux — sem isto o painel/CLI
abriam vazios olhando ~/.orcs) > ~/.orcs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import secrets
import sys
import time

from pathlib import Path

from . import isolation, response

EXIT_OK, EXIT_FAIL, EXIT_CANCEL = 0, 1, 130
EXIT_USAGE = 2          # uso inválido (mesmo código do argparse)
_HOME_HELP = "pasta de estado (padrão: $ORCS_HOME, pasta do serviço instalado ou ~/.orcs)"


def resolve_home(explicit=None, *, env=None, service_home=None, user_home=None) -> Path:
    """A pasta de estado que CLI, painel e serviço enxergam — uma só.

    ``service_home``/``user_home`` são injetáveis para teste; em produção a pasta
    do serviço só é escolhida se já contém estado (orcs.db/audit.log/keys), para
    uma instalação de desenvolvimento sem serviço continuar usando ~/.orcs.
    """
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ if env is None else env
    if env.get("ORCS_HOME"):
        return Path(env["ORCS_HOME"]).expanduser()
    if service_home is None:
        try:
            from . import service
            service_home = service.default_home(isolation.detect_platform())
        except Exception:  # noqa: BLE001 - sem serviço, cai para a pasta do usuário
            service_home = None
    if service_home:
        svc = Path(service_home)
        if any((svc / marker).exists() for marker in ("orcs.db", "audit.log", "keys")):
            return svc
    return Path(user_home).expanduser() if user_home else Path.home() / ".orcs"


# ------------------------------------------------------------------ validação
def _float_range(lo: float, hi: float, nome: str):
    def parse(v: str) -> float:
        try:
            x = float(v)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{nome}: {v!r} não é um número") from None
        if not lo <= x <= hi:
            raise argparse.ArgumentTypeError(f"{nome} deve estar entre {lo} e {hi} (veio {x})")
        return x
    return parse


def _int_range(lo: int, hi: int, nome: str):
    def parse(v: str) -> int:
        try:
            x = int(v)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{nome}: {v!r} não é um inteiro") from None
        if not lo <= x <= hi:
            raise argparse.ArgumentTypeError(f"{nome} deve estar entre {lo} e {hi} (veio {x})")
        return x
    return parse


_interval = _float_range(0.5, 3600, "--interval")        # 0 = loop ocupado queimando CPU
_timeout = _int_range(30, 86400, "--timeout")            # mesmo limite do isolamento/bloqueio


# ------------------------------------------------------------------ canários
def _canary_reset(home: Path, only_paths=(), yes: bool = False,
                  input_fn=input, out=print) -> int:
    """Recria/restaura arquivos-isca apagados ou alterados (reset manual do dono).

    Sem isto, canário apagado alerta em todo restart para sempre (o deploy nunca
    recria um canário conhecido, de propósito: não apagar evidência sozinho).
    Aqui quem manda é o dono, com confirmação: o conteúdo original é regerado
    (mesmo nome = mesmos bytes) e o hash no canaries.json é atualizado. Só mexe
    em caminhos registrados no estado; symlink é recusado, nunca seguido.
    """
    state_file = home / "canaries.json"
    if not state_file.exists():
        out(f"FALHOU: nenhum canário registrado em {state_file} "
            "(o agente já rodou com --watch nesta pasta de estado?)")
        return EXIT_FAIL
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("estado não é um objeto JSON")
        canaries = data.get("canaries") if ("canaries" in data or "names" in data) else data
        if not isinstance(canaries, dict) or not canaries:
            raise ValueError("estado sem canários")
    except (OSError, ValueError) as e:
        out(f"FALHOU: estado de canários ilegível ({e}); nada foi alterado")
        return EXIT_FAIL

    wanted = {str(Path(p).expanduser().resolve()) for p in only_paths}
    broken = []          # (caminho, motivo)
    for path, digest in sorted(canaries.items()):
        p = Path(path)
        if wanted and str(p.parent.resolve() / p.name) not in wanted \
                and str(p.parent.resolve()) not in wanted:
            continue
        if p.is_symlink():
            broken.append((p, "é um link simbólico (recuso seguir)"))
        elif not p.exists():
            broken.append((p, "apagado"))
        elif not p.is_file():
            broken.append((p, "não é um arquivo comum (recuso mexer)"))
        elif hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            broken.append((p, "alterado"))
    if wanted and not broken and not any(
            str(Path(pth).parent.resolve()) in wanted
            or str(Path(pth).parent.resolve() / Path(pth).name) in wanted
            for pth in canaries):
        out("FALHOU: nenhum canário registrado nos caminhos pedidos")
        return EXIT_FAIL
    if not broken:
        out("OK: todos os arquivos-isca estão íntegros; nada a resetar")
        return EXIT_OK
    for p, why in broken:
        out(f"  {why}: {p}")
    if not yes:
        out("Resetar recria/restaura o conteúdo original da isca e para o alerta "
            "repetido. Se você não sabe por que ela mudou, investigue antes.")
        if input_fn("Resetar agora? Digite 'sim': ").strip().lower() != "sim":
            out("cancelado")
            return EXIT_CANCEL

    from .ransom import _canary_bytes   # mesmo conteúdo que o deploy geraria
    restored, failed = [], []
    for p, why in broken:
        if "recuso" in why:
            failed.append(p)
            continue
        if not p.parent.is_dir():
            out(f"FALHOU: a pasta vigiada não existe mais: {p.parent}")
            failed.append(p)
            continue
        content = _canary_bytes(p.name)
        try:
            if why == "apagado":
                fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(content)
                    f.flush()
                    os.fsync(f.fileno())
            else:                       # alterado: troca atômica, sem seguir link
                tmp = p.parent / f".orcs-canary-{secrets.token_hex(4)}.tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(content)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, p)
                finally:
                    tmp.unlink(missing_ok=True)
        except OSError as e:
            out(f"FALHOU: não consegui restaurar {p}: {e}")
            failed.append(p)
            continue
        canaries[str(p)] = hashlib.sha256(content).hexdigest()
        restored.append(p)
        out(f"OK: isca restaurada: {p}")

    if restored:                        # grava o estado atualizado, atomicamente
        payload = json.dumps(data, ensure_ascii=False, sort_keys=True)
        tmp = home / f".canaries.json.tmp-{os.getpid()}-{secrets.token_hex(4)}"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, state_file)
        except OSError as e:
            out(f"FALHOU: iscas restauradas, mas não gravei {state_file}: {e}")
            return EXIT_FAIL
        finally:
            tmp.unlink(missing_ok=True)
        try:                            # reset é ato do dono: fica na auditoria
            from .audit import AuditLog
            AuditLog(home).append("canary_reset",
                                  restored=[str(p) for p in restored],
                                  failed=[str(p) for p in failed])
        except Exception:  # noqa: BLE001 - auditoria não desfaz o reset já feito
            out("aviso: não consegui registrar o reset na auditoria")
    return EXIT_FAIL if failed else EXIT_OK


# ------------------------------------------------------------------ phishing
def _phishing_cmd(args, home: Path) -> int:
    """Análise local de URL/e-mail: nenhuma rede, link nunca seguido.

    Saída: 0 provavelmente legítimo, 1 suspeito/phishing, 2 uso inválido.
    Com --registrar, suspeito/phishing vira alerta no banco (sem features:
    nunca entra no treino do modelo) — só host/veredito/sinais, sem o texto
    do e-mail nem a URL inteira, que podem conter dado pessoal/token.
    """
    from . import phishing
    fontes = [bool(args.url), bool(args.eml), bool(args.texto)]
    if sum(fontes) != 1:
        print("uso: orcs phishing URL | orcs phishing --eml arquivo.eml | "
              "orcs phishing --texto  (exatamente uma fonte)", file=sys.stderr)
        return EXIT_USAGE
    if args.url:
        resultado = phishing.analisar_url(args.url)
    elif args.eml:
        try:
            dados = Path(args.eml).expanduser().read_bytes()
        except OSError as e:
            print(f"FALHOU: não consegui ler {args.eml}: {e}", file=sys.stderr)
            return EXIT_USAGE
        if not dados.strip():
            print("FALHOU: arquivo .eml vazio", file=sys.stderr)
            return EXIT_USAGE
        resultado = phishing.analisar_eml(dados)
    else:
        texto = sys.stdin.read()
        if not texto.strip():
            print("FALHOU: nenhum texto recebido na entrada padrão", file=sys.stderr)
            return EXIT_USAGE
        resultado = phishing.analisar_texto(texto)

    if args.json:
        print(json.dumps(resultado.para_dict(), ensure_ascii=False, indent=2))
    else:
        print(phishing.formatar(resultado))

    if args.registrar:
        if resultado.veredito == phishing.LEGITIMO:
            print("(nada registrado: veredito provavelmente legítimo)")
        else:
            from urllib.parse import urlsplit
            host = ""
            if args.url:
                bruto = args.url if "://" in args.url else "https://" + args.url
                host = urlsplit(bruto).hostname or ""
            detalhe = (f"{resultado.veredito} ({resultado.pontuacao}/100)"
                       + (f" host={host}" if host else "")
                       + " sinais=" + ",".join(s.codigo for s in resultado.sinais))
            try:
                from .store import Store
                store = Store(home)
                try:
                    store.add_alert(
                        "phishing", f"cli_{resultado.veredito}",
                        4 if resultado.veredito == phishing.PHISHING else 3,
                        0, "orcs", detalhe, float(resultado.pontuacao), [])
                finally:
                    store.close()
                print("(alerta registrado no banco do ORCS)")
            except Exception as e:  # noqa: BLE001 - registrar é opcional, análise já saiu
                print(f"aviso: não consegui registrar o alerta: {e}", file=sys.stderr)
    return EXIT_OK if resultado.veredito == phishing.LEGITIMO else EXIT_FAIL


# ------------------------------------------------------------------ comandos leves
def _light_commands(args) -> int:
    """Comandos que não precisam do agente completo (nem do scikit-learn)."""
    root = Path(__file__).resolve().parent.parent
    home = resolve_home(getattr(args, "home", None))

    if args.cmd == "canary-reset":
        return _canary_reset(home, only_paths=args.paths, yes=args.yes)

    if args.cmd == "phishing":
        return _phishing_cmd(args, home)

    if args.cmd == "update-check":
        from . import updatecheck
        try:
            info = updatecheck.check()
        except updatecheck.UpdateCheckError as e:
            print(f"FALHOU: {e}", file=sys.stderr)
            return EXIT_FAIL
        if args.json:
            print(json.dumps(info.as_dict(), ensure_ascii=False, indent=2))
        elif info.update_available:
            print(f"versão nova disponível: {info.latest} (instalada: {info.current})")
            if info.url:
                print(f"release: {info.url}")
            print("nada foi baixado nem executado: baixe manualmente e confira o "
                  "hash SHA-256 publicado na release antes de instalar.")
        else:
            print(f"você está na versão mais recente publicada ({info.current})")
        return EXIT_OK

    if args.cmd == "reputation":
        from . import reputation
        try:
            feed = reputation.from_config(
                home, url=getattr(args, "feed", None),
                ttl_s=(args.ttl_hours * 3600 if getattr(args, "ttl_hours", None) else None))
        except reputation.ReputationError as e:
            print(f"FALHOU: {e}", file=sys.stderr)
            return EXIT_USAGE
        if args.reputation_cmd == "status":
            st = feed.status()
            if args.json:
                print(json.dumps(st, ensure_ascii=False, indent=2))
            elif not st["enabled"]:
                print("feed de reputação: DESLIGADO (padrão). Para ligar, configure "
                      "--reputation-feed URL no run ou ORCS_REPUTATION_FEED_URL.")
            else:
                print(f"feed de reputação: ligado ({st['source_host']}), "
                      f"{st['entries']} IP(s)/rede(s) em cache, TTL {st['ttl_s'] / 3600:.0f}h"
                      + (", cache vencido/sem lista" if st["expired"] else "")
                      + (f"; última falha: {st['last_error']}" if st["last_error"] else ""))
            return EXIT_OK
        if not feed.enabled:
            print("FALHOU: feed de reputação desligado; configure --feed URL ou "
                  "ORCS_REPUTATION_FEED_URL (opt-in, sem feed embutido)", file=sys.stderr)
            return EXIT_FAIL
        if args.reputation_cmd == "update":
            if feed.refresh(force=True):
                st = feed.status()
                print(f"OK: feed renovado, {st['entries']} IP(s)/rede(s) de {st['source_host']}")
                return EXIT_OK
            print(f"FALHOU: não renovei o feed ({feed.last_error}); nenhum sinal novo será gerado",
                  file=sys.stderr)
            return EXIT_FAIL
        # check IP
        feed.refresh()
        listed = feed.contains(args.ip)
        if args.json:
            print(json.dumps({"ip": args.ip, "listed": listed, **feed.status()},
                             ensure_ascii=False, indent=2))
        else:
            print(f"{args.ip}: {'CONSTA do feed (sinal fraco, não é prova sozinho)' if listed else 'não consta do feed'}")
        return EXIT_OK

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
        return EXIT_OK

    if args.cmd == "integrity":
        from . import integrity
        from .signing import KeyRing
        if args.integrity_cmd == "build":
            ring = KeyRing(Path(args.key_dir) if args.key_dir else home / "keys")
            doc = integrity.sign_manifest(root, ring)
            print(f"manifesto assinado ({len(doc['files'])} arquivos, chave {doc['key_id']})")
            return EXIT_OK
        rep = integrity.verify(root, KeyRing(home / "keys"))
        print("OK: o código confere com o manifesto assinado" if rep.ok else "FALHOU:")
        for p in rep.problems:
            print("  ", p)
        return EXIT_OK if rep.ok else EXIT_FAIL

    if args.cmd == "audit":
        from .audit import AuditLog
        log = AuditLog(home)
        if args.audit_cmd == "verify":
            rep = log.verify(anchor=args.anchor)
            print(f"{'OK' if rep.ok else 'ADULTERADO'}: {rep.entries} entradas válidas "
                  f"em {rep.segments} segmento(s)")
            for p in rep.problems:
                print("  ", p)
            return EXIT_OK if rep.ok else EXIT_FAIL
        if args.audit_cmd == "rotate":
            marker = log.rotate()
            print("OK: log rotacionado; novo segmento iniciado "
                  f"(marcador {marker['i']}, anterior {marker['data']['previous_head']})"
                  if marker else "nada a rotacionar: o segmento ativo está vazio")
            return EXIT_OK
        if args.audit_cmd == "anchor":
            print(log.anchor())
            return EXIT_OK
        for e in log.entries()[-args.n:]:
            print(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["event"], e["data"])
        return EXIT_OK

    if args.cmd == "doctor":
        from . import doctor
        checks = doctor.run_doctor(home, root)
        print(doctor.format_checks(checks))
        return EXIT_FAIL if any(c.level == doctor.FAIL for c in checks) else EXIT_OK

    if args.cmd == "report":
        from . import report
        rep = report.build_report(home, days=args.days)
        print(report.report_json(rep) if args.json else report.format_report(rep))
        return EXIT_OK

    if args.cmd == "selftest":
        from . import doctor
        res = doctor.run_selftest(firewall=args.firewall)
        print(doctor.format_selftest(res))
        return EXIT_FAIL if any(not ok for _, ok, _ in res) else EXIT_OK

    if args.cmd == "notify-test":
        from .notifier import Notifier
        n = Notifier(sync=True, per_key_s=0)
        n.notify("ORCS: teste", "Se você está vendo isto, as notificações funcionam.")
        ok = bool(n.delivered)
        print("OK: notificação enviada" if ok else
              "FALHOU: nenhum método de notificação disponível (instale notify-send no Linux)")
        return EXIT_OK if ok else EXIT_FAIL

    if args.cmd in ("block", "unblock", "blocks"):
        from . import ipblock
        if args.cmd == "blocks":
            _, err = ipblock.load_block_state(home / ipblock.STATE)
            if err:
                print(f"FALHOU: estado de bloqueios ilegível ({err}); "
                      "não dá para afirmar que nada está bloqueado")
                return EXIT_FAIL
            st = ipblock.read_status(home)
            for b in st["blocked"]:
                print(f"{b['ip']}  (volta em {b['remaining_s']} s)  {b['reason']}")
            if not st["blocked"]:
                print("nenhum IP bloqueado")
            return EXIT_OK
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
            for ip, why in res.refused.items():
                print(f"  recusado {ip}: {why}")
            return EXIT_OK if res.ok and not res.refused else EXIT_FAIL
        blk = ipblock.IpBlocker(home)
        res = blk.block(args.ips, args.timeout, "manual", protect=args.allow) if args.cmd == "block" \
            else blk.unblock(args.ips or None)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        for ip, why in res.refused.items():
            print(f"  recusado {ip}: {why}")
        return EXIT_OK if res.ok and not res.refused else EXIT_FAIL

    if args.cmd == "dashboard":
        from .dashboard_server import serve
        serve(home, port=args.port, root=root)
        return EXIT_OK

    if args.cmd == "supervise":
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
        return EXIT_OK

    if args.cmd == "service":
        from . import service
        osn = isolation.detect_platform()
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
        return EXIT_OK if res.ok else EXIT_FAIL

    return EXIT_FAIL        # comando leve desconhecido: nunca sucesso silencioso


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="orcs",
                                 description="ORCS - agente de segurança com IA")
    from . import __version__
    ap.add_argument("--version", action="version", version=f"orcs {__version__}")
    ap.add_argument("--home", help=_HOME_HELP)
    # --home em todo comando (default SUPPRESS: não apaga o --home global)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=argparse.SUPPRESS, help=_HOME_HELP)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, **kw):
        return sub.add_parser(name, parents=[common], **kw)

    l = add("learn", help="aprende o comportamento normal da máquina")
    l.add_argument("--minutes", type=_float_range(0.01, 10080, "--minutes"), default=10)
    l.add_argument("--interval", type=_interval, default=5)

    r = add("run", help="monitora continuamente")
    r.add_argument("--interval", type=_interval, default=5)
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
    r.add_argument("--block-timeout", type=_timeout, default=3600, metavar="SEG",
                   help="duração do bloqueio automático de IPs (padrão 3600)")
    r.add_argument("--isolate-allow", nargs="*", default=[], metavar="IP",
                   help="IPs que continuam liberados no isolamento automático")
    r.add_argument("--isolate-timeout", type=_timeout, default=900, metavar="SEG",
                   help="duração do isolamento automático (padrão 900)")
    r.add_argument("--reputation-feed", metavar="URL",
                   help="OPT-IN: URL (https) de feed de reputação de IPs escolhido por você; "
                        "sem isto (e sem ORCS_REPUTATION_FEED_URL) o feed fica desligado")
    r.add_argument("--reputation-ttl-hours", type=_float_range(1, 720, "--reputation-ttl-hours"),
                   metavar="H", help="validade do cache do feed em horas (padrão 24)")

    bk = add("block", help="bloqueia só estes IPs (a máquina continua na rede)")
    bk.add_argument("ips", nargs="+", metavar="IP")
    bk.add_argument("--timeout", type=_timeout, default=3600, metavar="SEG")
    bk.add_argument("--allow", nargs="*", default=[], metavar="IP", help="IPs que nunca devem ser bloqueados")
    bk.add_argument("--dry-run", action="store_true", help="só mostra os comandos")
    ub = add("unblock", help="remove bloqueios de IP (todos, se nenhum IP for dado)")
    ub.add_argument("ips", nargs="*", metavar="IP")
    add("doctor", help="diagnóstico: o que está bom, o que falta e como consertar")
    rpt = add("report", help="relatório de eficácia: falsos alarmes, volume e se já dá para ligar respostas automáticas")
    rpt.add_argument("--days", type=_float_range(0.01, 3650, "--days"), default=30.0,
                     help="janela em dias (padrão: 30)")
    rpt.add_argument("--json", action="store_true", help="saída em JSON")
    stf = add("selftest", help="prova, com ataques simulados e inofensivos, que a proteção funciona aqui")
    stf.add_argument("--firewall", action="store_true",
                     help="também testa o firewall de verdade (bloqueia por segundos um IP de documentação)")
    add("notify-test", help="mostra uma notificação de teste (confirma que ela chega até você)")
    add("blocks", help="lista os IPs bloqueados")
    cr = add("canary-reset",
             help="recria/restaura arquivos-isca apagados ou alterados e para o alerta repetido")
    cr.add_argument("paths", nargs="*", metavar="PASTA_OU_ISCA",
                    help="limitar a estas pastas/iscas (padrão: todas as registradas)")
    cr.add_argument("--yes", action="store_true", help="não pedir confirmação")

    i = add("isolate", help="isola o computador da rede (volta sozinho após o prazo)")
    i.add_argument("--allow", nargs="*", default=[], metavar="IP",
                   help="IPs/redes que continuam liberados (ex.: 192.168.0.10 10.0.0.0/24)")
    i.add_argument("--timeout", type=_timeout, default=900, metavar="SEG")
    i.add_argument("--keep-remote-sessions", action="store_true",
                   help="mantém liberados os IPs das sessões SSH/RDP abertas agora")
    i.add_argument("--dry-run", action="store_true", help="só mostra os comandos")
    i.add_argument("--yes", action="store_true", help="não pedir confirmação")
    add("restore-network", help="desfaz o isolamento de rede")
    add("isolation-status", help="mostra se a rede está isolada e por quanto tempo")
    f = add("failsafe-restore")     # processo auxiliar interno, sem ajuda pública
    f.add_argument("token", nargs="?", default=None,
                   help=argparse.SUPPRESS)   # legado: hoje o token vem pelo stdin

    k = sub.add_parser("keys", help="chaves de assinatura (modelos e código)")
    ks = k.add_subparsers(dest="keys_cmd", required=True)
    ks.add_parser("init", parents=[common], help="cria a chave local (se ainda não existir)")
    ks.add_parser("list", parents=[common], help="lista as chaves em que este computador confia")
    ks.add_parser("export", parents=[common],
                  help="imprime a chave pública local (para confiar em outro lugar)")
    kt = ks.add_parser("trust", parents=[common],
                       help="passa a confiar numa chave pública (ex.: do fornecedor)")
    kt.add_argument("file")

    ig = sub.add_parser("integrity", help="integridade do código instalado")
    igs = ig.add_subparsers(dest="integrity_cmd", required=True)
    ib = igs.add_parser("build", parents=[common], help="gera e assina o manifesto de arquivos")
    ib.add_argument("--key-dir", help="chaveiro a usar na assinatura (ex.: o do fornecedor)")
    igs.add_parser("verify", parents=[common], help="confere o código contra o manifesto assinado")

    au = sub.add_parser("audit", help="log de auditoria à prova de adulteração")
    aus = au.add_subparsers(dest="audit_cmd", required=True)
    av = aus.add_parser("verify", parents=[common], help="verifica a cadeia de hashes")
    av.add_argument("--anchor", help="âncora guardada antes (detecta corte do final do log)")
    aus.add_parser("rotate", parents=[common],
                   help="rotaciona o log agora (a cadeia continua no segmento novo)")
    aus.add_parser("anchor", parents=[common],
                   help="imprime a âncora atual (guarde fora deste computador)")
    at = aus.add_parser("tail", parents=[common], help="mostra as últimas entradas")
    at.add_argument("-n", type=_int_range(1, 100000, "-n"), default=20)

    db = add("dashboard", help="painel local (somente leitura) no navegador")
    db.add_argument("--port", type=_int_range(1, 65535, "--port"), default=8765,
                    help="porta em 127.0.0.1 (padrão 8765)")

    sv = add("supervise", help="supervisor: verifica, inicia e reinicia o agente")
    sv.add_argument("--tamper-policy", choices=["stop", "alert"], default="stop")
    sv.add_argument("--heartbeat-timeout", type=_float_range(1, 3600, "--heartbeat-timeout"),
                    default=60.0, metavar="SEG")
    sv.add_argument("--verify-interval", type=_float_range(1, 86400, "--verify-interval"),
                    default=30.0, metavar="SEG",
                    help="de quanto em quanto tempo o código é reverificado (padrão 30)")
    sv.add_argument("--no-perm-check", action="store_true",
                    help="não exige dono root/permissões fechadas (só para desenvolvimento)")
    sv.add_argument("agent_args", nargs=argparse.REMAINDER,
                    help="argumentos do agente, após '--' (padrão: run)")

    sc = sub.add_parser("service", help="instala o supervisor como serviço do sistema")
    scs = sc.add_subparsers(dest="service_cmd", required=True)
    si = scs.add_parser("install", parents=[common], help="instala e inicia o serviço")
    si.add_argument("--install-dir", help="onde o código fica instalado (cópia protegida)")
    si.add_argument("--python", default=sys.executable)
    si.add_argument("--watch", nargs="*", default=[], metavar="PASTA")
    si.add_argument("--auto-respond", action="store_true")
    si.add_argument("--auto-isolate", action="store_true")
    si.add_argument("--isolate-timeout", type=_timeout, default=900)
    si.add_argument("--net-defense", choices=["off", "balanced", "max"], default="balanced")
    si.add_argument("--net-response", choices=["graduated", "isolate", "block"], default="graduated")
    si.add_argument("--isolate-allow", nargs="*", default=[], metavar="IP")
    si.add_argument("--interval", type=_interval, default=5.0)
    si.add_argument("--tamper-policy", choices=["stop", "alert"], default="stop")
    si.add_argument("--no-copy", action="store_true", help="roda a partir da pasta atual")
    si.add_argument("--fix-permissions", action="store_true")
    si.add_argument("--dry-run", action="store_true", help="mostra os arquivos e comandos")
    su = scs.add_parser("uninstall", parents=[common], help="remove o serviço")
    su.add_argument("--install-dir")
    su.add_argument("--purge", action="store_true", help="apaga também chaves e auditoria")
    su.add_argument("--dry-run", action="store_true")
    scs.add_parser("status", parents=[common], help="mostra se o serviço está ativo")

    for nome, ajuda in (("suspend", "suspende o processo do alerta (reversível)"),
                        ("resume", "retoma o processo do alerta"),
                        ("kill", "encerra o processo do alerta e seus filhos")):
        x = add(nome, help=ajuda)
        x.add_argument("alert_id", type=int)
        if nome == "kill":
            x.add_argument("--yes", action="store_true", help="não pedir confirmação")

    ph = add("phishing", help="analisa URL/e-mail suspeito localmente, sem rede "
                              "(0 legítimo, 1 suspeito/phishing, 2 uso inválido)")
    ph.add_argument("url", nargs="?", metavar="URL",
                    help="URL ou domínio a analisar (nunca é acessado)")
    ph.add_argument("--eml", metavar="ARQUIVO",
                    help="analisa um arquivo .eml (anexo nunca é executado)")
    ph.add_argument("--texto", action="store_true",
                    help="lê texto colado da entrada padrão (Ctrl+D encerra)")
    ph.add_argument("--registrar", action="store_true",
                    help="se suspeito/phishing, registra alerta no banco do ORCS")
    ph.add_argument("--json", action="store_true", help="saída em JSON")

    rp = sub.add_parser("reputation",
                        help="feed de reputação de IPs (opt-in, desligado por padrão)")
    rps = rp.add_subparsers(dest="reputation_cmd", required=True)
    for nome, ajuda in (("status", "mostra se o feed está ligado e o estado do cache"),
                        ("update", "baixa o feed agora e renova o cache")):
        x = rps.add_parser(nome, parents=[common], help=ajuda)
        x.add_argument("--feed", metavar="URL", help="URL do feed (senão, ORCS_REPUTATION_FEED_URL)")
        x.add_argument("--ttl-hours", type=_float_range(1, 720, "--ttl-hours"), metavar="H")
        x.add_argument("--json", action="store_true", help="saída em JSON")
    rc = rps.add_parser("check", parents=[common], help="este IP consta do feed?")
    rc.add_argument("ip", metavar="IP")
    rc.add_argument("--feed", metavar="URL", help="URL do feed (senão, ORCS_REPUTATION_FEED_URL)")
    rc.add_argument("--ttl-hours", type=_float_range(1, 720, "--ttl-hours"), metavar="H")
    rc.add_argument("--json", action="store_true", help="saída em JSON")

    scn = add("scan", help="uma varredura única")
    scn.add_argument("--reputation-feed", metavar="URL",
                     help="OPT-IN: URL (https) de feed de reputação de IPs (ver run)")
    scn.add_argument("--reputation-ttl-hours", type=_float_range(1, 720, "--reputation-ttl-hours"),
                     metavar="H", help="validade do cache do feed em horas (padrão 24)")
    add("update", help="força tentativa de atualização do modelo")
    uc = add("update-check",
             help="só informa se há versão nova do ORCS (não baixa nem executa nada)")
    uc.add_argument("--json", action="store_true", help="saída em JSON")
    add("rollback", help="volta ao modelo anterior")
    add("status", help="mostra versão do modelo e últimos alertas")

    v = add("verdict", help="marca um alerta como falso_positivo ou confirmado")
    v.add_argument("id", type=int)
    v.add_argument("veredito", choices=["falso_positivo", "confirmado"])

    a = add("allow", help="ignora um processo (nome, path:/caminho/abs ou sha256:<hex>)")
    a.add_argument("name")
    return ap


_LIGHT = ("keys", "integrity", "audit", "supervise", "service", "dashboard",
          "block", "unblock", "blocks", "notify-test", "doctor", "selftest", "report",
          "canary-reset", "phishing", "reputation", "update-check")


def _dispatch(args) -> int:
    if args.cmd == "failsafe-restore":      # processo auxiliar; não precisa do agente completo
        token = args.token
        if token is None:                   # caminho atual: token pelo stdin, fora do argv
            token = sys.stdin.readline().strip()
        if not token:
            print("FALHOU: failsafe sem token (esperado na primeira linha do stdin)",
                  file=sys.stderr)
            return EXIT_FAIL
        ok = isolation.failsafe_wait_and_restore(resolve_home(getattr(args, "home", None)), token)
        return EXIT_OK if ok else EXIT_FAIL
    if args.cmd in _LIGHT:
        return _light_commands(args)

    from .notifier import Notifier
    from .agent import Agent          # import pesado (sklearn): só depois do caso leve acima
    from .store import Store
    from .updater import try_update
    home = resolve_home(getattr(args, "home", None))
    ag = Agent(store=Store(home),
               auto_respond=getattr(args, "auto_respond", False),
               watch_dirs=getattr(args, "watch", None),
               auto_isolate=getattr(args, "auto_isolate", False),
               isolate_timeout_s=getattr(args, "isolate_timeout", 900),
               net_defense=getattr(args, "net_defense", "balanced"),
               net_response=getattr(args, "net_response", "graduated"),
               notifier=Notifier(enabled=args.cmd == "run" and not getattr(args, "no_notify", False)),
               block_timeout_s=getattr(args, "block_timeout", 3600),
               isolate_allow=getattr(args, "isolate_allow", []) or [],
               reputation_feed_url=getattr(args, "reputation_feed", None),
               reputation_ttl_s=(args.reputation_ttl_hours * 3600
                                 if getattr(args, "reputation_ttl_hours", None) else None),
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
        return EXIT_OK
    if args.cmd in ("suspend", "resume", "kill"):
        row = ag.store.alert_by_id(args.alert_id)
        if not row:
            print(f"FALHOU: alerta {args.alert_id} não encontrado")
            return EXIT_FAIL
        _, pid, name, sev, rule = row
        print(f"Alerta {args.alert_id}: {name} (pid {pid}) — {rule}, severidade {sev}")
        if args.cmd == "kill" and not args.yes:
            if input("Encerrar é irreversível. Digite 'sim' para confirmar: ").strip().lower() != "sim":
                print("cancelado")
                return EXIT_CANCEL
        fn = {"suspend": response.suspend, "kill": response.kill}.get(args.cmd)
        res = fn(pid, expected_name=name) if fn else response.resume(pid)
        ag.store.log_action(res.action, pid, name, res.ok, res.message, args.alert_id)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        return EXIT_OK if res.ok else EXIT_FAIL
    if args.cmd == "isolate":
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
            return EXIT_OK if res.ok else EXIT_FAIL
        if remotes and not args.keep_remote_sessions:
            print(f"ATENÇÃO: há sessões remotas abertas ({', '.join(remotes)}). "
                  "Isolar vai derrubá-las. Use --keep-remote-sessions para mantê-las.")
        if not args.yes and input("Isolar a rede agora? Digite 'sim': ").strip().lower() != "sim":
            print("cancelado")
            return EXIT_CANCEL
        res = ag.isolator.isolate(allow=allow, timeout_s=args.timeout, reason="manual")
        ag.store.log_action("isolate", 0, "rede", res.ok, res.message)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        return EXIT_OK if res.ok else EXIT_FAIL
    if args.cmd == "restore-network":
        res = ag.isolator.restore()
        ag.store.log_action("restore-network", 0, "rede", res.ok, res.message)
        print(("OK: " if res.ok else "FALHOU: ") + res.message)
        return EXIT_OK if res.ok else EXIT_FAIL
    if args.cmd == "isolation-status":
        st = ag.isolator.status()
        print(st)
        if st.get("unknown") or st.get("state") == "corrupt":
            print("FALHOU: estado de isolamento ilegível; não dá para afirmar "
                  "que a rede está normal")
            return EXIT_FAIL
        return EXIT_OK
    if args.cmd == "run":
        ag.run(interval=args.interval)
        return EXIT_OK
    if args.cmd == "scan":
        for x in ag.scan_once():
            print(x)
        return EXIT_OK
    if args.cmd == "update":
        res = try_update(ag.store, ag.det)
        print(res.reason, res.metrics)
        return EXIT_OK      # rejeição pelo portão de qualidade é resultado, não falha
    if args.cmd == "rollback":
        if ag.det.rollback():
            print("ok")
            return EXIT_OK
        print("FALHOU: não há versão anterior válida do modelo")
        return EXIT_FAIL
    if args.cmd == "status":
        print(f"modelo ativo: v{ag.det.version}  limiar: {ag.det.threshold:.3f}")
        # custo do ciclo do agente em execução (métricas gravadas no heartbeat)
        try:
            import json as _json
            hb = _json.loads((ag.store.base / "heartbeat").read_text(encoding="utf-8"))
            stages = (hb.get("perf") or {}).get("stages") or {}
            if stages:
                print("--- custo do ciclo (última/média/máx ms) ---")
                for name, m in stages.items():
                    print(f"{name}: {m.get('last_ms')}/{m.get('avg_ms')}/{m.get('max_ms')}"
                          f"  execuções={m.get('n')} falhas={m.get('fail')}")
        except Exception:
            pass  # sem heartbeat/métricas: status continua útil sem inventar número
        for row in ag.store.recent_alerts():
            print(row)
        print("--- ações recentes ---")
        for row in ag.store.recent_actions():
            print(row)
        return EXIT_OK
    if args.cmd == "verdict":
        try:
            changed = ag.store.set_verdict(args.id, args.veredito)
        except (ValueError, LookupError) as e:
            print(f"FALHOU: {e}")
            return EXIT_FAIL
        print("registrado" if changed else "já estava registrado (nada duplicado)")
        return EXIT_OK
    if args.cmd == "allow":
        try:
            entry = ag.store.allow(args.name)
        except ValueError as e:
            print(f"FALHOU: {e}")
            return EXIT_FAIL
        print(f"ok: {entry}")
        return EXIT_OK
    print(f"FALHOU: comando desconhecido: {args.cmd}", file=sys.stderr)
    return EXIT_FAIL


def _expected_errors() -> tuple:
    """Erros de uso/ambiente que viram mensagem legível + exit 1 (sem traceback
    cru para usuário não técnico). Bug de verdade continua com traceback."""
    errors = [OSError, ValueError, LookupError]
    try:
        from .signing import SignatureError      # inclui KeyringError (chave inválida)
        errors.append(SignatureError)
    except Exception:  # noqa: BLE001 - sem cryptography, o resto continua valendo
        pass
    return tuple(errors)


def main(argv=None):
    """Ponto de entrada. Levanta SystemExit com o código (o launcher.py instalado
    só chama main(): retornar o código sem sair perderia o exit code no serviço)."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        code = _dispatch(args)
    except KeyboardInterrupt:
        print("\ncancelado", file=sys.stderr)
        code = EXIT_CANCEL
    except BrokenPipeError:
        code = EXIT_FAIL
    except _expected_errors() as e:
        print(f"FALHOU: {e}", file=sys.stderr)
        code = EXIT_FAIL
    sys.exit(code)


if __name__ == "__main__":
    main()

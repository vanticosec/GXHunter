"""
GXHunter :: cli
Interface de linha de comando.

Subcomandos:
  hunt        varredura completa: fingerprint, fuzzing, testes, relatorio
  fingerprint apenas identificacao da plataforma
  modules     lista os modulos disponiveis
  gxstate     decodifica um GXState fornecido, sem acessar a rede
  report      regera os relatorios a partir de um findings.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional

from . import modules as mods
from .core.console import C, Console
from .core.context import ScanContext
from .core.http import DEFAULT_UA, HttpClient
from .engine import run_scan
from .report import html as html_report
from .report import markdown as md_report

VERSION = "0.1.0"

AUTHZ_TEXT = (
    "GXHunter envia requisicoes ativas ao alvo informado. Use apenas em sistemas\n"
    "  para os quais voce tem autorizacao por escrito (contrato de pentest, programa\n"
    "  de bug bounty com escopo valido, ou ambiente proprio).\n"
    "  A ferramenta nao grava nem remove dado no alvo: nenhum teste usa metodo\n"
    "  destrutivo contra recurso existente."
)


# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gxhunter",
        description=("GXHunter %s. GeneXus Object & Endpoint Hunter. "
                     "Reconhecimento, fuzzing e analise de vulnerabilidades em "
                     "aplicacoes geradas com GeneXus." % VERSION),
        epilog="Uso autorizado somente. " + AUTHZ_TEXT.replace("\n  ", " "),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"GXHunter {VERSION}")
    sub = p.add_subparsers(dest="cmd", metavar="<comando>")

    # ------------------------------------------------------------- hunt
    h = sub.add_parser("hunt", help="varredura completa do alvo",
                       formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    h.add_argument("target", help="URL base da aplicacao (ex. https://app.alvo.com.br)")

    g = h.add_argument_group("escopo e intensidade")
    g.add_argument("--active", action="store_true",
                   help="habilita testes que enviam payload de ataque "
                        "(SQLi, XSS, IDOR, tamper de GXState, forca bruta de login)")
    g.add_argument("--deep", action="store_true",
                   help="fuzzing profundo: mais prefixos e sufixos de objeto")
    g.add_argument("-m", "--modules", default="all",
                   help="modulos: all | passive | nome1,nome2 | -nome1,-nome2")
    g.add_argument("--max-candidates", type=int, default=4000,
                   help="limite de candidatos de objeto por rodada")
    g.add_argument("--max-injection-points", type=int, default=40,
                   help="limite de pontos testados por injecao")
    g.add_argument("--max-urls-per-object", type=int, default=4,
                   help="caminhos testados por objeto no controle de acesso")
    g.add_argument("--max-post-tests", type=int, default=40,
                   help="limite de objetos testados com POST sem sessao")
    g.add_argument("--max-write-tests", type=int, default=15,
                   help="limite de rotas REST testadas com metodo de escrita")
    g.add_argument("--no-expand", action="store_true",
                   help="nao derivar objetos irmaos dos confirmados")
    g.add_argument("-w", "--wordlist", help="wordlist extra de nomes de objeto")

    n = h.add_argument_group("rede")
    n.add_argument("-c", "--concurrency", type=int, default=10,
                   help="requisicoes simultaneas")
    n.add_argument("--rps", type=float, default=0,
                   help="limite de requisicoes por segundo (0 = sem limite)")
    n.add_argument("-t", "--timeout", type=float, default=12.0,
                   help="timeout por requisicao, em segundos")
    n.add_argument("--retries", type=int, default=1,
                   help="novas tentativas em falha de transporte")
    n.add_argument("--jitter", type=float, default=0.0,
                   help="atraso aleatorio ate N segundos antes de cada requisicao")
    n.add_argument("--proxy", help="proxy HTTP (ex. http://127.0.0.1:8080 para Burp)")
    n.add_argument("--verify-tls", action="store_true",
                   help="valida o certificado TLS (padrao: nao valida)")
    n.add_argument("-H", "--header", action="append", default=[], metavar="K:V",
                   help="cabecalho extra (repetivel)")
    n.add_argument("-b", "--cookie", help="cookies de sessao autenticada "
                                          "(ex. 'JSESSIONID=...; GAM=...')")
    n.add_argument("-A", "--user-agent", default=DEFAULT_UA, help="User-Agent")
    n.add_argument("--no-scope-lock", action="store_true",
                   help="permite requisicao fora do host do alvo (nao recomendado)")

    a = h.add_argument_group("autenticacao (testes ativos)")
    a.add_argument("--login-url", help="endpoint de login para os testes de "
                                       "enumeracao e rate limit")
    a.add_argument("--probe-user", default="admin",
                   help="usuario usado nos testes de autenticacao")
    a.add_argument("--bruteforce-probes", type=int, default=12,
                   help="tentativas no teste de rate limit")
    a.add_argument("--time-delay", type=int, default=5,
                   help="atraso, em segundos, nos payloads time-based")

    o = h.add_argument_group("saida")
    o.add_argument("-o", "--out", default=None,
                   help="diretorio de saida (padrao: gxhunter-<host>-<data>)")
    o.add_argument("--no-html", action="store_true", help="nao gerar o dashboard")
    o.add_argument("--no-md", action="store_true", help="nao gerar o Markdown")
    o.add_argument("-q", "--quiet", action="store_true", help="saida minima")
    o.add_argument("-v", "--verbose", action="store_true", help="saida detalhada")
    o.add_argument("--yes", action="store_true",
                   help="confirma a autorizacao sem perguntar (uso em automacao)")

    # -------------------------------------------------------- fingerprint
    f = sub.add_parser("fingerprint", help="apenas identificar a plataforma")
    f.add_argument("target")
    f.add_argument("--proxy")
    f.add_argument("-t", "--timeout", type=float, default=12.0)
    f.add_argument("-A", "--user-agent", default=DEFAULT_UA)
    f.add_argument("-v", "--verbose", action="store_true")
    f.add_argument("--json", action="store_true", help="saida em JSON")

    # ------------------------------------------------------------ modules
    sub.add_parser("modules", help="lista os modulos disponiveis")

    # ------------------------------------------------------------ gxstate
    s = sub.add_parser("gxstate", help="decodifica um GXState (offline)")
    s.add_argument("value", nargs="?",
                   help="valor do GXState; omita para ler do stdin")
    s.add_argument("--json", action="store_true", help="saida em JSON")

    # ------------------------------------------------------------- report
    r = sub.add_parser("report", help="regera os relatorios de um findings.json")
    r.add_argument("json_file")
    r.add_argument("-o", "--out", default=None)

    return p


# --------------------------------------------------------------------------- #

def normalize_target(t: str) -> str:
    t = t.strip()
    if not re.match(r"^https?://", t, re.I):
        t = "https://" + t
    return t.rstrip("/")


def parse_headers(items: List[str]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for it in items:
        if ":" not in it:
            raise SystemExit(f"cabecalho invalido (use K:V): {it!r}")
        k, _, v = it.partition(":")
        out[k.strip()] = v.strip()
    return out


def default_outdir(host: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    return f"gxhunter-{safe}-{time.strftime('%Y%m%d-%H%M%S')}"


def confirm_authorization(target: str, opts, console: Console) -> bool:
    if opts.yes:
        return True
    if not sys.stdin.isatty():
        console.err("Execucao nao interativa sem --yes. Abortando por seguranca.")
        return False
    mode = "ATIVO" if opts.active else "passivo"
    print(f"\n{C.YELLOW}  {AUTHZ_TEXT}{C.RESET}\n")
    print(f"  alvo: {C.BOLD}{target}{C.RESET}")
    print(f"  modo: {C.BOLD}{mode}{C.RESET}")
    try:
        ans = input("\n  Confirma que esta autorizado a testar este alvo? [s/N] ")
    except (EOFError, KeyboardInterrupt):
        return False
    return ans.strip().lower() in ("s", "sim", "y", "yes")


def write_outputs(res: Dict[str, Any], outdir: str, opts, console: Console) -> Dict[str, str]:
    os.makedirs(outdir, exist_ok=True)
    written: Dict[str, str] = {}

    jpath = os.path.join(outdir, "findings.json")
    with open(jpath, "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=2, default=str)
    written["json"] = jpath

    if not getattr(opts, "no_md", False):
        mpath = os.path.join(outdir, "RELATORIO.md")
        with open(mpath, "w", encoding="utf-8") as fh:
            fh.write(md_report.render(res))
        written["md"] = mpath

    if not getattr(opts, "no_html", False):
        hpath = os.path.join(outdir, "index.html")
        with open(hpath, "w", encoding="utf-8") as fh:
            fh.write(html_report.render(res))
        written["html"] = hpath

    return written


def print_summary(res: Dict[str, Any], written: Dict[str, str], console: Console) -> None:
    c, counts, st = console, res["counts"], res["stats"]
    c.section("Resumo")
    order = [("critical", C.RED + C.BOLD), ("high", C.RED), ("medium", C.YELLOW),
             ("low", C.CYAN), ("info", C.GREY)]
    line = "  ".join(f"{col}{counts.get(k, 0)} {k}{C.RESET}" for k, col in order)
    print(f"  {line}")
    print(f"  risco agregado: {C.BOLD}{st['risk_score']}/100{C.RESET}")
    print(f"  {st['objects_confirmed']} objetos confirmados "
          f"({st['objects_open']} sem autenticacao), "
          f"{st['endpoints_total']} endpoints, {st['params_total']} parametros")
    print(f"  {res['http']['requests']} requisicoes em "
          f"{res['scan']['elapsed_seconds']}s "
          f"({res['http']['rps_effective']} req/s)")
    print()
    for kind, label in (("html", "dashboard"), ("md", "markdown"), ("json", "json")):
        if kind in written:
            print(f"  {label:<10} {C.CYAN}{os.path.abspath(written[kind])}{C.RESET}")
    if "html" in written:
        print(f"\n  abra o dashboard: "
              f"{C.BOLD}file://{os.path.abspath(written['html'])}{C.RESET}")
    print()


# --------------------------------------------------------------------------- #

def cmd_hunt(opts) -> int:
    console = Console(quiet=opts.quiet, verbose=opts.verbose)
    target = normalize_target(opts.target)
    mode = "ativo" if opts.active else "passivo (sem payload de ataque)"
    console.banner(VERSION, target, mode)

    try:
        selected = mods.resolve(opts.modules)
    except ValueError as e:
        console.err(str(e))
        return 2
    if not selected:
        console.err("Nenhum modulo selecionado")
        return 2

    if not confirm_authorization(target, opts, console):
        console.err("Autorizacao nao confirmada. Nada foi enviado ao alvo.")
        return 3

    opts.version = VERSION
    http = HttpClient(
        target,
        concurrency=opts.concurrency, rps=opts.rps, timeout=opts.timeout,
        proxy=opts.proxy, insecure=not opts.verify_tls,
        user_agent=opts.user_agent, extra_headers=parse_headers(opts.header),
        cookies=opts.cookie, retries=opts.retries, jitter=opts.jitter,
        scope_lock=not opts.no_scope_lock,
    )
    ctx = ScanContext(http, opts, console)

    console.step(f"{len(selected)} modulos: "
                 + ", ".join(m.NAME for m in selected))
    if opts.proxy:
        console.detail(f"proxy: {opts.proxy}")
    if opts.cookie:
        console.detail("sessao autenticada fornecida")

    # conectividade
    probe = http.get("/", tag="connect")
    if not probe.ok:
        console.err(f"Alvo inacessivel: {probe.error}")
        return 4
    console.ok(f"Alvo responde HTTP {probe.status} ({probe.raw_len} bytes)")

    try:
        ctx.calibrate()
        res = run_scan(ctx, selected)
    except KeyboardInterrupt:
        console.warn("Interrompido pelo operador. Gerando relatorio parcial...")
        from .engine import build_result
        ctx.finished = time.time()
        res = build_result(ctx)

    outdir = opts.out or default_outdir(http.host)
    written = write_outputs(res, outdir, opts, console)
    print_summary(res, written, console)
    return 1 if res["counts"].get("critical") or res["counts"].get("high") else 0


def cmd_fingerprint(opts) -> int:
    console = Console(quiet=opts.json, verbose=opts.verbose)
    target = normalize_target(opts.target)
    if not opts.json:
        console.banner(VERSION, target, "fingerprint")
    opts.version = VERSION
    for attr, val in (("active", False), ("deep", False),
                      ("wordlist", None), ("max_candidates", 0), ("quiet", opts.json)):
        setattr(opts, attr, getattr(opts, attr, val))
    http = HttpClient(target, concurrency=6, timeout=opts.timeout,
                      proxy=opts.proxy, user_agent=opts.user_agent)
    ctx = ScanContext(http, opts, console)
    ctx.calibrate()
    from .modules import fingerprint as fpmod
    fpmod.run(ctx)
    if opts.json:
        print(json.dumps(ctx.fingerprint, ensure_ascii=False, indent=2, default=str))
    else:
        fp = ctx.fingerprint
        console.section("Resultado")
        print(f"  GeneXus:   {'sim' if fp['is_genexus'] else 'nao confirmado'} "
              f"(confianca {fp['confidence']})")
        print(f"  gerador:   {fp['generator']}")
        print(f"  versao:    {fp.get('version') or 'nao identificada'}")
        print(f"  pacote:    {fp.get('java_package') or '-'}")
        print(f"  GAM:       {'detectado' if fp['gam']['detected'] else 'nao detectado'}")
        print(f"  marcadores ({len(fp['markers'])}):")
        for m in fp["markers"]:
            print(f"    - {m['marker']:<34} [{m['where']}]")
        if fp.get("server"):
            print("  headers:")
            for k, v in fp["server"].items():
                print(f"    {k}: {v}")
        print()
    return 0 if ctx.fingerprint["is_genexus"] else 1


def cmd_modules(_opts) -> int:
    print(f"\n  GXHunter {VERSION}, modulos disponiveis\n")
    for d in mods.describe():
        flag = f" {C.YELLOW}[requer --active]{C.RESET}" if d["active_only"] else ""
        print(f"  [{d['phase']}] {C.BOLD}{d['name']:<12}{C.RESET} {d['title']}{flag}")
    print(f"\n  selecao: -m all | -m passive | -m objects,access | -m -injection\n")
    return 0


def cmd_gxstate(opts) -> int:
    from .modules.gxstate import classify_keys, decode_gxstate, walk
    raw = opts.value
    if not raw:
        raw = sys.stdin.read().strip()
    if not raw:
        print("informe o valor do GXState (argumento ou stdin)", file=sys.stderr)
        return 2
    dec = decode_gxstate(raw)
    pairs = walk(dec.get("data")) if dec.get("data") is not None else []
    sens = classify_keys(pairs)
    if opts.json:
        print(json.dumps({"encoding": dec.get("encoding"),
                          "decoded": dec.get("data"),
                          "keys": [p for p, _ in pairs],
                          "sensitive": sens,
                          "attempts": dec.get("attempts")},
                         ensure_ascii=False, indent=2, default=str))
        return 0
    print(f"\n  codificacao: {C.BOLD}{dec.get('encoding')}{C.RESET}")
    print(f"  chaves:      {len(pairs)}")
    if dec.get("data") is not None:
        print(f"\n{json.dumps(dec['data'], indent=2, ensure_ascii=False)[:4000]}\n")
    elif dec.get("plaintext"):
        print(f"\n  conteudo (nao-JSON):\n{dec['plaintext'][:2000]}\n")
    if sens:
        print(f"  {C.YELLOW}chaves sensiveis:{C.RESET}")
        for s in sens:
            print(f"    {s['caminho']:<34} {s['motivo']:<42} = {s['valor']}")
        print()
    else:
        print("  nenhuma chave de aparencia sensivel\n")
    return 0


def cmd_report(opts) -> int:
    console = Console()
    with open(opts.json_file, "r", encoding="utf-8") as fh:
        res = json.load(fh)
    outdir = opts.out or os.path.dirname(os.path.abspath(opts.json_file)) or "."

    class _O:
        no_md = False
        no_html = False
    written = write_outputs(res, outdir, _O(), console)
    print_summary(res, written, console)
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    opts = parser.parse_args(argv)
    if not opts.cmd:
        parser.print_help()
        return 0
    try:
        return {"hunt": cmd_hunt, "fingerprint": cmd_fingerprint,
                "modules": cmd_modules, "gxstate": cmd_gxstate,
                "report": cmd_report}[opts.cmd](opts)
    except KeyboardInterrupt:
        print("\ninterrompido", file=sys.stderr)
        return 130
    except FileNotFoundError as e:
        print(f"arquivo nao encontrado: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

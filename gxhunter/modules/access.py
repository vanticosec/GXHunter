"""
GXHunter :: modules.access
Teste de controle de acesso objeto por objeto.

No GeneXus a protecao e uma propriedade DE CADA OBJETO (Integrated Security
Level) somada a Authorization Procedure. Nao existe protecao "do diretorio".
Consequencia pratica: a tela sem link no menu costuma estar sem protecao
nenhuma, e e exatamente o objeto administrativo que ninguem lembrou de marcar.

Este modulo pede cada objeto confirmado SEM cookie de sessao e, quando o
operador fornece sessao autenticada (--cookie), compara os dois acessos para
separar "esta aberto" de "esta protegido".
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ScanContext, object_risk
from ..core.http import Resp

NAME = "access"
TITLE = "Controle de acesso por objeto"
PHASE = 5
ACTIVE_ONLY = False

# Marcadores de conteudo de aplicacao autenticada
RX_APP_CONTENT = re.compile(
    r"GXState|gxp\d+_|<table[^>]*class=[\"'][^\"']*Grid|GridContainer|"
    r"gx-grid|Sair|Logout|Bem-vindo|Bienvenido|Welcome|"
    r"<caption|<thead|Total de registros|Pagina \d+ de", re.I)

# Nomes de evento que indicam acao de escrita: nunca sao disparados
RX_WRITE_EVENT = re.compile(r"delete|excluir|eliminar|remov|insert|inserir|update|"
                            r"gravar|salvar|confirm|aprovar|cancel", re.I)


def run(ctx: ScanContext) -> None:
    c = ctx.console

    # O teste e por OBJETO, nao por URL. Um mesmo objeto GeneXus e alcancavel
    # por mais de um caminho (/servlet/pacote.obj e /servlet/obj; /OBJ.aspx e
    # /obj.aspx). A falha e "o objeto X nao tem controle de acesso" - um achado,
    # com todos os caminhos alcancaveis listados como evidencia. Reportar por
    # URL multiplicaria o mesmo problema e inflaria a contagem de criticos.
    objs = [o for o in ctx.objects.values() if o.get("confirmed") and o.get("urls")]
    if not objs:
        c.warn("Nenhum objeto confirmado para testar controle de acesso")
        return

    max_urls = int(getattr(ctx.opts, "max_urls_per_object", 4) or 4)
    jobs: List[Tuple[Dict[str, Any], str]] = [
        (o, u) for o in objs for u in o.get("urls", [])[:max_urls]]

    has_session = bool(ctx.http.static_cookies)
    c.step(f"Testando acesso sem sessao em {len(objs)} objetos "
           f"({len(jobs)} caminhos)"
           + (" com comparacao contra sessao autenticada" if has_session else ""))

    def probe(item: Tuple[Dict[str, Any], str]) -> Optional[Dict[str, Any]]:
        o, url = item
        anon = ctx.http.anon(url, tag="access:anon")
        if not anon.ok:
            return None
        verdict, why = ctx.access_verdict(anon)
        row: Dict[str, Any] = {"obj": o, "name": o["name"], "url": url,
                               "anon": anon, "verdict": verdict, "why": why}
        if has_session and verdict == "open":
            row["auth"] = ctx.http.get(url, tag="access:auth")
        return row

    rows = [r for r in ctx.http.map(jobs, probe, desc="access control",
                                    progress=c.progress) if isinstance(r, dict)]

    # agrupa os resultados por objeto
    per_obj: Dict[str, List[Dict[str, Any]]] = {}
    for row in rows:
        per_obj.setdefault(row["name"].upper(), []).append(row)

    open_objs: List[str] = []
    for key, group in per_obj.items():
        o = group[0]["obj"]
        name = o["name"]

        # melhor veredicto do objeto: aberto > erro500 > redirect > protegido
        rank = {"open": 0, "error500": 1, "other": 2, "redirect": 3,
                "protected": 4, "notfound": 5}
        group.sort(key=lambda r: rank.get(r["verdict"], 9))
        best = group[0]
        o["anon_access"] = best["verdict"]
        o["anon_status"] = best["anon"].status

        open_rows = [r for r in group if r["verdict"] == "open"
                     and not ctx.baseline.is_login_page(r["anon"])]
        if not open_rows:
            if best["verdict"] == "open":
                o["anon_access"] = "protected"
            continue

        # a evidencia mais forte: a resposta com marcadores de tela GeneXus
        open_rows.sort(key=lambda r: (
            0 if RX_APP_CONTENT.search(r["anon"].body[:40000]) else 1,
            -r["anon"].raw_len))
        lead = open_rows[0]
        anon: Resp = lead["anon"]
        has_app = bool(RX_APP_CONTENT.search(anon.body[:40000]))

        tags = object_risk(name)
        sev = "critical" if ("administrativo" in tags or "dado-sensivel" in tags) else "high"
        conf = "confirmed" if has_app else "firm"
        open_objs.append(name)

        extra = ""
        if "auth" in lead and lead["auth"].ok:
            a = lead["auth"]
            same = abs(a.raw_len - anon.raw_len) < max(64, a.raw_len * 0.05)
            extra = (" A resposta sem sessao e equivalente a resposta com sessao "
                     "autenticada, confirmando ausencia total de controle."
                     if same else
                     " A resposta sem sessao difere da autenticada em tamanho; "
                     "pode haver conteudo parcial.")

        paths = [r["url"] for r in open_rows]
        multi = ("" if len(paths) == 1 else
                 f" O objeto e alcancavel por {len(paths)} caminhos distintos, "
                 f"todos abertos: {', '.join(paths)}.")
        tag_txt = f" Nome indica objeto {' e '.join(tags)}." if tags else ""

        c.finding(sev, f"Objeto sem autenticacao: {name}", paths[0])
        ctx.findings.add(
            "gx-object-unauth", module=NAME, target=paths[0], severity=sev,
            confidence=conf,
            summary=(f"O objeto {name} ({o.get('kind', 'objeto')}) retorna HTTP "
                     f"{anon.status} com {anon.raw_len} bytes de conteudo da aplicacao "
                     f"para requisicao sem nenhum cookie de sessao."
                     + (" O corpo contem marcadores de tela GeneXus "
                        "(GXState/grid/campos), ou seja, e a tela real e nao uma "
                        "pagina publica." if has_app else
                        " O corpo nao apresenta marcadores claros de tela GeneXus: "
                        "validar manualmente se o conteudo e sensivel.")
                     + tag_txt + multi + extra),
            detail={"objeto": name, "tipo": o.get("kind"), "tags_de_risco": tags,
                    "status": anon.status, "bytes": anon.raw_len,
                    "caminhos_abertos": paths,
                    "template": o.get("template")},
            evidence=[r["anon"].to_evidence(1400) for r in open_rows[:3]],
        )

    c.ok(f"{len(open_objs)} objetos acessiveis sem autenticacao "
         f"de {len(per_obj)} testados")

    _test_post_without_session(ctx, rows)
    ctx.event(NAME, f"{len(open_objs)} objetos abertos de {len(per_obj)} testados",
              "warn" if open_objs else "info")


def _test_post_without_session(ctx: ScanContext, rows: List[Dict[str, Any]]) -> None:
    """
    Objetos que bloqueiam o GET mas processam o POST: protecao aplicada ao
    render e nao ao event handler. Submete apenas eventos nao destrutivos.
    """
    c = ctx.console
    # um caminho por objeto que ficou protegido no GET
    seen_obj: set = set()
    prot = []
    for r in rows:
        if r["verdict"] not in ("protected", "redirect"):
            continue
        k = r["name"].upper()
        if k in seen_obj:
            continue
        seen_obj.add(k)
        prot.append(r)
    if not prot:
        return
    prot = prot[: int(getattr(ctx.opts, "max_post_tests", 40) or 40)]
    c.step(f"Testando submissao POST sem sessao em {len(prot)} objetos protegidos no GET")

    def probe(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        url = row["url"]
        # payload minimo de evento GeneXus, deliberadamente nao destrutivo
        data = {"GXState": "", "_EventName": "ENTER", "gxfireevent": "ENTER",
                "gxajaxEvt": "", "GX_FOCUS": ""}
        r = ctx.http.request(url, method="POST", data=data, use_session=False,
                             tag="access:post-anon")
        if not r.ok:
            return None
        verdict, why = ctx.access_verdict(r)
        return {"row": row, "resp": r, "verdict": verdict, "why": why}

    out = [x for x in ctx.http.map(prot, probe, desc="POST sem sessao",
                                   progress=c.progress) if isinstance(x, dict)]
    n = 0
    for x in out:
        r: Resp = x["resp"]
        row = x["row"]
        if x["verdict"] != "open":
            continue
        if ctx.baseline.is_login_page(r):
            continue
        if not RX_APP_CONTENT.search(r.body[:40000]):
            continue
        n += 1
        name = row["name"]
        c.finding("critical", f"POST aceito sem sessao: {name}", row["url"])
        ctx.findings.add(
            "gx-object-unauth-post", module=NAME, target=row["url"],
            confidence="firm",
            summary=(f"O objeto {name} redireciona o GET para login "
                     f"({row['why']}), mas processou um POST de evento sem cookie de "
                     f"sessao e devolveu HTTP {r.status} com {r.raw_len} bytes de "
                     f"conteudo da aplicacao. Indica que a verificacao de autenticacao "
                     f"esta no carregamento da tela e nao nos eventos do objeto."),
            detail={"objeto": name, "get_verdict": row["verdict"],
                    "post_status": r.status, "post_bytes": r.raw_len},
            evidence=[row["anon"].to_evidence(500), r.to_evidence(1400)],
        )
    if n:
        c.warn(f"{n} objetos aceitam POST sem sessao valida")

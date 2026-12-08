"""
GXHunter :: modules.services
APIs REST e web services SOAP gerados pelo GeneXus.

Este e o descompasso mais rentavel em aplicacao GeneXus: a tela
(/HCLIENTE.aspx) exige login, mas o mesmo dado sai por /rest/Cliente sem token,
porque o objeto REST e OUTRO objeto e ninguem marcou o Integrated Security
Level dele. Business Components expostos herdam o CRUD inteiro.

Metodos de escrita sao testados apenas com --active, e nenhum deles grava ou
remove dado: POST/PUT/PATCH vao com corpo invalido de proposito, para separar
"metodo barrado" de "metodo habilitado chegando na validacao", e o DELETE vai
contra identificador que a leitura confirmou nao existir.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from ..core.context import ScanContext, dedupe_case_variants, object_risk
from ..core.http import Resp

NAME = "services"
TITLE = "APIs REST e web services"
PHASE = 8
ACTIVE_ONLY = False

RX_DATA_JSON = re.compile(r'^\s*[\[\{]')
RX_WSDL = re.compile(r"<(?:wsdl:)?definitions|<soap:|targetNamespace", re.I)
RX_OPERATION = re.compile(r'<(?:wsdl:)?operation\s+name="([^"]+)"')

# Campos que caracterizam vazamento de dado pessoal/financeiro no JSON
RX_PII = re.compile(
    r'"(?:cpf|cnpj|rg|email|e_?mail|telefone|phone|celular|endereco|address|'
    r'cep|zip|nome|name|razao_?social|salario|salary|cartao|card|conta|'
    r'account|senha|password|token|data_?nascimento|birth)"\s*:', re.I)


def run(ctx: ScanContext) -> None:
    c = ctx.console
    candidates = _rest_candidates(ctx)
    ctx.wordlist_stats["rest_candidates"] = len(candidates)
    c.step(f"Sondando {len(candidates)} rotas REST sem autenticacao")

    def probe(path: str) -> Optional[Dict[str, Any]]:
        r = ctx.http.anon(path, tag="rest")
        if not r.ok:
            return None
        verdict, why = ctx.access_verdict(r)
        if verdict == "notfound":
            return None
        return {"path": path, "resp": r, "verdict": verdict, "why": why}

    hits = [h for h in ctx.http.map(candidates, probe, desc="REST",
                                    progress=c.progress) if isinstance(h, dict)]
    # /rest/Cliente, /rest/cliente e /rest/CLIENTE sao a mesma rota quando a
    # resposta e byte a byte igual. Conta uma vez.
    hits = dedupe_case_variants(hits, lambda h: h["path"],
                                lambda h: h["resp"].status,
                                lambda h: h["resp"].raw_len)
    c.ok(f"{len(hits)} rotas REST respondem")

    open_rest: List[Dict[str, Any]] = []
    for h in hits:
        r: Resp = h["resp"]
        path = h["path"]
        ctx.add_endpoint(path, status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="rest", exists=True, access=h["verdict"],
                         location=r.location)

        is_json = ("json" in r.ctype) or bool(RX_DATA_JSON.match(r.body[:200] or ""))
        if r.status != 200 or not is_json:
            if r.status in (401, 403):
                ctx.add_endpoint(path, note="REST protegido por token")
            continue

        payload = _summarize_json(r.body)
        if payload["empty"]:
            ctx.add_endpoint(path, note="REST responde JSON vazio sem token")
            continue

        obj_name = path.rstrip("/").split("/")[-1]
        tags = object_risk(obj_name)
        has_pii = bool(RX_PII.search(r.body[:30000]))
        sev = "critical" if (has_pii or "dado-sensivel" in tags or
                             payload["records"] > 1) else "high"
        open_rest.append({"path": path, "resp": r, "payload": payload})

        c.finding(sev, f"REST sem autenticacao: {path}", path)
        ctx.findings.add(
            "gx-rest-unauth", module=NAME, target=ctx.http.url(path), severity=sev,
            confidence="confirmed",
            summary=(f"A rota {path} retorna HTTP 200 com JSON ({r.raw_len} bytes, "
                     f"{payload['records']} registro(s), campos: "
                     f"{', '.join(payload['fields'][:10])}"
                     f"{'...' if len(payload['fields']) > 10 else ''}) para requisicao "
                     f"SEM token de autenticacao."
                     + (" O corpo contem campos de dado pessoal/financeiro."
                        if has_pii else "")),
            detail={"rota": path, "registros": payload["records"],
                    "campos": payload["fields"][:40], "pii": has_pii,
                    "tags_de_risco": tags},
            evidence=[r.to_evidence(1600)],
        )

        # a tela equivalente exige login? isso caracteriza o descompasso
        _check_ui_vs_api(ctx, obj_name, path)

    # ------------------------------------------------- escrita (ativo)
    if open_rest:
        if ctx.is_active:
            _test_write_methods(ctx, open_rest)
        else:
            c.detail("Teste de metodos de escrita em REST aberto exige --active")
            ctx.note("services", f"{len(open_rest)} rotas REST abertas nao tiveram "
                                 "metodos de escrita testados (requer --active)")

    # ------------------------------------------------------------- SOAP
    _probe_soap(ctx)
    ctx.event(NAME, f"{len(hits)} rotas REST respondem, {len(open_rest)} abertas")


# --------------------------------------------------------------------------- #

def _rest_candidates(ctx: ScanContext) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()

    def push(p: str) -> None:
        p = "/" + p.strip("/")
        if p not in seen and len(p) < 160:
            seen.add(p)
            out.append(p)

    # rotas ja descobertas (OpenAPI, web.xml, links)
    for path, e in list(ctx.endpoints.items()):
        if e.get("kind") in ("rest", "servlet") or path.startswith("/rest/"):
            push(path)

    # objetos confirmados -> rota REST equivalente
    confirmed = [o for o in ctx.objects.values() if o.get("confirmed")]
    for obj in confirmed:
        name = obj["name"]
        base = re.sub(r"^(?:H|WW|W|PR|P|BC|A)", "", name, flags=re.I) or name
        for cand in {name, base, name.lower(), base.lower(),
                     base.capitalize(), base.title()}:
            if len(cand) >= 3:
                push(f"/rest/{cand}")
                push(f"/api/{cand}")

    # se nada foi confirmado, usa as entidades mais comuns
    if len(out) < 20:
        from ..core.wordlist import load_list
        for ent in load_list("gx_entities.txt")[:120]:
            push(f"/rest/{ent.capitalize()}")
            push(f"/rest/{ent}")

    cap = int(getattr(ctx.opts, "max_candidates", 4000) or 4000)
    return out[:cap]


def _summarize_json(body: str) -> Dict[str, Any]:
    try:
        data = json.loads(body)
    except Exception:
        return {"empty": len(body.strip()) < 3, "records": 0,
                "fields": [], "parsed": False}
    fields: List[str] = []
    records = 0
    if isinstance(data, list):
        records = len(data)
        if data and isinstance(data[0], dict):
            fields = list(data[0].keys())
    elif isinstance(data, dict):
        # GeneXus costuma envelopar em {"Entidade":[...]} ou {"data":[...]}
        for k, v in data.items():
            if isinstance(v, list):
                records = max(records, len(v))
                if v and isinstance(v[0], dict):
                    fields = list(v[0].keys())
        if not fields:
            fields = list(data.keys())
            records = 1 if fields else 0
    empty = records == 0 and not fields
    return {"empty": empty, "records": records, "fields": fields, "parsed": True}


def _check_ui_vs_api(ctx: ScanContext, obj_name: str, rest_path: str) -> None:
    """Se a tela equivalente exige login, registra o descompasso explicitamente."""
    for obj in ctx.objects.values():
        base = re.sub(r"^(?:H|WW|W|PR|P|BC|A)", "", obj["name"], flags=re.I)
        if base.upper() != obj_name.upper():
            continue
        if obj.get("anon_access") in ("protected", "redirect"):
            ctx.note("ui_vs_api",
                     f"descompasso: a tela {obj['name']} exige autenticacao "
                     f"(status {obj.get('anon_status')}) mas {rest_path} responde sem token",
                     {"objeto": obj["name"], "rota_rest": rest_path})
            ctx.console.warn(f"descompasso UI/API: {obj['name']} protegido, "
                             f"{rest_path} aberto")
            return


def _test_write_methods(ctx: ScanContext, open_rest: List[Dict[str, Any]]) -> None:
    """
    Testa se o endpoint aberto aceita escrita. Dois cuidados deliberados:
      POST, PUT e PATCH vao com corpo invalido de proposito. O objetivo e
      separar "metodo rejeitado" de "metodo aceito, validando o dado", sem
      criar registro nenhum.
      DELETE vai so contra identificador que a leitura confirmou inexistente.
    """
    c = ctx.console
    targets = open_rest[: int(getattr(ctx.opts, "max_write_tests", 15) or 15)]
    c.step(f"Testando metodos de escrita em {len(targets)} rotas REST abertas (ativo)")

    # JSON deliberadamente malformado: a chave abre e nao fecha, entao o parser
    # rejeita antes de qualquer logica de negocio. Com JSON valido havia um
    # risco pequeno mas real de Business Component cujos campos sao todos
    # opcionais aceitar o POST e criar registro vazio. O sinal que interessa
    # continua o mesmo: 401 ou 403 quer dizer barrado na autenticacao, e 400 de
    # parse quer dizer que passou dela e chegou ao parser da requisicao.
    probe_body = '{"__gxhunter_probe": '
    for t in targets:
        path = t["path"]
        results: Dict[str, Dict[str, Any]] = {}

        # OPTIONS primeiro: pode declarar os metodos sem efeito colateral
        opt = ctx.http.request(path, method="OPTIONS", use_session=False,
                               tag="rest:options")
        allow = (opt.header("allow") or opt.header("access-control-allow-methods") or "")
        if allow:
            results["OPTIONS"] = {"status": opt.status, "allow": allow}
            c.detail(f"{path} OPTIONS -> Allow: {allow}")

        for method in ("POST", "PUT", "PATCH"):
            r = ctx.http.request(path, method=method, data=probe_body,
                                 headers={"Content-Type": "application/json"},
                                 use_session=False, tag=f"rest:{method.lower()}")
            if not r.ok:
                continue
            results[method] = {"status": r.status, "bytes": r.raw_len,
                               "ctype": r.ctype, "resp": r}
            c.detail(f"{path} {method} -> HTTP {r.status} ({r.raw_len}B)")

        # DELETE nao destrutivo: contra identificador COMPROVADAMENTE inexistente.
        _probe_delete(ctx, path, results)

        accepted = {m: v for m, v in results.items()
                    if m in ("POST", "PUT", "PATCH")
                    and isinstance(v.get("status"), int)
                    and v["status"] not in (401, 403, 404, 405, 501)}
        ctx.add_endpoint(path, methods={m: (v.get("status") or v.get("skipped"))
                                        for m, v in results.items()})

        dele = results.get("DELETE") or {}
        delete_reachable = dele.get("reachable") is True

        if accepted or delete_reachable:
            detail_txt = ", ".join(f"{m} -> HTTP {v['status']}" for m, v in accepted.items())
            if delete_reachable:
                detail_txt += ((", " if detail_txt else "") +
                               f"DELETE -> HTTP {dele.get('status')} "
                               f"(identificador inexistente)")
            # 400/422 = metodo permitido, dado rejeitado. 2xx = operacao aceita.
            twoxx = [m for m, v in accepted.items() if 200 <= v["status"] < 300]
            sev = "critical" if (twoxx or delete_reachable) else "high"
            conf = "confirmed" if (twoxx or delete_reachable) else "firm"
            c.finding(sev, f"Escrita aceita sem autenticacao: {path}", path)
            ctx.findings.add(
                "gx-bc-write-unauth", module=NAME, target=ctx.http.url(path),
                severity=sev, confidence=conf,
                summary=(f"A rota {path}, que ja responde leitura sem token, nao "
                         f"rejeitou metodos de escrita sem autenticacao: {detail_txt}. "
                         + ("Houve resposta 2xx, indicando operacao aceita."
                            if twoxx else
                            "As respostas (4xx de validacao, nao 401/403/405) indicam "
                            "que o metodo esta habilitado e a requisicao chegou a "
                            "camada de validacao de dados, nao a de autenticacao. "
                            "A gravacao efetiva deve ser confirmada com corpo valido "
                            "em ambiente autorizado.")
                         + (f" O metodo DELETE tambem e alcancavel sem autenticacao: "
                            f"testado contra o identificador inexistente "
                            f"{dele.get('probe_id')} (cuja leitura retorna "
                            f"{dele.get('get_status')}), respondeu HTTP "
                            f"{dele.get('status')} em vez de 401, 403 ou 405. Ou seja, "
                            f"chegou a logica de remocao e so nao achou o registro. "
                            f"Nenhum dado foi removido neste teste."
                            if delete_reachable else
                            " O DELETE respondeu com negacao explicita ou nao foi "
                            "conclusivo; ver dados tecnicos."
                            if dele else "")),
                detail={"rota": path,
                        "metodos": {m: v.get("status") for m, v in accepted.items()},
                        "delete": {k: v for k, v in dele.items() if k != "resp"} or None,
                        "allow_header": allow or None},
                evidence=[v["resp"].to_evidence(900) for v in accepted.values()
                          if "resp" in v][:3],
            )


def _probe_delete(ctx: ScanContext, path: str, results: Dict[str, Any]) -> None:
    """
    Verifica se DELETE e alcancavel sem autenticacao SEM remover nada.

    Por que nao enviar DELETE no recurso real: numa rota REST aberta, o
    POST/PUT respondendo 400 de validacao (e nao 401/403/405) ja demonstra que
    a requisicao passou da camada de autenticacao. Apagar um registro do cliente
    para "confirmar" nao acrescenta prova. Acrescenta um incidente.

    O que fazemos: escolhemos um identificador improvavel, CONFIRMAMOS por GET
    que ele nao existe, e so entao mandamos o DELETE nele. A distincao que
    interessa e entre:
      401/403/405/501 -> o metodo e barrado antes da logica  (correto)
      404/410/400/2xx -> o metodo chegou a logica de remocao (falha de autorizacao)
    Em ambos os casos nenhum registro real e tocado.
    """
    c = ctx.console
    base = path.rstrip("/")
    # se a rota ja aponta para um registro, sobe um nivel: nao mexemos nele
    m = re.search(r"^(.*)/(\d+)$", base)
    if m:
        base = m.group(1)

    probe_id = "999000111222"   # fora de qualquer faixa plausivel de chave
    target = f"{base}/{probe_id}"

    g = ctx.http.anon(target, tag="rest:delete-precheck")
    if not g.ok:
        results["DELETE"] = {"skipped": "pre-checagem falhou", "error": g.error}
        return
    # so prossegue se o registro comprovadamente NAO existe
    exists = g.status == 200 and g.raw_len > 20 and "json" in g.ctype
    if exists:
        results["DELETE"] = {
            "skipped": "nao testado: o identificador de sonda retornou conteudo "
                       "(pode existir)",
            "get_status": g.status, "probe_id": probe_id}
        c.detail(f"{target} GET -> {g.status} com conteudo; DELETE nao enviado")
        return

    d = ctx.http.request(target, method="DELETE", use_session=False,
                         tag="rest:delete-nonexistent")
    if not d.ok:
        results["DELETE"] = {"skipped": "sem resposta", "error": d.error}
        return

    blocked = d.status in (401, 403, 405, 501)
    results["DELETE"] = {
        "status": d.status, "bytes": d.raw_len, "probe_id": probe_id,
        "get_status": g.status, "url": target,
        "reachable": not blocked, "resp": d,
        "nota": ("metodo barrado antes da logica" if blocked else
                 "metodo alcancou a logica de remocao com identificador inexistente"),
    }
    c.detail(f"{target} DELETE (inexistente) -> HTTP {d.status} "
             f"{'barrado' if blocked else 'ALCANCAVEL'}")


def _probe_soap(ctx: ScanContext) -> None:
    c = ctx.console
    cands: List[str] = []
    seen: Set[str] = set()

    def push(p: str) -> None:
        if p not in seen:
            seen.add(p)
            cands.append(p)

    # produtos conhecidos
    for p in ("/GXFlow/gxflowws.asmx?wsdl", "/gxflow/gxflowws.asmx?WSDL",
              "/GXFlow/gxflowws.asmx?WSDL"):
        push(p)
    # objetos confirmados como servico
    pkg = ctx.fingerprint.get("java_package")
    for obj in list(ctx.objects.values()):
        if not obj.get("confirmed"):
            continue
        name = obj["name"]
        if ctx.gen == "dotnet":
            push(f"/{name}.asmx?WSDL")
            push(f"/a{name}.asmx?WSDL")
        if ctx.gen == "java" and pkg:
            push(f"/servlet/{pkg}.a{name.lower()}?wsdl")
            push(f"/servlet/{pkg}.{name.lower()}?wsdl")
    cands = cands[:120]
    if not cands:
        return
    c.step(f"Sondando {len(cands)} possiveis WSDL")

    def probe(p: str) -> Optional[Dict[str, Any]]:
        r = ctx.http.anon(p, tag="soap")
        if not r.ok or r.status != 200 or not RX_WSDL.search(r.body[:4000]):
            return None
        return {"path": p, "resp": r}

    for h in ctx.http.map(cands, probe, desc="WSDL", progress=c.progress):
        if not isinstance(h, dict):
            continue
        r: Resp = h["resp"]
        ops = sorted(set(RX_OPERATION.findall(r.body)))
        risky = [o for o in ops if re.search(
            r"delete|remov|excluir|update|insert|create|admin|password|senha|"
            r"approve|aprovar|reset|export|grant", o, re.I)]
        ctx.add_endpoint(h["path"], status=r.status, kind="soap", exists=True,
                         note=f"WSDL com {len(ops)} operacoes")
        c.finding("medium", f"WSDL acessivel: {len(ops)} operacoes", h["path"])
        ctx.findings.add(
            "gx-soap-wsdl", module=NAME, target=ctx.http.url(h["path"]),
            confidence="confirmed",
            severity="high" if risky else "medium",
            summary=(f"O WSDL em {h['path']} e servido sem autenticacao e declara "
                     f"{len(ops)} operacoes."
                     + (f" {len(risky)} tem nome de operacao sensivel: "
                        f"{', '.join(risky[:8])}." if risky else "")),
            detail={"operacoes": ops[:100], "operacoes_sensiveis": risky[:40]},
            evidence=[r.to_evidence(1400)],
        )

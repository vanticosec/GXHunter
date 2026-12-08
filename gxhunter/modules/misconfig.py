"""
GXHunter :: modules.misconfig
Misconfiguration: transporte, cookies, cabecalhos, CORS, metodos HTTP,
mensagens de erro e parametros nao cifrados.

Varios itens aqui tem correspondencia direta em propriedade do GeneXus, e o
relatorio aponta a propriedade (nao so o sintoma): Protocol specification
(#105/#137), SetCookie/SameSite (#116/#138), Javascript Debug Mode (#106),
Encrypt URL parameters (#100/#136).
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ScanContext
from ..core.http import Resp

NAME = "misconfig"
TITLE = "Misconfiguration, transporte e cabecalhos"
PHASE = 9
ACTIVE_ONLY = False

SECURITY_HEADERS: List[Tuple[str, str, str]] = [
    ("content-security-policy", "Content-Security-Policy",
     "mitiga XSS restringindo origens de script"),
    ("strict-transport-security", "Strict-Transport-Security",
     "forca HTTPS no navegador e impede downgrade"),
    ("x-content-type-options", "X-Content-Type-Options",
     "impede MIME sniffing (nosniff)"),
    ("x-frame-options", "X-Frame-Options",
     "impede clickjacking (ou frame-ancestors na CSP)"),
    ("referrer-policy", "Referrer-Policy",
     "evita vazar URL interna no cabecalho Referer"),
]

# Padroes de stack trace / erro detalhado do runtime GeneXus
RX_TRACES: List[Tuple[str, re.Pattern]] = [
    ("stack trace Java do runtime GeneXus",
     re.compile(r"(?:at\s+)?com\.genexus\.[\w.$]+\s*\(|java\.lang\.\w+Exception|"
                r"javax\.servlet\.ServletException|java\.sql\.SQLException", re.I)),
    ("stack trace .NET do runtime GeneXus",
     re.compile(r"GeneXus\.(?:Application|Http|Utils)\.[\w.]+|"
                r"System\.(?:Data|NullReference|Format|Web)\.[\w.]+Exception|"
                r"at\s+GeneXus\.", re.I)),
    ("pagina de erro detalhada ASP.NET",
     re.compile(r"Server Error in .{0,40}Application|"
                r"Erro de Servidor no Aplicativo|Description:\s*An unhandled exception|"
                r"\[(?:SqlException|NullReferenceException|FormatException)", re.I)),
    ("erro de banco de dados",
     re.compile(r"ORA-\d{5}|SQLSTATE\[|Microsoft OLE DB|ODBC Driver|"
                r"PostgreSQL.{0,20}ERROR|MySQL server version|"
                r"Unclosed quotation mark|Incorrect syntax near|"
                r"SQLServerException|psql:|DB2 SQL error", re.I)),
    ("caminho absoluto do servidor",
     re.compile(r"[A-Z]:\\(?:inetpub|wwwroot|Program Files|GeneXus)[\\\w.-]{3,}|"
                r"/(?:opt|usr|var|home)/[\w./-]{4,}/(?:webapps|tomcat|WEB-INF)", re.I)),
    ("consulta SQL na mensagem de erro",
     re.compile(r"SELECT\s+[\w*,.\s\[\]]{3,120}\s+FROM\s+\w", re.I)),
]

# Entradas invalidas para provocar erro de tipo/faixa
ERROR_PROBES = [
    ("abc", "texto onde se espera numero"),
    ("-1", "valor negativo"),
    ("999999999999", "valor fora de faixa"),
    ("'", "apostrofo (quebra de literal)"),
    ("%00", "byte nulo"),
]


def run(ctx: ScanContext) -> None:
    c = ctx.console
    c.step("Verificando transporte, cookies e cabecalhos de seguranca")

    base = ctx.http.get("/", tag="misconfig")
    pages = [base] if base.ok else []
    for path in list(ctx.endpoints)[:6]:
        r = ctx.http.get(path, tag="misconfig")
        if r.ok and r.status == 200:
            pages.append(r)

    _check_transport(ctx)
    _check_cookies(ctx, pages)
    _check_headers(ctx, pages)
    _check_cors(ctx)
    _check_methods(ctx)
    _check_url_param_encryption(ctx)
    _check_error_disclosure(ctx)
    ctx.event(NAME, "verificacoes de configuracao concluidas")


# --------------------------------------------------------------------------- #

def _check_transport(ctx: ScanContext) -> None:
    c = ctx.console
    host = ctx.http.host.split(":")[0]
    if ctx.http.scheme == "http":
        c.finding("high", "Alvo informado em HTTP", ctx.http.base_url)
        ctx.findings.add("gx-no-https-redirect", module=NAME, target=ctx.http.base_url,
                         confidence="confirmed",
                         summary=("O alvo foi testado em HTTP. Credenciais, cookie de "
                                  "sessao e GXState trafegam em claro."))
        return

    # a aplicacao tambem atende em HTTP sem redirecionar?
    http_url = f"http://{ctx.http.host}{ctx.http.root_path}/"
    r = ctx.http.request(http_url, tag="misconfig:http")
    if r.ok and r.status == 200 and r.raw_len > 200:
        c.finding("high", "Aplicacao responde em HTTP sem redirecionar", http_url)
        ctx.findings.add(
            "gx-no-https-redirect", module=NAME, target=http_url, confidence="confirmed",
            summary=(f"A aplicacao respondeu HTTP 200 com {r.raw_len} bytes em "
                     f"{http_url}, sem redirecionar para HTTPS. Corresponde a "
                     f"propriedade Protocol specification fora de 'Secure' "
                     f"(regras #105/#137 do Security Scanner)."),
            evidence=[r.to_evidence(700)])
    elif r.ok and r.is_redirect:
        loc = (r.location or "").lower()
        if loc.startswith("https://"):
            ctx.note("transport", f"HTTP redireciona corretamente para {r.location}")
        else:
            ctx.note("transport", f"HTTP redireciona para destino nao-HTTPS: {r.location}")


def _check_cookies(ctx: ScanContext, pages: List[Resp]) -> None:
    c = ctx.console
    cookies: Dict[str, Dict[str, Any]] = {}
    for r in pages:
        for raw in _split_set_cookie(r):
            name = raw.split("=", 1)[0].strip()
            if not name:
                continue
            low = raw.lower()
            cookies[name] = {
                "raw": raw[:300],
                "secure": "secure" in low,
                "httponly": "httponly" in low,
                "samesite": (re.search(r"samesite\s*=\s*(\w+)", low).group(1)
                             if re.search(r"samesite\s*=\s*(\w+)", low) else None),
                "from": r.path,
            }
    ctx.fingerprint["cookies"] = cookies
    if not cookies:
        c.detail("Nenhum cookie emitido nas paginas coletadas")
        return

    session_rx = re.compile(r"session|jsessionid|aspnet|gx|gam|auth|sid$", re.I)
    for name, info in cookies.items():
        if not session_rx.search(name):
            continue
        missing = []
        if not info["secure"]:
            missing.append("Secure")
        if not info["httponly"]:
            missing.append("HttpOnly")
        ss = (info["samesite"] or "").lower()
        if not ss:
            missing.append("SameSite")
        elif ss == "none":
            missing.append("SameSite=None (envio cross-site permitido)")
        if not missing:
            c.detail(f"cookie {name}: Secure+HttpOnly+SameSite={info['samesite']} OK")
            continue
        sev = "high" if ("Secure" in missing and "HttpOnly" in missing) else "medium"
        c.finding(sev, f"Cookie {name} sem {', '.join(missing)}", info["from"])
        ctx.findings.add(
            "gx-cookie-flags", module=NAME, target=ctx.http.url(info["from"]),
            param=name, severity=sev, confidence="confirmed",
            summary=(f"O cookie de sessao '{name}' e emitido sem: "
                     f"{', '.join(missing)}. Corresponde as regras #116 (SetCookie) e "
                     f"#138 (SameSite) do Security Scanner do GeneXus."),
            detail={"cookie": name, "ausentes": missing,
                    "set_cookie": info["raw"]},
            evidence=[{"tipo": "Set-Cookie", "valor": info["raw"],
                       "url": ctx.http.url(info["from"])}])


def _split_set_cookie(r: Resp) -> List[str]:
    raw = r.header("set-cookie")
    if not raw:
        return []
    # urllib junta varios Set-Cookie com ', '. Separa no inicio de cada cookie novo.
    parts = re.split(r",\s*(?=[A-Za-z0-9_\-]+=)", raw)
    return [p for p in parts if "=" in p]


def _check_headers(ctx: ScanContext, pages: List[Resp]) -> None:
    c = ctx.console
    if not pages:
        return
    r = pages[0]
    missing = [(h, label, why) for h, label, why in SECURITY_HEADERS if not r.header(h)]
    present = [label for h, label, _ in SECURITY_HEADERS if r.header(h)]
    ctx.fingerprint["security_headers"] = {
        "presentes": present,
        "ausentes": [label for _, label, _ in missing],
        "valores": {h: r.header(h) for h, _, _ in SECURITY_HEADERS if r.header(h)},
    }
    # X-Frame-Options pode ser suprido por frame-ancestors na CSP
    csp = r.header("content-security-policy")
    if csp and "frame-ancestors" in csp.lower():
        missing = [m for m in missing if m[0] != "x-frame-options"]
    if missing:
        sev = "medium" if len(missing) >= 4 else "low"
        c.finding(sev, f"{len(missing)} cabecalhos de seguranca ausentes", r.path)
        ctx.findings.add(
            "gx-security-headers", module=NAME, target=ctx.http.url(r.path),
            severity=sev, confidence="confirmed",
            summary=(f"A resposta de {r.path} nao define "
                     f"{len(missing)} cabecalhos de defesa em profundidade: "
                     + "; ".join(f"{label} ({why})" for _, label, why in missing)
                     + (f". Presentes: {', '.join(present)}." if present else ".")),
            detail={"ausentes": [label for _, label, _ in missing],
                    "presentes": present,
                    "valores": ctx.fingerprint["security_headers"]["valores"]},
            evidence=[{"tipo": "cabecalhos da resposta",
                       "valor": "\n".join(f"{k}: {v}" for k, v in
                                          sorted(r.headers.items()))[:1200],
                       "url": ctx.http.url(r.path)}])
    # cabecalhos que vazam versao
    leaky = {h: r.header(h) for h in ("server", "x-powered-by", "x-aspnet-version",
                                      "x-aspnetmvc-version", "x-generator")
             if r.header(h)}
    if leaky:
        ctx.note("headers", "cabecalhos que revelam tecnologia/versao", leaky)


def _check_cors(ctx: ScanContext) -> None:
    c = ctx.console
    evil = "https://gxhunter-origem-externa.example"
    paths = ["/"] + [p for p, e in list(ctx.endpoints.items())
                     if e.get("kind") == "rest"][:4]
    for path in paths:
        r = ctx.http.get(path, headers={"Origin": evil}, tag="cors")
        if not r.ok:
            continue
        acao = r.header("access-control-allow-origin")
        acac = r.header("access-control-allow-credentials")
        if not acao:
            continue
        reflected = evil in acao
        wildcard = acao.strip() == "*"
        creds = acac.strip().lower() == "true"
        if reflected and creds:
            sev, why = "high", ("reflete a origem do atacante E permite credenciais, "
                                "o que habilita leitura de resposta autenticada por "
                                "site externo")
        elif reflected:
            sev, why = "medium", "reflete a origem recebida sem allowlist"
        elif wildcard and creds:
            sev, why = "high", "usa curinga junto com Allow-Credentials"
        else:
            ctx.note("cors", f"{path}: Access-Control-Allow-Origin = {acao}")
            continue
        c.finding(sev, "CORS permissivo", path)
        ctx.findings.add(
            "gx-cors-permissive", module=NAME, target=ctx.http.url(path),
            severity=sev, confidence="confirmed",
            summary=(f"Com Origin: {evil}, a resposta de {path} {why}. "
                     f"Access-Control-Allow-Origin: {acao}"
                     + (f"; Access-Control-Allow-Credentials: {acac}" if acac else "")),
            detail={"allow_origin": acao, "allow_credentials": acac or None,
                    "origem_testada": evil},
            evidence=[r.to_evidence(500)])
        return


def _check_methods(ctx: ScanContext) -> None:
    """
    Verifica metodos HTTP perigosos sem enviar nenhum metodo de escrita.

    PUT e DELETE nao sao enviados. Provar que PUT esta habilitado exige gravar
    um arquivo no servidor, e provar DELETE exige apagar algo: as duas coisas
    sao efeito colateral no ambiente do cliente, nao evidencia. O que a
    ferramenta faz e ler o que o servidor declara em OPTIONS e enviar TRACE,
    que nao escreve. Quando PUT ou DELETE aparecem no Allow, o achado sai como
    indicio firme, com a instrucao de confirmar a mao dentro do escopo.
    """
    c = ctx.console
    probe_path = "/"
    opt = ctx.http.request(probe_path, method="OPTIONS", tag="methods")
    allow = opt.header("allow") or opt.header("public") or ""
    if allow:
        ctx.note("methods", f"OPTIONS / responde Allow: {allow}")

    declarados: List[str] = []
    for m in re.split(r"[,\s]+", allow.upper()):
        if m in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "PROPFIND", "MKCOL",
                 "COPY", "MOVE", "LOCK"):
            declarados.append(m)

    # TRACE nao escreve nada: pode ser enviado
    trace_ativo = False
    t = ctx.http.request(probe_path, method="TRACE", tag="methods:trace")
    if t.ok and t.status == 200 and re.search(r"TRACE\s+/", t.body[:400]):
        trace_ativo = True
        declarados.append("TRACE") if "TRACE" not in declarados else None

    if not declarados:
        return

    partes = []
    if trace_ativo:
        partes.append("TRACE responde refletindo a requisicao (confirmado)")
    outros = [m for m in declarados if m != "TRACE"]
    if outros:
        partes.append(f"{', '.join(sorted(set(outros)))} aparecem no cabecalho Allow "
                      f"(declarado pelo servidor, nao enviado por esta ferramenta)")

    sev = "medium" if trace_ativo or any(m in ("PUT", "DELETE") for m in outros) else "low"
    c.finding(sev, f"Metodos HTTP perigosos: {', '.join(sorted(set(declarados)))}",
              probe_path)
    ctx.findings.add(
        "gx-http-methods", module=NAME, target=ctx.http.url(probe_path),
        severity=sev, confidence="confirmed" if trace_ativo else "firm",
        summary=("O servidor nao restringe os metodos ao necessario. " +
                 ". ".join(partes) + ". "
                 "Para PUT e DELETE a confirmacao precisa ser manual, dentro do "
                 "escopo autorizado: o GXHunter nao grava nem remove arquivo no "
                 "alvo para fechar este achado."),
        detail={"allow_header": allow or None, "metodos_declarados": sorted(set(outros)),
                "trace_confirmado": trace_ativo},
        evidence=([t.to_evidence(600)] if trace_ativo else []) + [
            {"tipo": "resposta ao OPTIONS", "valor": "\n".join(
                f"{k}: {v}" for k, v in sorted(opt.headers.items()))[:800],
             "url": ctx.http.url(probe_path), "status": opt.status}])


def _check_url_param_encryption(ctx: ScanContext) -> None:
    """Parametro de id em claro na URL = Encrypt URL parameters desativado."""
    plain: List[Dict[str, Any]] = []
    for name, p in ctx.params.items():
        if p.get("kind") != "identifier":
            continue
        val = str(p.get("value_sample") or "")
        if val and re.fullmatch(r"\d{1,12}", val.strip()):
            plain.append({"parametro": name, "valor": val.strip(),
                          "onde": p.get("seen_in", [])[:3]})
    if len(plain) >= 2:
        ctx.console.finding("low", f"{len(plain)} identificadores em claro na URL",
                            ctx.http.base_url)
        ctx.findings.add(
            "gx-param-not-encrypted", module=NAME, target=ctx.http.base_url,
            confidence="firm",
            summary=(f"{len(plain)} parametros identificadores aparecem com valor "
                     f"numerico em claro (ex.: "
                     + ", ".join(f"{p['parametro']}={p['valor']}" for p in plain[:5])
                     + "), indicando Encrypt URL parameters = None no objeto ou no "
                       "Environment (regras #100/#136)."),
            detail={"parametros": plain[:30]})


def _check_error_disclosure(ctx: ScanContext) -> None:
    """Provoca erro de tipo/faixa e procura stack trace e dados internos."""
    c = ctx.console
    targets: List[Tuple[str, str]] = []
    # objetos confirmados com parametro identificador
    id_params = [n for n, p in ctx.params.items() if p.get("kind") == "identifier"]
    for obj in list(ctx.objects.values()):
        if not obj.get("confirmed") or not obj.get("urls"):
            continue
        url = obj["urls"][0]
        for pname in (id_params[:3] or ["Id"]):
            targets.append((url, pname))
        if len(targets) >= 24:
            break
    if not targets:
        targets = [("/", "Id")]

    c.step(f"Provocando erro de tipo/faixa em {len(targets)} pontos "
           f"({len(ERROR_PROBES)} payloads)")
    jobs = [(url, pname, val, desc)
            for url, pname in targets for val, desc in ERROR_PROBES]

    def probe(job: Tuple[str, str, str, str]) -> Optional[Dict[str, Any]]:
        url, pname, val, desc = job
        sep = "&" if "?" in url else "?"
        r = ctx.http.get(f"{url}{sep}{pname}={urllib.parse.quote(val)}",
                         tag="error-probe")
        if not r.ok:
            return None
        return {"url": url, "param": pname, "valor": val, "desc": desc, "resp": r}

    # Agrega por recurso: um unico achado por URL, listando todos os tipos de
    # vazamento observados e qual payload disparou cada um. Sem isso, cinco
    # payloads x cinco padroes gerariam vinte e cinco achados do mesmo problema.
    by_url: Dict[str, Dict[str, Any]] = {}
    for res in ctx.http.map(jobs, probe, desc="erros", progress=c.progress):
        if not isinstance(res, dict):
            continue
        r: Resp = res["resp"]
        body = r.body[:60000]
        for label, rx in RX_TRACES:
            m = rx.search(body)
            if not m:
                continue
            canon = res["url"].split("?")[0]
            slot = by_url.setdefault(canon, {"tipos": {}, "resp": r, "probes": []})
            if label not in slot["tipos"]:
                slot["tipos"][label] = {
                    "parametro": res["param"], "payload": res["valor"],
                    "descricao": res["desc"], "status": r.status,
                    "trecho": body[max(0, m.start() - 120):m.end() + 400][:1400],
                }
                slot["resp"] = r
            pr = f"{res['param']}={res['valor']}"
            if pr not in slot["probes"]:
                slot["probes"].append(pr)

    for canon, slot in by_url.items():
        r = slot["resp"]
        tipos = slot["tipos"]
        first = next(iter(tipos.values()))
        c.finding("medium", f"Erro detalhado exposto ({len(tipos)} tipos)", canon)
        ctx.findings.add(
            "gx-stacktrace", module=NAME, target=canon,
            param=first["parametro"], confidence="confirmed",
            severity="high" if len(tipos) >= 4 else "medium",
            summary=(f"Entrada invalida em {canon} produz pagina de erro detalhada "
                     f"com {len(tipos)} tipo(s) de vazamento: "
                     + "; ".join(tipos.keys())
                     + f". Disparado por: {', '.join(slot['probes'][:5])}. "
                     f"A mensagem chega ao usuario final em vez de ficar apenas no "
                     f"log do servidor."),
            detail={"tipos_de_vazamento": {k: {kk: vv for kk, vv in v.items()
                                               if kk != "trecho"}
                                           for k, v in tipos.items()},
                    "payloads_que_disparam": slot["probes"][:12],
                    "status": r.status},
            evidence=[{"tipo": f"erro: {k}", "valor": v["trecho"],
                       "url": canon, "status": v["status"]}
                      for k, v in list(tipos.items())[:4]])
        # segredo dentro da pagina de erro: uma vez por recurso
        from .framework import _scan_secrets
        _scan_secrets(ctx, r, f"mensagem de erro de {canon}", target=canon)

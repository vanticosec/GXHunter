"""
GXHunter :: modules.framework
Sonda os caminhos do framework GeneXus e os arquivos sensiveis do deploy.

Aqui mora o achado de maior impacto medio em aplicacao GeneXus: arquivo de
configuracao servido pelo servidor web (web.config, appsettings.json,
gxcfg.xml) com string de conexao em claro.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from ..core import jsparse
from ..core.context import ScanContext, dedupe_case_variants
from ..core.http import Resp
from ..core.wordlist import extract_java_package, extract_objects, load_pairs

NAME = "framework"
TITLE = "Caminhos do framework e arquivos de configuracao"
PHASE = 2
ACTIVE_ONLY = False

# Regex de segredo. (rotulo, padrao, severidade do achado)
SECRET_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("string de conexao SQL Server",
     re.compile(r"(?:Data\s*Source|Server|Initial\s*Catalog)\s*=\s*[^;'\"<>\n]{1,80};"
                r"[^'\"<>\n]{0,200}?(?:Password|Pwd)\s*=\s*([^;'\"<>\n]{1,80})", re.I), "critical"),
    ("string de conexao JDBC",
     re.compile(r"jdbc:[a-z0-9]+://[^\s'\"<>]{3,120}", re.I), "high"),
    ("usuario/senha de banco",
     re.compile(r"\b(?:user\s*id|uid|username|user)\s*=\s*[^;'\"<>\n]{1,60};"
                r"\s*(?:password|pwd)\s*=\s*([^;'\"<>\n]{1,80})", re.I), "critical"),
    ("senha em configuracao",
     re.compile(r"[\"']?(?:password|passwd|pwd|senha|clave)[\"']?\s*[:=]\s*[\"']"
                r"([^\"'\n]{4,80})[\"']", re.I), "critical"),
    ("chave de cifra GeneXus",
     re.compile(r"[\"']?(?:GX_?CRYPTO_?KEY|CryptoKey|SiteKey|gxcrypto|EncryptionKey)"
                r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_-]{8,80})", re.I), "critical"),
    ("chave de API/secret",
     re.compile(r"[\"']?(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?key)"
                r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{12,100})", re.I), "high"),
    ("token bearer/JWT",
     re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"), "high"),
    ("credencial AWS",
     re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "critical"),
    ("servidor SMTP com credencial",
     re.compile(r"(?:smtp|mail)[^\n]{0,60}(?:password|pwd)\s*[:=]\s*[\"']?([^\s\"'<>]{4,60})", re.I), "high"),
]

CONFIG_CTYPES = ("text/xml", "application/xml", "application/json", "text/plain",
                 "application/octet-stream", "text/x-config", "")

# Produtos GeneXus e o achado correspondente quando abertos
PRODUCT_RULES: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(r"/gxflow.*admin|gxflowadmin", re.I), "gx-gxflow-admin", "GXflow admin"),
    (re.compile(r"/gxflow.*\.asmx", re.I), "gx-soap-wsdl", "GXflow web service"),
    (re.compile(r"/gxportal/admin", re.I), "gx-gxportal-admin", "GXportal admin"),
    (re.compile(r"^/gxobject$|GXObjectUploadServices", re.I), "gx-upload-service",
     "servico de upload"),
    (re.compile(r"^/gxmulticall$|GXMultiCall", re.I), "gx-multicall-exposed", "GXMultiCall"),
]

RX_DIR_LISTING = re.compile(
    r"Index of /|<title>\s*Directory Listing|Directory listing for|"
    r"\[To Parent Directory\]|<h1>Index of", re.I)


def run(ctx: ScanContext) -> None:
    c = ctx.console

    # ------------------------------------------------- caminhos do framework
    paths = load_pairs("gx_framework_paths.txt")
    c.step(f"Sondando {len(paths)} caminhos de framework GeneXus")
    ctx.wordlist_stats["framework_paths"] = len(paths)

    def probe(item: Tuple[str, str]) -> Optional[Dict[str, Any]]:
        path, label = item
        r = ctx.http.get(path, tag="framework")
        if not r.ok:
            return None
        verdict, why = ctx.access_verdict(r)
        if verdict == "notfound":
            return None
        return {"path": path, "label": label, "resp": r, "verdict": verdict, "why": why}

    hits = [h for h in ctx.http.map(paths, probe, desc="framework",
                                    progress=c.progress)
            if isinstance(h, dict)]
    hits = dedupe_case_variants(hits, lambda h: h["path"],
                                lambda h: h["resp"].status,
                                lambda h: h["resp"].raw_len)
    c.ok(f"{len(hits)} caminhos de framework respondem (de {len(paths)})")

    for h in hits:
        r: Resp = h["resp"]
        ctx.add_endpoint(h["path"], status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="framework", exists=True, note=h["label"],
                         access=h["verdict"], location=r.location)
        _handle_framework_hit(ctx, h)

    # -------------------------------------------------- arquivos sensiveis
    files = load_pairs("gx_sensitive_files.txt")
    c.step(f"Sondando {len(files)} arquivos de configuracao e artefatos de deploy")
    ctx.wordlist_stats["sensitive_files"] = len(files)
    fhits = [h for h in ctx.http.map(files, probe, desc="arquivos",
                                     progress=c.progress)
             if isinstance(h, dict)]
    # /web.config e /Web.config sao o mesmo arquivo em servidor Windows
    fhits = dedupe_case_variants(fhits, lambda h: h["path"],
                                 lambda h: h["resp"].status,
                                 lambda h: h["resp"].raw_len)
    for h in fhits:
        r = h["resp"]
        ctx.add_endpoint(h["path"], status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="arquivo", exists=True, note=h["label"],
                         access=h["verdict"])
        _handle_file_hit(ctx, h)
    c.ok(f"{len(fhits)} arquivos/diretorios respondem (de {len(files)})")

    ctx.event(NAME, f"{len(hits)} caminhos de framework e {len(fhits)} arquivos respondem")


# --------------------------------------------------------------------------- #

def _handle_framework_hit(ctx: ScanContext, h: Dict[str, Any]) -> None:
    r: Resp = h["resp"]
    path, label, verdict = h["path"], h["label"], h["verdict"]
    c = ctx.console

    # pacote Java e nomes de objeto no corpo de artefatos do framework.
    # Em arquivo JS a leitura ignora comentario: um nome citado em comentario
    # vale menos, e e colhido separado pelo modulo assets com a procedencia
    # escrita no relatorio.
    if r.status == 200 and r.body:
        corpo = r.body
        if path.endswith(".js") or "javascript" in (r.ctype or ""):
            corpo = jsparse.strip_comments(r.body)
        if not ctx.fingerprint.get("java_package"):
            pkg = extract_java_package(corpo)
            if pkg:
                ctx.fingerprint["java_package"] = pkg
                c.ok(f"Pacote Java descoberto em {path}: {pkg}")
        for name in extract_objects(corpo)[:60]:
            ctx.add_object(name, source=f"{path} (artefato do framework)")

    # listagem de diretorio
    if r.status == 200 and RX_DIR_LISTING.search(r.body[:4000]):
        c.finding("medium", "Listagem de diretorio", path)
        ctx.findings.add("gx-dir-listing", module=NAME, target=ctx.http.url(path),
                         confidence="confirmed",
                         summary=f"O diretorio {path} ({label}) retorna indice de arquivos.",
                         evidence=[r.to_evidence(900)])

    # debug mode: JS do framework nao minificado / com diagnostico
    if path.endswith(".js") and r.status == 200 and r.body:
        if _looks_debug_js(r.body):
            c.finding("medium", "Javascript Debug Mode ativo", path)
            ctx.findings.add("gx-debug-mode", module=NAME, target=ctx.http.url(path),
                             summary=(f"O artefato {path} esta nao minificado e contem "
                                      "marcadores de diagnostico, indicando "
                                      "Javascript Debug Mode = Yes no Environment."),
                             evidence=[r.to_evidence(700)])

    # produtos GeneXus abertos (GXflow, GXportal, upload, multicall)
    if verdict in ("open", "error500", "other", "redirect"):
        for rx, key, prod in PRODUCT_RULES:
            if rx.search(path):
                if verdict == "open":
                    sev, conf = None, "confirmed"
                    summary = (f"{prod} em {path} responde HTTP {r.status} com conteudo "
                               f"para requisicao sem sessao valida.")
                else:
                    sev, conf = "medium", "tentative"
                    summary = (f"{prod} em {path} esta publicado e respondeu "
                               f"HTTP {r.status} ({h['why']}). Existencia confirmada; "
                               "o nivel de acesso precisa de validacao manual.")
                c.finding(sev or "high", f"{prod} exposto", path)
                ctx.findings.add(key, module=NAME, target=ctx.http.url(path),
                                 severity=sev, confidence=conf, summary=summary,
                                 evidence=[r.to_evidence(900)])
                break

    # WSDL
    if ("?wsdl" in path.lower() or path.lower().endswith(".asmx")) and r.status == 200:
        if re.search(r"<(?:wsdl:)?definitions|<soap:|WSDL", r.body[:4000], re.I):
            ops = sorted(set(re.findall(r'<(?:wsdl:)?operation\s+name="([^"]+)"', r.body)))
            c.finding("medium", f"WSDL acessivel ({len(ops)} operacoes)", path)
            ctx.findings.add("gx-soap-wsdl", module=NAME, target=ctx.http.url(path),
                             confidence="confirmed",
                             summary=(f"O contrato SOAP em {path} e servido sem "
                                      f"autenticacao e expoe {len(ops)} operacoes."),
                             detail={"operacoes": ops[:80]},
                             evidence=[r.to_evidence(1200)])

    # OpenAPI/Swagger
    if re.search(r"openapi|swagger", path, re.I) and r.status == 200:
        if re.search(r'"(?:openapi|swagger)"\s*:', r.body[:3000]) or "swagger-ui" in r.body.lower():
            eps = _openapi_endpoints(r.body)
            c.finding("low", f"Especificacao de API exposta ({len(eps)} rotas)", path)
            ctx.findings.add("gx-swagger-exposed", module=NAME, target=ctx.http.url(path),
                             confidence="confirmed",
                             summary=(f"A especificacao de API em {path} e publica e "
                                      f"descreve {len(eps)} rotas."),
                             detail={"rotas": eps[:80]},
                             evidence=[r.to_evidence(1200)])
            for ep in eps[:120]:
                ctx.add_endpoint(ep, kind="rest", note="declarado no OpenAPI")


def _handle_file_hit(ctx: ScanContext, h: Dict[str, Any]) -> None:
    r: Resp = h["resp"]
    path, label = h["path"], h["label"]
    c = ctx.console

    if r.status == 200 and RX_DIR_LISTING.search(r.body[:4000]):
        ctx.findings.add("gx-dir-listing", module=NAME, target=ctx.http.url(path),
                         confidence="confirmed",
                         summary=f"O diretorio {path} ({label}) retorna indice de arquivos.",
                         evidence=[r.to_evidence(900)])
        c.finding("medium", "Listagem de diretorio", path)
        return

    if r.status != 200 or not r.body.strip():
        return

    body = r.body
    looks_config = bool(
        re.search(r"<configuration|<web-app|<\?xml|^\s*\{|ConnectionString|"
                  r"connectionStrings|appSettings|jdbc:|<servlet|GX_", body[:3000], re.I | re.M)
    )
    is_html_page = "<html" in body[:600].lower()

    if looks_config and not is_html_page:
        c.finding("critical", f"Arquivo de configuracao servido: {path}", path)
        ctx.findings.add("gx-config-exposed", module=NAME, target=ctx.http.url(path),
                         confidence="confirmed",
                         summary=(f"O arquivo {path} ({label}) e servido pelo servidor web "
                                  f"com HTTP 200 e {r.raw_len} bytes de conteudo de "
                                  f"configuracao."),
                         detail={"arquivo": path, "tipo": r.ctype, "bytes": r.raw_len},
                         evidence=[r.to_evidence(1600)])
        # web.xml entrega o inventario de servlets
        if path.endswith("web.xml"):
            servlets = sorted(set(re.findall(r"<url-pattern>\s*([^<]+?)\s*</url-pattern>", body)))
            classes = sorted(set(re.findall(r"<servlet-class>\s*([^<]+?)\s*</servlet-class>", body)))
            ctx.note("web_xml", f"{len(servlets)} url-patterns e {len(classes)} servlets extraidos",
                     {"url_patterns": servlets[:120], "servlet_classes": classes[:120]})
            for sp in servlets:
                ctx.add_endpoint(sp.replace("/*", "/"), kind="servlet",
                                 note="declarado no web.xml exposto")
            c.ok(f"web.xml exposto: {len(servlets)} mapeamentos extraidos")

    # segredos no conteudo
    _scan_secrets(ctx, r, f"arquivo {path}")


def _scan_secrets(ctx: ScanContext, r: Resp, where: str,
                  target: Optional[str] = None) -> int:
    """
    Procura credenciais no corpo. Retorna quantidade de achados.

    `target` existe para a deduplicacao: quando o segredo aparece em pagina de
    erro, a URL carrega o payload na querystring e cada payload geraria um
    achado novo. O chamador passa a URL canonica (sem querystring) para que o
    mesmo segredo no mesmo recurso conte uma vez.
    """
    n = 0
    tgt = target or r.url.split("?")[0]
    body = r.body[:200000]
    for label, rx, sev in SECRET_PATTERNS:
        m = rx.search(body)
        if not m:
            continue
        snippet = body[max(0, m.start() - 60):m.end() + 60].replace("\n", " ")
        redacted = _redact(snippet)
        key = "gx-connstring-leak" if "conexao" in label or "banco" in label else "gx-config-exposed"
        ctx.console.finding("critical" if sev == "critical" else "high",
                            f"Segredo exposto ({label})", r.path)
        ctx.findings.add(
            key, module=NAME, target=tgt, severity=sev, confidence="confirmed",
            title=(f"Credencial exposta em {where}: {label}"
                   if key == "gx-connstring-leak" else None),
            summary=(f"Padrao de {label} encontrado em {where}. O valor foi mascarado "
                     "neste relatorio; o original esta acessivel na resposta HTTP."),
            detail={"padrao": label, "onde": where},
            evidence=[{"tipo": "trecho mascarado", "valor": redacted,
                       "url": r.url, "status": r.status}],
        )
        n += 1
    return n


def _redact(s: str) -> str:
    """Mascara valores de senha/chave no trecho de evidencia."""
    def rep(m):
        v = m.group(2)
        keep = 2 if len(v) > 6 else 0
        return f"{m.group(1)}{v[:keep]}{'*' * max(4, min(len(v) - keep, 12))}"
    s = re.sub(r"((?:password|pwd|senha|clave|secret|key|token)\s*[:=]\s*[\"']?)"
               r"([^\s;\"'<>,]{3,80})", rep, s, flags=re.I)
    return s[:400]


def _looks_debug_js(body: str) -> bool:
    """
    Heuristica de artefato JS nao minificado com diagnostico.

    O limiar de indentacao e PROPORCIONAL ao numero de linhas, nao absoluto:
    um gxcfg.js de 20 linhas nunca teria 20 linhas indentadas, e o teste
    absoluto deixava passar arquivos pequenos claramente em modo debug.
    """
    sample = body[:60000]
    if len(sample) < 200:
        return False
    lines = sample.count("\n") + 1
    avg = len(sample) / lines
    indented = len(re.findall(r"\n[ \t]{2,}\S", sample))
    debug_tokens = len(re.findall(r"console\.(?:log|debug|trace)|gx\.debug\s*=\s*true|"
                                  r"DEBUG_MODE|debugMode\s*[:=]\s*true|//\s*TODO|/\*\*",
                                  sample, re.I))
    not_minified = avg < 120 and (indented >= max(4, lines * 0.2))
    return not_minified and debug_tokens >= 2


def _openapi_endpoints(body: str) -> List[str]:
    try:
        spec = json.loads(body)
        paths = spec.get("paths")
        if isinstance(paths, dict):
            base = ""
            servers = spec.get("servers")
            if isinstance(servers, list) and servers and isinstance(servers[0], dict):
                u = str(servers[0].get("url", ""))
                if u.startswith("/"):
                    base = u.rstrip("/")
            return [base + p for p in paths.keys()]
    except Exception:
        pass
    return sorted(set(re.findall(r'"(/[A-Za-z0-9_/{}.\-]{2,80})"\s*:\s*\{\s*"(?:get|post|put|delete)',
                                 body, re.I)))

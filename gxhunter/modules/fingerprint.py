"""
GXHunter :: modules.fingerprint
Identifica a plataforma GeneXus, o gerador, a versao e o pacote da aplicacao.

Tudo que vem depois depende daqui: o gerador define o formato das URLs de
objeto (/servlet/pkg.obj vs /OBJ.aspx vs /rest/Obj), e o pacote Java e
obrigatorio para montar o caminho de servlet no fuzzing.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ScanContext
from ..core.http import Resp
from ..core.wordlist import extract_java_package, extract_objects

NAME = "fingerprint"
TITLE = "Fingerprint da plataforma GeneXus"
PHASE = 1
ACTIVE_ONLY = False

# --------------------------------------------------------------------------- #
# Marcadores. peso = quanto cada um contribui para a confianca (0..1)
# --------------------------------------------------------------------------- #
BODY_MARKERS: List[Tuple[str, str, float, str]] = [
    (r'name=["\']?GXState', "campo oculto GXState", 0.45,
     "estado serializado do web panel, campo que so o GeneXus usa"),
    (r'name=["\']?GXCmpContext', "campo oculto GXCmpContext", 0.35,
     "contexto de web component GeneXus"),
    (r"/gxres/gxgral\.js", "/gxres/gxgral.js", 0.40, "runtime JS do framework"),
    (r"/gxres/gxmsglist\.js", "/gxres/gxmsglist.js", 0.30, "lista de mensagens do runtime"),
    (r"/gxwebresources/", "/gxwebresources/", 0.30, "diretorio de recursos do framework"),
    (r"gxres/", "/gxres/", 0.25, "diretorio de recursos do framework"),
    (r"<!--\s*GeneXus", "comentario GeneXus no HTML", 0.40, "comentario do gerador"),
    (r"\bGeneXus\b", 'string "GeneXus" no corpo', 0.20, "mencao a plataforma"),
    (r'id=["\']?gxp\d+_', "ids gxpN_CAMPO", 0.35, "convencao de id de campo do GeneXus"),
    (r'name=["\']?GXM_gxp\d+_', "parametros GXM_gxpN_", 0.35,
     "atributo de tabela no form (alvo primario de injecao)"),
    (r'name=["\']?v[A-Z][A-Z0-9_]{2,}', "variaveis vNOME", 0.20,
     "convencao de variavel GeneXus (&Var)"),
    (r"\bgx\.(?:ajax|evt|fn|dom|core)\b", "namespace JS gx.*", 0.30, "runtime JS do GeneXus"),
    (r"gxgral|gxcore|gxcfg", "artefatos gx* no JS", 0.25, "artefatos do framework"),
    (r"com\.genexus\.", "pacote com.genexus.*", 0.45, "classes do runtime Java GeneXus"),
    (r"GeneXus\.(?:Application|Http|Utils)", "namespace GeneXus.* (.NET)", 0.45,
     "classes do runtime .NET GeneXus"),
    (r"gxTheme|GX_THEME|gxtheme", "tema GeneXus", 0.20, "tema do framework"),
    (r"gxfireevent|gxajaxEvt|GX_AJAX_KEY", "eventos AJAX do GeneXus", 0.35,
     "camada AJAX do framework"),
    (r"GAMExample|gamexample", "objetos de exemplo do GAM", 0.35,
     "telas de exemplo do GeneXus Access Manager"),
    (r"\bGXFlow|gxflow\b", "GXflow", 0.30, "motor de workflow GeneXus"),
]

HEADER_MARKERS: List[Tuple[str, str, str, float, str]] = [
    ("x-powered-by", r"genexus", "X-Powered-By: GeneXus", 0.50, "header do runtime"),
    ("server", r"^GX", "Server: GX*", 0.40, "header do servidor GeneXus"),
    ("x-gx", r".", "header X-GX*", 0.30, "header proprietario"),
    ("set-cookie", r"GX_SESSION|GXSESSION|gxsession", "cookie de sessao GX*", 0.35,
     "cookie do runtime GeneXus"),
    ("set-cookie", r"GAM_|GAMSession|gamsession", "cookie GAM*", 0.35,
     "cookie do GeneXus Access Manager"),
]

ENTRY_PATHS = ["/", "/default.aspx", "/index.html", "/Default.aspx", "/login.aspx",
               "/home.aspx", "/index.aspx", "/menu.aspx", "/servlet/"]

VERSION_PATHS = [
    ("/servlet/com.genexus.webpanels.gxver", "servlet gxver"),
    ("/gxver", "endpoint gxver"),
    ("/gxres/gxgral.js", "gxgral.js"),
    ("/gxres/gxcfg.js", "gxcfg.js"),
    ("/gx_valid_service", "GXValidService"),
]

RX_VERSION = [
    re.compile(r"GeneXus[^\n\r]{0,40}?((?:1[0-9]|9|8)\.\d+(?:\.\d+)*)", re.I),
    re.compile(r"\bgxver\w*\s*[=:]\s*[\"']?([\d][\d.]{2,})", re.I),
    re.compile(r"(?:Version|Versao|Build)[\s:=\"']{1,6}([\d][\d.]{3,})", re.I),
    re.compile(r"U(?:pgrade)?\s?(\d{1,2})\b.{0,20}GeneXus", re.I),
    re.compile(r"GeneXus\s+(?:Evolution\s+)?(\d{1,2}(?:\s*U\d{1,2})?)", re.I),
]


def run(ctx: ScanContext) -> None:
    c = ctx.console
    fp = ctx.fingerprint
    score = 0.0
    seen_markers: Dict[str, Dict[str, Any]] = {}

    c.step("Coletando paginas de entrada")
    results = ctx.http.map(ENTRY_PATHS,
                           lambda p: ctx.http.get(p, tag="fingerprint"),
                           desc="entrypoints", progress=c.progress)

    pages: List[Resp] = []
    for r in results:
        if isinstance(r, tuple) or r is None or not r.ok:
            continue
        nf, _ = ctx.baseline.looks_like_notfound(r)
        pages.append(r)
        ctx.add_endpoint(r.path, status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="entrypoint", exists=not nf,
                         location=r.location)

    # ----------------------------------------------------- headers do servidor
    for r in pages:
        for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version",
                  "x-generator", "via", "x-frame-options"):
            if r.header(h):
                fp["server"].setdefault(h, r.header(h))
        for name, rx, label, weight, why in HEADER_MARKERS:
            val = r.header(name)
            if val and re.search(rx, val, re.I):
                if label not in seen_markers:
                    seen_markers[label] = {"marker": label, "where": f"header {name}",
                                           "sample": val[:160], "why": why}
                    score += weight

    # --------------------------------------------------------- corpo das paginas
    blob = "\n".join(r.body for r in pages)
    for rx, label, weight, why in BODY_MARKERS:
        m = re.search(rx, blob, re.I)
        if m:
            start = max(0, m.start() - 40)
            if label not in seen_markers:
                seen_markers[label] = {
                    "marker": label, "where": "corpo HTML/JS",
                    "sample": blob[start:m.end() + 60].replace("\n", " ")[:200],
                    "why": why,
                }
                score += weight

    fp["markers"] = list(seen_markers.values())
    fp["confidence"] = round(min(score, 1.0), 2)
    fp["is_genexus"] = fp["confidence"] >= 0.35

    # ------------------------------------------------------------- gerador
    fp["generator"], gen_ev = _detect_generator(pages, blob)
    if gen_ev:
        fp.setdefault("generator_evidence", []).extend(gen_ev)

    # --------------------------------------------------------- pacote Java
    if fp["generator"] in ("java", "unknown"):
        pkg = extract_java_package(blob)
        if pkg:
            fp["java_package"] = pkg
            c.ok(f"Pacote Java da aplicacao: {pkg}")
            ctx.note("java_package", f"pacote detectado: {pkg}")

    # ------------------------------------------------------------- versao
    _detect_version(ctx)

    # ---------------------------------------------------------------- GAM
    _detect_gam(ctx, blob, pages)

    # -------------------------------------- semear objetos/params/forms
    objs = extract_objects(blob)
    for name in objs[:80]:
        ctx.add_object(name, source="html/js (passivo)")
    if objs:
        c.ok(f"{len(objs[:80])} nomes de objeto extraidos do HTML/JS")

    for r in pages:
        _harvest_forms(ctx, r)

    # ------------------------------------------------------------ achados
    if fp["is_genexus"]:
        gen_label = {"java": "Java (servlet)", "dotnet": "NET (.aspx)",
                     "dotnetcore": ".NET Core", "spa": "Angular/SPA (REST)",
                     "ruby": "Ruby"}.get(fp["generator"], fp["generator"])
        c.ok(f"GeneXus confirmado. Gerador {gen_label}, confianca {fp['confidence']:.2f}")
        top = ", ".join(m["marker"] for m in fp["markers"][:5])
        ctx.findings.add(
            "gx-platform-exposed", module=NAME, target=ctx.http.base_url,
            severity="info", confidence="confirmed",
            summary=(f"Plataforma GeneXus identificada com confianca {fp['confidence']:.2f} "
                     f"(gerador {gen_label}). Marcadores: {top}."),
            detail={"generator": fp["generator"], "confidence": fp["confidence"],
                    "markers": [m["marker"] for m in fp["markers"]],
                    "server_headers": fp["server"]},
            evidence=[{"tipo": "marcador", "valor": m["marker"], "onde": m["where"],
                       "amostra": m["sample"]} for m in fp["markers"][:8]],
        )
    else:
        c.warn(f"GeneXus NAO confirmado (confianca {fp['confidence']:.2f}). "
               "Os modulos seguintes rodam, mas com menos precisao.")
        ctx.event(NAME, "plataforma nao confirmada como GeneXus", "warn")

    ctx.event(NAME, f"gerador={fp['generator']} confianca={fp['confidence']} "
                    f"versao={fp.get('version') or 'n/d'}")


# --------------------------------------------------------------------------- #

def _detect_generator(pages: List[Resp], blob: str) -> Tuple[str, List[str]]:
    ev: List[str] = []
    scores = {"java": 0.0, "dotnet": 0.0, "dotnetcore": 0.0, "spa": 0.0, "ruby": 0.0}

    for r in pages:
        sc = r.header("set-cookie", "")
        if re.search(r"JSESSIONID", sc, re.I):
            scores["java"] += 2.0; ev.append("cookie JSESSIONID")
        if re.search(r"ASP\.NET_SessionId", sc, re.I):
            scores["dotnet"] += 2.0; ev.append("cookie ASP.NET_SessionId")
        if re.search(r"\.AspNetCore", sc, re.I):
            scores["dotnetcore"] += 2.0; ev.append("cookie .AspNetCore*")
        srv = (r.header("server") + " " + r.header("x-powered-by")).lower()
        if "iis" in srv or "asp.net" in srv:
            scores["dotnet"] += 1.0; ev.append(f"server/x-powered-by: {srv.strip()[:60]}")
        if "kestrel" in srv:
            scores["dotnetcore"] += 1.5; ev.append("server: Kestrel")
        if any(k in srv for k in ("tomcat", "jetty", "wildfly", "jboss", "weblogic",
                                  "websphere", "glassfish", "payara")):
            scores["java"] += 1.5; ev.append(f"servidor Java: {srv.strip()[:60]}")
        if r.header("x-aspnet-version"):
            scores["dotnet"] += 1.5; ev.append("header X-AspNet-Version")

    if re.search(r"/servlet/[a-z0-9_.]+", blob, re.I):
        scores["java"] += 2.5; ev.append("URLs /servlet/pacote.objeto")
    if re.search(r"com\.genexus\.", blob):
        scores["java"] += 1.5; ev.append("classes com.genexus.*")
    if re.search(r"\.aspx\b", blob, re.I):
        scores["dotnet"] += 2.0; ev.append("URLs *.aspx")
    if re.search(r"__VIEWSTATE|__EVENTVALIDATION", blob):
        scores["dotnet"] += 2.5; ev.append("campos __VIEWSTATE/__EVENTVALIDATION")
    if re.search(r"GeneXus\.(Application|Http)", blob):
        scores["dotnet"] += 1.5; ev.append("namespace GeneXus.* (.NET)")
    if re.search(r"/rest/[A-Za-z0-9_]+", blob) and not re.search(r"\.aspx", blob, re.I):
        scores["spa"] += 1.5; ev.append("chamadas /rest/* sem paginas .aspx")
    if re.search(r"<app-root|ng-version|main\.[0-9a-f]+\.js|runtime\.[0-9a-f]+\.js", blob, re.I):
        scores["spa"] += 2.0; ev.append("bundle Angular/SPA")
    if re.search(r"_rails|csrf-token|rails-ujs", blob, re.I):
        scores["ruby"] += 2.0; ev.append("marcadores Rails")

    best = max(scores, key=lambda k: scores[k])
    if scores[best] < 1.0:
        return "unknown", ev
    return best, ev


def _detect_version(ctx: ScanContext) -> None:
    c, fp = ctx.console, ctx.fingerprint
    for path, label in VERSION_PATHS:
        r = ctx.http.get(path, tag="version")
        if not r.ok or r.status != 200 or not r.body:
            continue
        nf, _ = ctx.baseline.looks_like_notfound(r)
        if nf:
            continue
        ctx.add_endpoint(path, status=r.status, kind="version-probe", exists=True,
                         note=label, length=r.raw_len)
        for rx in RX_VERSION:
            m = rx.search(r.body[:20000])
            if m:
                ver = m.group(1).strip()
                fp["version"] = ver
                fp["version_source"] = f"{path} ({label})"
                c.ok(f"Versao do runtime: {ver} (via {label})")
                ctx.findings.add(
                    "gx-version-disclosure", module=NAME, target=ctx.http.url(path),
                    confidence="confirmed",
                    summary=(f"O endpoint {path} ({label}) expoe a versao do runtime "
                             f"GeneXus: {ver}. Permite consultar vulnerabilidades "
                             f"conhecidas das dependencias embarcadas sem tocar na aplicacao."),
                    detail={"versao": ver, "fonte": label, "path": path},
                    evidence=[r.to_evidence(600)],
                    references=[
                        "https://nvd.nist.gov/vuln/search",
                        "https://github.com/advisories?query=genexus",
                    ],
                )
                return
        # endpoint existe mas sem versao legivel
        if "gxver" in path:
            c.detail(f"{path} respondeu {r.status} sem versao legivel")


def _detect_gam(ctx: ScanContext, blob: str, pages: List[Resp]) -> None:
    gam = ctx.fingerprint["gam"]
    hints = []
    if re.search(r"GAMExample|gamexample|GAM_|GAMSession|gam/oauth|oauth/gam", blob, re.I):
        hints.append("referencias a GAM no HTML/JS")
    for r in pages:
        if re.search(r"GAM", r.header("set-cookie", ""), re.I):
            hints.append("cookie com prefixo GAM")
    # sonda os endpoints OAuth do GAM (apenas existencia)
    for p in ("/oauth/gam/access_token", "/oauth/access_token", "/gam/"):
        r = ctx.http.get(p, tag="gam-detect")
        if r.ok and r.status not in (0, 404):
            nf, _ = ctx.baseline.looks_like_notfound(r)
            if not nf:
                hints.append(f"{p} responde HTTP {r.status}")
                ctx.add_endpoint(p, status=r.status, kind="gam", exists=True)
    if hints:
        gam["detected"] = True
        gam["evidence"] = hints
        ctx.console.ok("GAM (GeneXus Access Manager) detectado: " + hints[0])
        ctx.fingerprint["technologies"].append("GeneXus Access Manager (GAM)")


RX_FORM = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
RX_FORM_ACTION = re.compile(r'action\s*=\s*["\']([^"\']*)["\']', re.I)
RX_FORM_METHOD = re.compile(r'method\s*=\s*["\']?(\w+)', re.I)
RX_INPUT = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.I)
RX_ATTR = re.compile(r'(\w[\w-]*)\s*=\s*["\']([^"\']*)["\']')


def _harvest_forms(ctx: ScanContext, r: Resp) -> None:
    """Extrai formularios, campos e GXState das paginas coletadas."""
    for fm in RX_FORM.finditer(r.body or ""):
        inner = fm.group(1)
        whole = fm.group(0)
        action = (RX_FORM_ACTION.search(whole) or [None, ""])[1] if RX_FORM_ACTION.search(whole) else ""
        method = (RX_FORM_METHOD.search(whole).group(1).upper()
                  if RX_FORM_METHOD.search(whole) else "GET")
        fields: List[Dict[str, str]] = []
        for inp in RX_INPUT.finditer(inner):
            attrs = dict(RX_ATTR.findall(inp.group(1)))
            nm = attrs.get("name") or attrs.get("id")
            if not nm:
                continue
            fields.append({"name": nm, "type": attrs.get("type", "text"),
                           "value": attrs.get("value", "")[:400]})
            ctx.add_param(nm, where=r.path, value_sample=attrs.get("value", "")[:80])
        if not fields:
            continue
        has_csrf = any(re.search(r"csrf|token|antiforgery|__requestverification",
                                 f["name"], re.I) for f in fields)
        has_pwd = any(f["type"].lower() == "password" for f in fields)
        ctx.forms.append({
            "page": r.path, "action": action or r.path, "method": method,
            "fields": fields, "field_count": len(fields),
            "has_csrf_token": has_csrf, "has_password": has_pwd,
        })
        # GXState
        for f in fields:
            if f["name"].lower() == "gxstate" and f["value"]:
                ctx.gxstates.append({"page": r.path, "raw": f["value"],
                                     "form_action": action or r.path})

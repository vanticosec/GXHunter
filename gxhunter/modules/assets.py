"""
GXHunter :: modules.assets
Analise dos artefatos que a aplicacao entrega ao navegador, e dos arquivos
publicos de descoberta.

Este modulo roda antes do fuzzing de proposito. O que ele acha aqui vira
candidato de objeto na etapa seguinte, e nome vindo do proprio alvo vale muito
mais que nome gerado por convencao.

Tres fontes:

  JavaScript. O runtime GeneXus monta a chamada do objeto no cliente, entao o
  nome do objeto fica escrito no arquivo JS mesmo quando a tela nao tem link em
  nenhum menu. A leitura usa o extrator de literais em core.jsparse, que pula
  comentario e entende template string, em vez de regex no texto bruto.

  Source map. Quando o .map esta publicado, a lista em "sources" entrega a
  estrutura interna do projeto e nomes que nao aparecem em lugar nenhum.

  Arquivos de descoberta. robots.txt costuma ser o atalho mais barato do teste:
  quem escreveu as entradas Disallow estava tentando esconder area
  administrativa do buscador, e acabou publicando a lista de onde olhar.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

from ..core import jsparse
from ..core.context import ScanContext, classify_param
from ..core.http import Resp
from ..core.wordlist import extract_java_package, extract_objects

NAME = "assets"
TITLE = "Artefatos do cliente e arquivos de descoberta"
PHASE = 3
ACTIVE_ONLY = False

# (caminho, rotulo, extrai_caminhos)
DISCOVERY = [
    ("/robots.txt", "robots.txt", True),
    ("/sitemap.xml", "sitemap.xml", True),
    ("/sitemap_index.xml", "indice de sitemap", True),
    ("/crossdomain.xml", "crossdomain.xml (politica Flash)", False),
    ("/clientaccesspolicy.xml", "clientaccesspolicy.xml (politica Silverlight)", False),
    ("/.well-known/security.txt", "security.txt", False),
    ("/security.txt", "security.txt na raiz", False),
    ("/humans.txt", "humans.txt", False),
    ("/browserconfig.xml", "browserconfig.xml", False),
    ("/manifest.json", "manifest da aplicacao web", True),
    ("/asset-manifest.json", "manifest de build", True),
    ("/version.txt", "version.txt", False),
    ("/build.txt", "build.txt", False),
    ("/changelog.txt", "changelog.txt", False),
    ("/readme.txt", "readme.txt", False),
    ("/install.txt", "install.txt", False),
    ("/notes.txt", "notes.txt", False),
    ("/senhas.txt", "senhas.txt", False),
    ("/usuarios.txt", "usuarios.txt", False),
    ("/backup.txt", "backup.txt", False),
    ("/teste.txt", "teste.txt", False),
    ("/test.txt", "test.txt", False),
    ("/info.txt", "info.txt", False),
    ("/config.txt", "config.txt", False),
    ("/conexao.txt", "conexao.txt", False),
]

RX_ASSET_SRC = re.compile(
    r"""<(?:script|link)\b[^>]*?(?:src|href)\s*=\s*["']([^"']+?\.(?:js|css|json|map))["']""",
    re.I)
RX_ROBOTS_PATH = re.compile(r"^\s*(?:dis)?allow\s*:\s*(\S+)", re.I | re.M)
RX_XML_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
RX_ANY_PATH = re.compile(r'["\'](/[A-Za-z0-9_\-./]{2,100})["\']')

# Artefatos do framework que valem leitura mesmo sem referencia no HTML
EXTRA_ASSETS = [
    "/gxres/gxgral.js", "/gxres/gxcfg.js", "/gxres/gxcore.js",
    "/gxres/gxajax.js", "/gxres/gxtheme.js", "/gxres/gxmsglist.js",
    "/gxwebresources/gxgral.js", "/main.js", "/app.js", "/bundle.js",
    "/runtime.js", "/polyfills.js", "/env.js", "/config.js",
    "/assets/config.json", "/assets/env.json",
]

MAX_ASSETS = 60
MAX_BYTES = 3 * 1024 * 1024


def run(ctx: ScanContext) -> None:
    c = ctx.console
    _discovery_files(ctx)
    _javascript(ctx)


# --------------------------------------------------------------------------- #
# Arquivos publicos de descoberta
# --------------------------------------------------------------------------- #

def _discovery_files(ctx: ScanContext) -> None:
    c = ctx.console
    c.step(f"Lendo {len(DISCOVERY)} arquivos publicos de descoberta")

    def probe(item: Tuple[str, str, bool]) -> Optional[Dict[str, Any]]:
        path, label, extrai = item
        r = ctx.http.get(path, tag="assets:discovery")
        if not r.ok:
            return None
        verdict, _ = ctx.access_verdict(r)
        if verdict == "notfound" or r.status != 200 or not r.body.strip():
            return None
        return {"path": path, "label": label, "extrai": extrai, "resp": r}

    hits = [h for h in ctx.http.map(DISCOVERY, probe, desc="descoberta",
                                    progress=c.progress) if isinstance(h, dict)]
    if not hits:
        c.detail("nenhum arquivo de descoberta respondeu")
        return
    c.ok(f"{len(hits)} arquivos de descoberta respondem")

    for h in hits:
        r: Resp = h["resp"]
        path, label = h["path"], h["label"]
        ctx.add_endpoint(path, status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="descoberta", exists=True, note=label)

        paths = _paths_from_discovery(path, r.body)
        novos = _feed_paths(ctx, paths, origem=f"{path} ({label})")

        # robots.txt com Disallow apontando area administrativa
        if path.endswith("robots.txt"):
            disallow = [p for p in RX_ROBOTS_PATH.findall(r.body)
                        if p not in ("/", "*")]
            sensiveis = [p for p in disallow if re.search(
                r"adm|config|param|user|usuario|role|perfil|audit|log|backup|"
                r"relat|report|export|dump|interno|privado|restrito|gam|gxflow|"
                r"test|debug|dev|temp", p, re.I)]
            if disallow:
                sev = "low" if not sensiveis else "medium"
                c.finding(sev, f"robots.txt lista {len(disallow)} caminhos", path)
                ctx.findings.add(
                    "gx-discovery-file", module=NAME, target=ctx.http.url(path),
                    severity=sev, confidence="confirmed",
                    summary=(f"O robots.txt declara {len(disallow)} entradas de "
                             f"caminho. "
                             + (f"{len(sensiveis)} delas apontam area de aparencia "
                                f"administrativa ou restrita: "
                                f"{', '.join(sensiveis[:8])}. Cada uma virou "
                                f"candidato no teste de controle de acesso."
                                if sensiveis else
                                f"Nenhuma tem nome de aparencia sensivel. "
                                f"Caminhos: {', '.join(disallow[:8])}.")),
                    detail={"disallow": disallow[:60],
                            "de_aparencia_sensivel": sensiveis[:30]},
                    evidence=[r.to_evidence(900)])

        # crossdomain.xml permissivo
        if "crossdomain" in path or "clientaccesspolicy" in path:
            if re.search(r'domain\s*=\s*["\']\*["\']', r.body, re.I):
                c.finding("medium", "politica de dominio permissiva", path)
                ctx.findings.add(
                    "gx-cors-permissive", module=NAME, target=ctx.http.url(path),
                    severity="medium", confidence="confirmed",
                    summary=(f"O arquivo {path} libera acesso de qualquer dominio "
                             f'(domain="*"). Cliente legado que respeite essa '
                             f"politica pode ler resposta autenticada a partir de "
                             f"site de terceiro."),
                    evidence=[r.to_evidence(700)])

        # arquivo .txt solto com conteudo de configuracao ou credencial
        if path.endswith(".txt") and "robots" not in path and "humans" not in path:
            from .framework import _scan_secrets
            achou = _scan_secrets(ctx, r, f"arquivo {path}")
            if not achou and r.raw_len > 20:
                c.detail(f"{path} responde {r.raw_len}B; revisar a mao")
                ctx.note("arquivo_txt",
                         f"{path} ({label}) responde HTTP 200 com {r.raw_len} bytes",
                         {"amostra": r.body[:300]})

        if novos:
            c.detail(f"{path}: {novos} caminhos novos para o fuzzing")

    _internal_hosts(ctx, hits)


def _paths_from_discovery(path: str, body: str) -> List[str]:
    out: Set[str] = set()
    if path.endswith("robots.txt"):
        for p in RX_ROBOTS_PATH.findall(body):
            if p and p not in ("*",):
                out.add(p.split("*")[0].split("?")[0])
    elif path.endswith(".xml"):
        for u in RX_XML_LOC.findall(body):
            try:
                out.add(urllib.parse.urlsplit(u).path or "/")
            except Exception:
                pass
    elif path.endswith(".json"):
        for p in RX_ANY_PATH.findall(body):
            out.add(p)
    return [p for p in out if p and p != "/" and len(p) < 140]


def _feed_paths(ctx: ScanContext, paths: List[str], origem: str) -> int:
    """Transforma caminho descoberto em candidato de objeto e endpoint."""
    novos = 0
    for p in paths:
        if not p.startswith("/"):
            p = "/" + p
        ctx.add_endpoint(p, kind="descoberto", note=f"citado em {origem}")
        nome = _object_from_path(p)
        if nome and nome.upper() not in ctx.objects:
            ctx.add_object(nome, source=f"citado em {origem}")
            novos += 1
    return novos


def _object_from_path(path: str) -> Optional[str]:
    """Extrai nome de objeto GeneXus de um caminho."""
    p = path.split("?")[0].rstrip("/")
    m = re.search(r"/servlet/(?:[\w.]+\.)?([A-Za-z_]\w{2,39})$", p)
    if m:
        return m.group(1)
    m = re.search(r"/([A-Za-z_]\w{2,39})\.(?:aspx|asmx|svc|jsp|ashx)$", p, re.I)
    if m:
        return m.group(1)
    m = re.search(r"/rest/([A-Za-z_]\w{2,39})$", p)
    if m:
        return m.group(1)
    m = re.fullmatch(r"/([A-Za-z_]\w{2,39})", p)
    if m:
        return m.group(1)
    return None


# --------------------------------------------------------------------------- #
# JavaScript e source map
# --------------------------------------------------------------------------- #

def _javascript(ctx: ScanContext) -> None:
    c = ctx.console
    urls = _asset_urls(ctx)
    if not urls:
        c.detail("nenhum artefato JS localizado")
        return
    c.step(f"Analisando {len(urls)} artefatos do cliente (JS, CSS, JSON)")

    def fetch(u: str) -> Optional[Dict[str, Any]]:
        r = ctx.http.get(u, tag="assets:js")
        if not r.ok or r.status != 200 or not r.body:
            return None
        verdict, _ = ctx.access_verdict(r)
        if verdict == "notfound":
            return None
        return {"url": u, "resp": r}

    got = [g for g in ctx.http.map(urls, fetch, desc="artefatos",
                                   progress=c.progress) if isinstance(g, dict)]
    c.ok(f"{len(got)} artefatos lidos")

    total_rotas: Set[str] = set()
    total_objs: Dict[str, str] = {}
    mapas: List[Tuple[str, str]] = []
    bytes_lidos = 0

    for g in got:
        r: Resp = g["resp"]
        code = r.body
        bytes_lidos += r.raw_len
        ctx.add_endpoint(r.path, status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="artefato", exists=True, note="artefato do cliente")

        if r.path.endswith(".css"):
            continue

        lits = jsparse.strings(code)
        cls = jsparse.classify(lits)
        rotas = set(cls["routes"]) | set(cls["paths"])
        rotas |= {p for p in jsparse.joined_paths(code)}
        total_rotas |= rotas

        # nomes de objeto: chamada do runtime, mais o extrator geral
        for nm in jsparse.gx_object_names(code):
            total_objs.setdefault(nm, f"chamada do runtime em {r.path}")
        for nm in extract_objects(" ".join(lits))[:60]:
            total_objs.setdefault(nm, f"literal em {r.path}")
        for rota in rotas:
            nm = _object_from_path(rota)
            if nm:
                total_objs.setdefault(nm, f"rota em {r.path}")

        # pacote Java, se ainda nao sabemos
        if not ctx.fingerprint.get("java_package"):
            pkg = extract_java_package(" ".join(lits) + " " + code[:40000])
            if pkg:
                ctx.fingerprint["java_package"] = pkg
                c.ok(f"pacote Java descoberto em {r.path}: {pkg}")

        # parametros citados no cliente
        for lit in lits:
            if re.fullmatch(r"(?:GXM_gxp\d+_|gxp\d+_|v)[A-Za-z0-9_]{2,40}", lit):
                ctx.add_param(lit, where=f"artefato {r.path}")

        # credencial embutida
        for label, masked, snippet in jsparse.secrets(code):
            c.finding("high", f"credencial no JavaScript ({label})", r.path)
            ctx.findings.add(
                "gx-secret-in-js", module=NAME, target=r.url,
                confidence="confirmed",
                summary=(f"O artefato {r.path} contem {label} embutido no codigo "
                         f"entregue ao navegador. O valor esta mascarado neste "
                         f"relatorio; o original esta no arquivo, legivel por "
                         f"qualquer visitante."),
                detail={"tipo": label, "valor_mascarado": masked,
                        "artefato": r.path},
                evidence=[{"tipo": "trecho mascarado", "valor": snippet,
                           "url": r.url}])

        # nome citado apenas em comentario: entra como candidato, mas com a
        # procedencia escrita. Pode ser objeto real que saiu do menu, e custa
        # tres requisicoes testar; o que nao pode e aparecer no relatorio sem
        # dizer de onde veio.
        so_comentario = _comment_only_names(code, lits)
        for nm in so_comentario:
            if nm.upper() not in ctx.objects:
                ctx.add_object(nm, source=f"citado em comentario de {r.path}")

        # source map
        sm = jsparse.sourcemap_url(code)
        if sm and not sm.startswith("data:"):
            mapas.append((r.path, sm))

    if total_rotas:
        c.ok(f"{len(total_rotas)} rotas extraidas dos artefatos")
        amostra = sorted(r for r in total_rotas if len(r) > 3)[:40]
        ctx.findings.add(
            "gx-route-disclosure-js", module=NAME, target=ctx.http.base_url,
            confidence="confirmed",
            summary=(f"Os artefatos entregues ao navegador citam {len(total_rotas)} "
                     f"rotas e {len(total_objs)} nomes de objeto. No GeneXus isso "
                     f"acontece porque o runtime monta a chamada do objeto no "
                     f"cliente, entao o nome fica no JS mesmo quando a tela nao tem "
                     f"link no menu. Esses nomes entraram no teste de controle de "
                     f"acesso."),
            detail={"rotas": amostra,
                    "objetos": sorted(total_objs)[:80],
                    "artefatos_lidos": len(got),
                    "bytes_lidos": bytes_lidos},
        )

    novos = 0
    for nm, origem in total_objs.items():
        if nm.upper() not in ctx.objects:
            novos += 1
        ctx.add_object(nm, source=origem)
    for rota in total_rotas:
        if rota.startswith("/") and "{" not in rota:
            ctx.add_endpoint(rota, kind="rota-js", note="citada em artefato do cliente")
    if novos:
        c.ok(f"{novos} nomes de objeto novos vindos dos artefatos")

    _source_maps(ctx, mapas)
    ctx.event(NAME, f"{len(got)} artefatos, {len(total_rotas)} rotas, "
                    f"{len(total_objs)} objetos")


def _comment_only_names(code: str, literals: List[str]) -> List[str]:
    """Nomes de objeto que aparecem em comentario e em nenhum literal."""
    sem_comentario = jsparse.strip_comments(code)
    apenas_comentario = []
    no_codigo = set(n.upper() for n in extract_objects(sem_comentario))
    no_codigo |= set(n.upper() for n in extract_objects(" ".join(literals)))
    for nm in extract_objects(code)[:80]:
        if nm.upper() not in no_codigo:
            apenas_comentario.append(nm)
    return apenas_comentario[:30]


def _asset_urls(ctx: ScanContext) -> List[str]:
    """Junta os artefatos citados nas paginas ja coletadas com os do framework."""
    urls: List[str] = []
    seen: Set[str] = set()

    def push(u: str) -> None:
        if not u:
            return
        u = u.strip().split("#")[0]
        if u.startswith("//"):
            u = ctx.http.scheme + ":" + u
        if u.startswith("http") and not ctx.http.in_scope(u):
            return
        if not u.startswith("http") and not u.startswith("/"):
            u = "/" + u
        key = u.lower()
        if key not in seen and len(u) < 300:
            seen.add(key)
            urls.append(u)

    for r in ctx.http.log:
        if not r.ok or not r.body or "html" not in r.ctype:
            continue
        for m in RX_ASSET_SRC.finditer(r.body):
            push(m.group(1))
    for e in EXTRA_ASSETS:
        push(e)

    return urls[:MAX_ASSETS]


def _source_maps(ctx: ScanContext, mapas: List[Tuple[str, str]]) -> None:
    if not mapas:
        return
    c = ctx.console
    c.step(f"Verificando {len(mapas)} source maps referenciados")

    def fetch(item: Tuple[str, str]) -> Optional[Dict[str, Any]]:
        origem, sm = item
        url = sm if sm.startswith("/") or sm.startswith("http") else \
            urllib.parse.urljoin(origem if origem.endswith("/")
                                 else origem.rsplit("/", 1)[0] + "/", sm)
        r = ctx.http.get(url, tag="assets:sourcemap")
        if not r.ok or r.status != 200 or not r.body.strip().startswith("{"):
            return None
        return {"origem": origem, "url": url, "resp": r}

    for h in ctx.http.map(mapas, fetch, desc="source maps"):
        if not isinstance(h, dict):
            continue
        r: Resp = h["resp"]
        try:
            data = json.loads(r.body)
        except Exception:
            continue
        sources = [s for s in (data.get("sources") or []) if isinstance(s, str)]
        tem_conteudo = bool(data.get("sourcesContent"))
        ctx.add_endpoint(r.path, status=r.status, length=r.raw_len, kind="sourcemap",
                         exists=True, note=f"source map de {h['origem']}")

        nomes: Set[str] = set()
        for s in sources:
            base = s.split("/")[-1].split("?")[0]
            base = re.sub(r"\.(?:js|ts|jsx|tsx|vue|map)$", "", base, flags=re.I)
            if re.fullmatch(r"[A-Za-z_]\w{2,39}", base):
                nomes.add(base)
        for nm in nomes:
            ctx.add_object(nm, source=f"source map {r.path}")

        c.finding("medium", f"source map publicado ({len(sources)} arquivos)", r.path)
        ctx.findings.add(
            "gx-sourcemap-exposed", module=NAME, target=r.url,
            confidence="confirmed",
            severity="high" if tem_conteudo else "medium",
            summary=(f"O source map {r.path}, referenciado por {h['origem']}, esta "
                     f"acessivel e lista {len(sources)} arquivos de origem."
                     + (" O campo sourcesContent esta preenchido, ou seja, o codigo "
                        "fonte completo antes da minificacao vem junto."
                        if tem_conteudo else "")
                     + (f" {len(nomes)} nomes de arquivo viraram candidato de objeto."
                        if nomes else "")),
            detail={"arquivos_de_origem": sources[:80],
                    "tem_codigo_fonte": tem_conteudo,
                    "nomes_aproveitados": sorted(nomes)[:60],
                    "referenciado_por": h["origem"]},
            evidence=[{"tipo": "lista de origens", "valor": "\n".join(sources[:40]),
                       "url": r.url}])


def _internal_hosts(ctx: ScanContext, hits: List[Dict[str, Any]]) -> None:
    achados: Dict[str, str] = {}
    for h in hits:
        r: Resp = h["resp"]
        for m in jsparse.RX_INTERNAL_HOST.finditer(r.body[:60000]):
            achados.setdefault(m.group(0), r.path)
    for r in ctx.http.log:
        if not r.ok or not r.body or r.ctype not in ("application/javascript",
                                                     "text/javascript"):
            continue
        for m in jsparse.RX_INTERNAL_HOST.finditer(r.body[:120000]):
            achados.setdefault(m.group(0), r.path)
    if not achados:
        return
    ctx.console.finding("low", f"{len(achados)} referencias a ambiente interno",
                        ctx.http.base_url)
    ctx.findings.add(
        "gx-internal-host-leak", module=NAME, target=ctx.http.base_url,
        confidence="confirmed",
        summary=(f"Artefatos publicos citam {len(achados)} nomes de host ou "
                 f"enderecos de rede interna: "
                 + ", ".join(f"{k} (em {v})" for k, v in
                             list(achados.items())[:6]) + "."),
        detail={"referencias": achados})

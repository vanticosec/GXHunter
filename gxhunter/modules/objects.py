"""
GXHunter :: modules.objects
Enumeracao e fuzzing de objetos GeneXus.

Estrategia em tres fontes, por ordem de qualidade do sinal:
  1. passivo: nomes extraidos do HTML e do JS do proprio alvo
  2. literal: objetos de nome conhecido, como as telas de exemplo do GAM
  3. gerado: prefixo do GeneXus (H, W, WW, P, A, BC) cruzado com entidade de
     negocio
E depois uma rodada de expansao: para cada objeto CONFIRMADO, deriva os irmaos
(HCLIENTE existe -> tenta WWCLIENTE, PRCLIENTE, BCCLIENTE, HCLIENTEAdm...).

Detalhe que importa no gerador Java: o GeneXus gera a classe do objeto em
MINUSCULAS (objeto AGAMExtAuthInput -> classe artech.security.api.agamextauthinput),
por isso o caminho de servlet e testado em minusculas primeiro.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..core.context import ScanContext, dedupe_case_variants, object_risk
from ..core.http import Resp
from ..core.wordlist import (
    PREFIXES_FAST, PREFIXES_FULL, SUFFIXES, extract_objects, generate_object_names,
    load_list, load_pairs, load_user_wordlist, siblings_from_discovered,
)

NAME = "objects"
TITLE = "Enumeracao de objetos GeneXus (fuzzing)"
PHASE = 4
ACTIVE_ONLY = False


def url_templates(ctx: ScanContext) -> List[Tuple[str, str]]:
    """Templates de URL por gerador. {o}=nome, {l}=minusculo, {p}=pacote."""
    gen = ctx.gen
    pkg = ctx.fingerprint.get("java_package")
    t: List[Tuple[str, str]] = []

    if gen == "java":
        if pkg:
            t.append((f"/servlet/{pkg}." + "{l}", "servlet (pacote minusculo)"))
            t.append((f"/servlet/{pkg}." + "{o}", "servlet (pacote, nome original)"))
        t.append(("/servlet/{l}", "servlet sem pacote"))
        t.append(("/{l}", "caminho direto"))
        t.append(("/{o}", "caminho direto (nome original)"))
    elif gen == "dotnet":
        t.append(("/{o}.aspx", "aspx"))
        t.append(("/{l}.aspx", "aspx minusculo"))
    elif gen == "dotnetcore":
        t.append(("/{o}", "rota .NET Core"))
        t.append(("/{o}.aspx", "aspx (compatibilidade)"))
    elif gen == "spa":
        t.append(("/rest/{o}", "REST"))
        t.append(("/{o}.aspx", "aspx"))
    else:
        # gerador indefinido: cobre os tres formatos
        t.append(("/{o}.aspx", "aspx"))
        if pkg:
            t.append((f"/servlet/{pkg}." + "{l}", "servlet (pacote minusculo)"))
        t.append(("/servlet/{l}", "servlet sem pacote"))
        t.append(("/{o}", "caminho direto"))

    if getattr(ctx.opts, "deep", False):
        t.append(("/rest/{o}", "REST"))
    return t


def build_candidates(ctx: ScanContext) -> Tuple[List[str], Dict[str, str]]:
    """Monta a lista de candidatos e a origem de cada um."""
    origin: Dict[str, str] = {}
    ordered: List[str] = []
    seen: Set[str] = set()

    def push(name: str, src: str) -> None:
        k = name.upper()
        if k in seen or not re.match(r"^[A-Za-z_][A-Za-z0-9_]{2,47}$", name):
            return
        seen.add(k)
        ordered.append(name)
        origin[name] = src

    # 1. passivo: o que ja saiu do alvo
    for name, info in list(ctx.objects.items()):
        push(info["name"], info.get("source") or "passivo")

    # 2. literais conhecidos
    for name, label in load_pairs("gx_known_objects.txt"):
        push(name, f"conhecido: {label}" if label else "conhecido")

    # 3. wordlist do usuario
    user = getattr(ctx.opts, "wordlist", None)
    if user:
        for name in load_user_wordlist(user):
            push(name, "wordlist do usuario")

    # 4. gerado por convencao
    entities = load_list("gx_entities.txt")
    deep = bool(getattr(ctx.opts, "deep", False))
    prefixes = PREFIXES_FULL if deep else PREFIXES_FAST
    suffixes = SUFFIXES if deep else ("",)
    for name in generate_object_names(entities, prefixes=prefixes, suffixes=suffixes):
        push(name, "gerado por convencao")

    cap = int(getattr(ctx.opts, "max_candidates", 4000) or 4000)
    if len(ordered) > cap:
        ctx.console.warn(f"{len(ordered)} candidatos gerados; limitando a {cap} "
                         f"(use --max-candidates para ampliar)")
        ordered = ordered[:cap]
    return ordered, origin


def run(ctx: ScanContext) -> None:
    c = ctx.console
    templates = url_templates(ctx)
    if not templates:
        c.warn("Nenhum template de URL aplicavel; pulando enumeracao")
        return

    candidates, origin = build_candidates(ctx)
    total_req = len(candidates) * len(templates)
    ctx.wordlist_stats.update({
        "object_candidates": len(candidates),
        "url_templates": [t[0] for t in templates],
        "planned_requests": total_req,
        "candidate_origins": _count_origins(origin, candidates),
    })

    c.step(f"Fuzzing de objetos: {len(candidates)} candidatos x "
           f"{len(templates)} templates = {total_req} requisicoes")
    for tpl, label in templates:
        c.detail(f"template {tpl}  ({label})")

    confirmed = _fuzz_round(ctx, candidates, origin, templates, round_name="principal")
    c.ok(f"{len(confirmed)} objetos confirmados na rodada principal")

    # ---- expansao: irmaos dos confirmados -------------------------------
    if confirmed and not getattr(ctx.opts, "no_expand", False):
        sib = siblings_from_discovered(
            confirmed, prefixes=PREFIXES_FULL if getattr(ctx.opts, "deep", False)
            else PREFIXES_FAST + ["WW", "BC", "PR", "A"])
        sib = [s for s in sib if s.upper() not in {x.upper() for x in candidates}]
        cap = min(len(sib), int(getattr(ctx.opts, "max_candidates", 4000) or 4000))
        sib = sib[:cap]
        if sib:
            c.step(f"Expansao por irmaos: {len(sib)} novos candidatos derivados "
                   f"dos {len(confirmed)} objetos confirmados")
            for s in sib:
                origin[s] = "derivado de objeto confirmado"
            more = _fuzz_round(ctx, sib, origin, templates, round_name="expansao")
            c.ok(f"{len(more)} objetos adicionais confirmados na expansao")
            confirmed += more

    # ---- achado informativo de enumerabilidade --------------------------
    if confirmed:
        bl = ctx.baseline
        distinguishable = bool(bl.statuses) and 404 not in bl.statuses
        risky = [n for n in confirmed if object_risk(n)]
        ctx.findings.add(
            "gx-object-enumerated", module=NAME, target=ctx.http.base_url,
            confidence="confirmed",
            summary=(f"{len(confirmed)} objetos GeneXus confirmados por enumeracao "
                     f"baseada na convencao de nomes, dos quais {len(risky)} tem nome "
                     f"de risco (administrativo ou dado sensivel). "
                     + ("O alvo nao responde 404 para objeto inexistente, mas a "
                        "resposta ainda e distinguivel por tamanho/conteudo."
                        if distinguishable else
                        "O alvo diferencia objeto existente de inexistente por status HTTP.")),
            detail={"objetos_confirmados": sorted(confirmed)[:300],
                    "objetos_de_risco": sorted(risky)[:120],
                    "total": len(confirmed)},
        )
    ctx.event(NAME, f"{len(confirmed)} objetos confirmados")


# --------------------------------------------------------------------------- #

def _fuzz_round(
    ctx: ScanContext,
    candidates: Sequence[str],
    origin: Dict[str, str],
    templates: Sequence[Tuple[str, str]],
    round_name: str,
) -> List[str]:
    c = ctx.console
    jobs: List[Tuple[str, str, str]] = []
    for name in candidates:
        low = name.lower()
        for tpl, label in templates:
            path = tpl.replace("{o}", name).replace("{l}", low)
            jobs.append((path, name, label))

    def probe(job: Tuple[str, str, str]) -> Optional[Dict[str, Any]]:
        path, name, label = job
        r = ctx.http.get(path, tag=f"objects:{round_name}")
        if not r.ok:
            return None
        verdict, why = ctx.access_verdict(r)
        if verdict in ("notfound", "error"):
            return None
        return {"path": path, "name": name, "template": label,
                "resp": r, "verdict": verdict, "why": why}

    raw = ctx.http.map(jobs, probe, desc=f"objetos[{round_name}]", progress=c.progress)
    hits = [h for h in raw if isinstance(h, dict)]
    # colapsa /WUSERS.aspx vs /wusers.aspx quando a resposta e identica
    before = len(hits)
    hits = dedupe_case_variants(
        hits, lambda h: h["path"], lambda h: h["resp"].status,
        lambda h: h["resp"].raw_len)
    if before != len(hits):
        c.detail(f"{before - len(hits)} variantes de caixa colapsadas "
                 f"(servidor case-insensitive)")

    confirmed: List[str] = []
    for h in hits:
        r: Resp = h["resp"]
        name, verdict = h["name"], h["verdict"]
        tags = object_risk(name)
        obj = ctx.add_object(
            name, url=ctx.http.url(h["path"]), status=r.status,
            length=r.raw_len, access=verdict, access_why=h["why"],
            template=h["template"], risk_tags=tags,
            source=origin.get(name, "fuzzing"), confirmed=True,
        )
        ctx.add_endpoint(h["path"], status=r.status, length=r.raw_len,
                         kind="objeto", exists=True, object_name=name,
                         access=verdict, ctype=r.ctype, location=r.location)
        if name not in confirmed:
            confirmed.append(name)

        # colhe parametros e GXState do objeto encontrado
        if r.status == 200 and r.body:
            _harvest(ctx, r, name)

        marker = ""
        if tags:
            marker = " [" + ",".join(tags) + "]"
        if verdict == "open":
            c.ok(f"objeto ABERTO: {name}{marker} -> {h['path']} (HTTP {r.status})")
        else:
            c.detail(f"objeto {name}{marker} -> {h['path']} ({verdict}: {h['why']})")
    return confirmed


RX_INPUT = re.compile(r"<(?:input|select|textarea)\b([^>]*)>", re.I)
RX_ATTR = re.compile(r'(\w[\w-]*)\s*=\s*["\']([^"\']*)["\']')


def _harvest(ctx: ScanContext, r: Resp, object_name: str) -> None:
    """Extrai campos, GXState e links de um objeto confirmado."""
    body = r.body
    for inp in RX_INPUT.finditer(body):
        attrs = dict(RX_ATTR.findall(inp.group(1)))
        nm = attrs.get("name") or attrs.get("id")
        if not nm:
            continue
        ctx.add_param(nm, where=f"{object_name} ({r.path})",
                      value_sample=attrs.get("value", "")[:80],
                      input_type=attrs.get("type", "text"))
        if nm.lower() == "gxstate" and attrs.get("value"):
            if not any(g["raw"] == attrs["value"] for g in ctx.gxstates):
                ctx.gxstates.append({"page": r.path, "object": object_name,
                                     "raw": attrs["value"], "form_action": r.path})
    # parametros de querystring nos links internos
    for m in re.finditer(r'href=["\'][^"\']*\?([^"\'#]{3,300})["\']', body, re.I):
        for pair in m.group(1).split("&"):
            if "=" in pair:
                k = pair.split("=", 1)[0].strip()
                v = pair.split("=", 1)[1][:60]
                if re.match(r"^[A-Za-z_][\w.\[\]]{0,60}$", k):
                    ctx.add_param(k, where=f"{object_name} (querystring)", value_sample=v)
    # novos nomes de objeto citados dentro deste
    for name in extract_objects(body)[:40]:
        if name.upper() not in ctx.objects:
            ctx.add_object(name, source=f"citado em {object_name}")


def _count_origins(origin: Dict[str, str], used: Sequence[str]) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for n in used:
        src = origin.get(n, "?")
        bucket = ("passivo" if src.startswith("passivo") or "html" in src or "citado" in src
                  else "conhecido" if src.startswith("conhecido")
                  else "wordlist do usuario" if "usuario" in src
                  else "derivado" if "derivado" in src
                  else "gerado por convencao")
        out[bucket] = out.get(bucket, 0) + 1
    return out

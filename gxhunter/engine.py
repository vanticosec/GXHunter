"""
GXHunter :: engine
Orquestra a execucao dos modulos e produz o resultado consolidado.
"""

from __future__ import annotations

import time
import traceback
from typing import Any, Dict, List, Tuple

from .core.context import ScanContext
from .core.findings import SEVERITIES
from .core.http import HttpClient
from . import modules as mods


def run_scan(ctx: ScanContext, selected: List[Any]) -> Dict[str, Any]:
    c = ctx.console
    for m in selected:
        if m.ACTIVE_ONLY and not ctx.is_active:
            ctx.module_status[m.NAME] = {
                "title": m.TITLE, "status": "pulado",
                "reason": "modulo ativo; requer --active", "seconds": 0.0,
                "requests": 0, "findings": 0,
            }
            c.detail(f"modulo {m.NAME} pulado (requer --active)")
            continue

        c.section(f"[{m.PHASE}] {m.TITLE}")
        t0 = time.time()
        req0 = ctx.http.stats["requests"]
        n0 = len(ctx.findings)
        status, err = "ok", None
        try:
            m.run(ctx)
        except KeyboardInterrupt:
            raise
        except Exception as e:
            status = "erro"
            err = f"{type(e).__name__}: {e}"
            c.err(f"modulo {m.NAME} falhou: {err}")
            if getattr(ctx.opts, "verbose", False):
                c.detail(traceback.format_exc()[-1200:])
            ctx.event(m.NAME, f"falha: {err}", "error")
        dt = time.time() - t0
        ctx.module_status[m.NAME] = {
            "title": m.TITLE, "status": status, "reason": err,
            "seconds": round(dt, 2),
            "requests": ctx.http.stats["requests"] - req0,
            "findings": len(ctx.findings) - n0,
        }
        c.detail(f"modulo {m.NAME}: {dt:.1f}s, "
                 f"{ctx.http.stats['requests'] - req0} requisicoes, "
                 f"{len(ctx.findings) - n0} achados")

    ctx.finished = time.time()
    return build_result(ctx)


def build_result(ctx: ScanContext) -> Dict[str, Any]:
    """Monta o dicionario unico que alimenta o dashboard, o .md e o JSON."""
    counts = ctx.findings.counts()
    findings = [f.to_dict() for f in ctx.findings.items]
    elapsed = (ctx.finished or time.time()) - ctx.started

    objects = []
    for key, o in sorted(ctx.objects.items()):
        objects.append({
            "name": o["name"], "kind": o.get("kind", "unknown"),
            "confirmed": bool(o.get("confirmed")),
            "urls": o.get("urls", []), "status": o.get("status"),
            "length": o.get("length"),
            "access": o.get("anon_access") or o.get("access") or "unknown",
            "access_why": o.get("access_why"),
            "risk_tags": o.get("risk_tags", []),
            "source": o.get("source", ""), "template": o.get("template"),
        })

    endpoints = []
    for path, e in sorted(ctx.endpoints.items()):
        endpoints.append({
            "path": path, "kind": e.get("kind", ""), "status": e.get("status"),
            "length": e.get("length"), "ctype": e.get("ctype", ""),
            "note": e.get("note", ""), "access": e.get("access", ""),
            "object_name": e.get("object_name"), "location": e.get("location"),
            "methods": e.get("methods"), "exists": e.get("exists"),
        })

    params = []
    from .core.context import param_desc
    for name, p in sorted(ctx.params.items()):
        params.append({
            "name": name, "kind": p.get("kind", "other"),
            "description": param_desc(name),
            "seen_in": p.get("seen_in", [])[:6],
            "value_sample": p.get("value_sample", ""),
            "input_type": p.get("input_type", ""),
        })

    gxstates = []
    for g in ctx.gxstates:
        gxstates.append({k: v for k, v in g.items() if k != "resp"})

    requests_log, log_omitidas = _select_trace(ctx)

    return {
        "tool": {"name": "GXHunter", "version": ctx.opts.version,
                 "tagline": "GeneXus Object & Endpoint Hunter"},
        "scan": {
            "target": ctx.http.base_url,
            "host": ctx.http.host,
            "started": ctx.started,
            "finished": ctx.finished,
            "elapsed_seconds": round(elapsed, 1),
            "mode": "ativo" if ctx.is_active else "passivo",
            "active": ctx.is_active,
            "deep": bool(getattr(ctx.opts, "deep", False)),
            "concurrency": ctx.http.concurrency,
            "rps": getattr(ctx.opts, "rps", 0),
            "authenticated": bool(ctx.http.static_cookies),
            "proxy": getattr(ctx.opts, "proxy", None),
            "modules": ctx.module_status,
        },
        "http": {
            "requests": ctx.http.stats["requests"],
            "errors": ctx.http.stats["errors"],
            "bytes": ctx.http.stats["bytes"],
            "by_status": ctx.http.stats["by_status"],
            "rps_effective": round(ctx.http.stats["requests"] / max(elapsed, 0.001), 1),
        },
        "fingerprint": ctx.fingerprint,
        "baseline": {
            "statuses": sorted(ctx.baseline.statuses),
            "lengths": sorted(set(ctx.baseline.lengths))[:8],
            "login_url": ctx.baseline.login_url,
            "samples": ctx.baseline.samples,
            "ready": ctx.baseline.ready,
        },
        "counts": counts,
        "severity_order": SEVERITIES,
        "findings": findings,
        "objects": objects,
        "endpoints": endpoints,
        "params": params,
        "gxstates": gxstates,
        "forms": ctx.forms,
        "notes": ctx.notes,
        "timeline": sorted(ctx.timeline, key=lambda t: t["ts"]),
        "wordlist_stats": ctx.wordlist_stats,
        "requests_log": requests_log,
        "requests_log_omitted": log_omitidas,
        "stats": {
            "objects_total": len(objects),
            "objects_confirmed": sum(1 for o in objects if o["confirmed"]),
            "objects_open": sum(1 for o in objects if o["access"] == "open"),
            "objects_protected": sum(1 for o in objects
                                     if o["access"] in ("protected", "redirect")),
            "endpoints_total": len(endpoints),
            "params_total": len(params),
            "forms_total": len(ctx.forms),
            "gxstates_total": len(gxstates),
            "findings_total": len(findings),
            "risk_score": _risk_score(counts),
        },
    }


# Fases que gastam muita requisicao com pouca informacao em cada uma. Quando o
# orcamento do log aperta, e daqui que se corta. A comparacao e exata ou por
# prefixo com dois-pontos, para nao confundir a descoberta REST (tag "rest",
# que faz centenas de requisicoes) com o teste de escrita em REST
# (tags "rest:put", "rest:delete-nonexistent"), que sao poucas e importam.
TAGS_VOLUME_EXATAS = {"rest", "framework", "arquivos", "soap", "calibrate",
                      "login-discovery", "version", "gam-detect"}
TAGS_VOLUME_PREFIXO = ("objects:",)
LOG_BUDGET = 6000


def _select_trace(ctx: ScanContext) -> Tuple[List[Dict[str, Any]], int]:
    """
    Escolhe quais requisicoes vao para o dashboard.

    Cortar as ultimas N e o pior criterio possivel: o fuzzing de objetos gasta
    milhares de requisicoes no comeco, e as fases que importam para quem le o
    relatorio (controle de acesso, escrita em REST, injecao) vem depois.

    Duas regras. Requisicao que nao e leitura nunca e descartada, porque e o
    registro de que a ferramenta mandou um POST, PUT, PATCH ou DELETE, e quem
    audita o teste tem direito de ver todas elas. Fora isso, as fases de baixo
    volume entram inteiras e as de alto volume entram amostradas.
    """
    trace = ctx.http.trace
    if len(trace) <= LOG_BUDGET:
        return trace, 0

    def e_volume(entrada: Dict[str, Any]) -> bool:
        if entrada.get("method") not in ("GET", "HEAD"):
            return False          # escrita sempre fica
        tag = entrada.get("tag") or ""
        if tag in TAGS_VOLUME_EXATAS:
            return True
        return any(tag.startswith(pfx) for pfx in TAGS_VOLUME_PREFIXO)

    importantes = [t for t in trace if not e_volume(t)]
    volume = [t for t in trace if e_volume(t)]

    sobra = max(0, LOG_BUDGET - len(importantes))
    if sobra and volume:
        passo = max(1, len(volume) // sobra)
        amostra = volume[::passo][:sobra]
    else:
        amostra = []
    escolhidas = sorted(importantes + amostra, key=lambda t: t["seq"])
    return escolhidas, len(trace) - len(escolhidas)


def _risk_score(counts: Dict[str, int]) -> int:
    """Pontuacao 0-100 para o cabecalho do dashboard."""
    w = {"critical": 40, "high": 18, "medium": 7, "low": 2, "info": 0}
    score = sum(w[s] * counts.get(s, 0) for s in w)
    return min(100, score)

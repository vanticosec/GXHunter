"""
GXHunter :: report.markdown
Gera o relatorio tecnico em Markdown a partir do resultado do scan.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict, List

from ..core.findings import SEV_LABEL, SEVERITIES

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def _ts(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(epoch).strftime("%d/%m/%Y %H:%M:%S")


def _fmt_bytes(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return str(n)


def _esc(s: Any) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render(res: Dict[str, Any]) -> str:
    L: List[str] = []
    scan, fp, st, counts = res["scan"], res["fingerprint"], res["stats"], res["counts"]
    findings = res["findings"]

    gen_label = {"java": "Java (servlet)", "dotnet": ".NET (.aspx)",
                 "dotnetcore": ".NET Core", "spa": "Angular/SPA (REST)",
                 "ruby": "Ruby", "unknown": "nao identificado"}.get(
        fp.get("generator", "unknown"), fp.get("generator"))

    # ---------------------------------------------------------------- capa
    L.append("# Relatorio de pentest em aplicacao GeneXus")
    L.append("")
    L.append(f"**Alvo:** `{scan['target']}`  ")
    L.append(f"**Ferramenta:** {res['tool']['name']} v{res['tool']['version']} "
             f"({res['tool']['tagline']})  ")
    L.append(f"**Data:** {_ts(scan['started'])} a {_ts(scan['finished'])} "
             f"({scan['elapsed_seconds']}s)  ")
    L.append(f"**Modo:** {scan['mode']}"
             + (" · sessao autenticada fornecida" if scan["authenticated"] else
                " · sem credenciais")
             + (" · varredura profunda" if scan.get("deep") else "") + "  ")
    L.append(f"**Requisicoes:** {res['http']['requests']} "
             f"({res['http']['errors']} erros, {_fmt_bytes(res['http']['bytes'])} "
             f"transferidos, {res['http']['rps_effective']} req/s)  ")
    L.append("")
    L.append("> Escopo autorizado. Este relatorio documenta apenas observacoes "
             "tecnicas obtidas por requisicoes HTTP ao alvo informado.")
    L.append("")

    # ----------------------------------------------------- sumario executivo
    L.append("## 1. Sumario executivo")
    L.append("")
    total_rel = sum(counts.get(s, 0) for s in ("critical", "high", "medium", "low"))
    L.append(f"A varredura identificou **{total_rel} achados relevantes** "
             f"(mais {counts.get('info', 0)} informativos) em "
             f"`{scan['host']}`. Pontuacao de risco agregada: "
             f"**{st['risk_score']}/100**.")
    L.append("")
    L.append("| Severidade | Qtd |")
    L.append("|---|---|")
    for s in SEVERITIES:
        L.append(f"| {SEV_EMOJI[s]} {SEV_LABEL[s]} | {counts.get(s, 0)} |")
    L.append("")

    if fp.get("is_genexus"):
        L.append(f"**Plataforma confirmada:** GeneXus, gerador **{gen_label}**, "
                 f"confianca {fp.get('confidence')}."
                 + (f" Versao do runtime: **{fp['version']}** "
                    f"(via {fp.get('version_source')})." if fp.get("version") else "")
                 + (f" Pacote Java: `{fp['java_package']}`."
                    if fp.get("java_package") else "")
                 + (" GAM (GeneXus Access Manager) presente."
                    if fp.get("gam", {}).get("detected") else ""))
    else:
        L.append(f"**Plataforma:** GeneXus nao confirmado "
                 f"(confianca {fp.get('confidence')}). Os resultados abaixo foram "
                 f"obtidos ainda assim, mas a precisao das heuristicas especificas "
                 f"de GeneXus fica reduzida.")
    L.append("")

    # principais achados
    top = [f for f in findings if f["severity"] in ("critical", "high")][:8]
    if top:
        L.append("### Principais achados")
        L.append("")
        for i, f in enumerate(top, 1):
            L.append(f"{i}. {SEV_EMOJI[f['severity']]} **{f['title']}** em "
                     f"`{f['target']}`"
                     + (f" (parametro `{f['param']}`)" if f.get("param") else ""))
        L.append("")

    # superficie
    L.append("### Superficie mapeada")
    L.append("")
    L.append(f"- **{st['objects_confirmed']}** objetos GeneXus confirmados "
             f"(de {st['objects_total']} candidatos observados)")
    L.append(f"- **{st['objects_open']}** objetos respondem sem autenticacao · "
             f"{st['objects_protected']} protegidos")
    L.append(f"- **{st['endpoints_total']}** endpoints catalogados · "
             f"**{st['params_total']}** parametros · "
             f"**{st['forms_total']}** formularios")
    L.append(f"- **{st['gxstates_total']}** amostras de GXState coletadas")
    wl = res.get("wordlist_stats", {})
    if wl.get("planned_requests"):
        L.append(f"- Fuzzing: {wl.get('object_candidates')} candidatos de objeto x "
                 f"{len(wl.get('url_templates', []))} templates de URL = "
                 f"{wl['planned_requests']} requisicoes planejadas")
    L.append("")

    # ------------------------------------------------------------ metodologia
    L.append("## 2. Metodologia e calibracao")
    L.append("")
    bl = res["baseline"]
    L.append(f"Antes da enumeracao foi medida a resposta do alvo para recurso que "
             f"nao existe, para separar objeto real de pagina de erro amigavel. "
             f"Status observados nesse caso: "
             f"`{', '.join(str(s) for s in bl['statuses']) or 'n/d'}`"
             + (f"; tamanhos de referencia: {bl['lengths']}" if bl["lengths"] else "")
             + (f"; pagina de login identificada em `{bl['login_url']}`"
                if bl.get("login_url") else "; pagina de login nao identificada")
             + ".")
    L.append("")
    if bl["statuses"] and 404 not in bl["statuses"]:
        L.append("> O alvo **nao** responde 404 para recurso inexistente. "
                 "A classificacao de existencia foi feita por comparacao de "
                 "tamanho e similaridade de corpo contra a linha de base.")
        L.append("")
    L.append("### Modulos executados")
    L.append("")
    L.append("| Modulo | Status | Tempo | Requisicoes | Achados |")
    L.append("|---|---|---|---|---|")
    for name, m in scan["modules"].items():
        stat = m["status"] + (f" ({m['reason']})" if m.get("reason") else "")
        L.append(f"| {name} | {_esc(m['title'])} | {_esc(stat)} | {m['seconds']}s | "
                 f"{m['requests']} | {m['findings']} |")
    L.append("")

    # ----------------------------------------------------------- fingerprint
    L.append("## 3. Fingerprint da plataforma")
    L.append("")
    L.append("| Item | Valor |")
    L.append("|---|---|")
    L.append(f"| GeneXus | {'sim' if fp.get('is_genexus') else 'nao confirmado'} |")
    L.append(f"| Confianca | {fp.get('confidence')} |")
    L.append(f"| Gerador | {gen_label} |")
    L.append(f"| Versao do runtime | {fp.get('version') or 'nao identificada'} |")
    L.append(f"| Fonte da versao | {_esc(fp.get('version_source') or '-')} |")
    L.append(f"| Pacote Java | `{fp.get('java_package') or '-'}` |")
    L.append(f"| GAM | {'detectado' if fp.get('gam', {}).get('detected') else 'nao detectado'} |")
    for k, v in (fp.get("server") or {}).items():
        L.append(f"| Header `{k}` | `{_esc(v)}` |")
    L.append("")
    if fp.get("markers"):
        L.append("### Marcadores encontrados")
        L.append("")
        L.append("| Marcador | Onde | Significado |")
        L.append("|---|---|---|")
        for m in fp["markers"]:
            L.append(f"| `{_esc(m['marker'])}` | {_esc(m['where'])} | "
                     f"{_esc(m.get('why', ''))} |")
        L.append("")

    # -------------------------------------------------------------- achados
    L.append("## 4. Achados detalhados")
    L.append("")
    if not findings:
        L.append("Nenhum achado registrado.")
        L.append("")
    for i, f in enumerate([x for x in findings if x["severity"] != "info"], 1):
        L.append(f"### 4.{i} {SEV_EMOJI[f['severity']]} {f['title']}")
        L.append("")
        L.append(f"| | |")
        L.append(f"|---|---|")
        L.append(f"| **Severidade** | {SEV_LABEL[f['severity']]} |")
        L.append(f"| **Confianca** | {f['conf_label']} |")
        L.append(f"| **Alvo** | `{_esc(f['target'])}` |")
        if f.get("param"):
            L.append(f"| **Parametro** | `{_esc(f['param'])}` |")
        if f.get("cwe"):
            L.append(f"| **CWE** | {f['cwe']} |")
        if f.get("owasp"):
            L.append(f"| **OWASP Top 10 2021** | {f['owasp']} |")
        if f.get("gx_rule"):
            L.append(f"| **Regra GeneXus Security Scanner** | {f['gx_rule']} |")
        L.append(f"| **Modulo** | {f['module']} |")
        L.append(f"| **ID** | `{f['fid']}` |")
        L.append("")
        if f.get("summary"):
            L.append("**Observado neste alvo**")
            L.append("")
            L.append(f["summary"])
            L.append("")
        if f.get("description"):
            L.append("**Descricao da classe**")
            L.append("")
            L.append(f["description"])
            L.append("")
        if f.get("impact"):
            L.append(f"**Impacto.** {f['impact']}")
            L.append("")
        if f.get("detail"):
            L.append("<details><summary>Dados tecnicos</summary>")
            L.append("")
            L.append("```json")
            L.append(json.dumps(f["detail"], indent=2, ensure_ascii=False)[:4000])
            L.append("```")
            L.append("")
            L.append("</details>")
            L.append("")
        if f.get("evidence"):
            L.append("<details><summary>Evidencia</summary>")
            L.append("")
            for ev in f["evidence"][:4]:
                if "method" in ev:
                    L.append(f"**`{ev.get('method')} {ev.get('url')}`** → "
                             f"HTTP {ev.get('status')} · {ev.get('len')} bytes · "
                             f"{ev.get('elapsed_ms')}ms")
                    if ev.get("req_body"):
                        L.append("")
                        L.append("```http")
                        L.append(str(ev["req_body"])[:600])
                        L.append("```")
                    L.append("")
                    L.append("```html")
                    L.append(str(ev.get("body_excerpt", ""))[:1400])
                    L.append("```")
                else:
                    L.append(f"**{ev.get('tipo', 'evidencia')}**"
                             + (f" em `{ev.get('url')}`" if ev.get("url") else ""))
                    L.append("")
                    L.append("```")
                    L.append(str(ev.get("valor", ""))[:1400])
                    L.append("```")
                L.append("")
            L.append("</details>")
            L.append("")
        if f.get("remediation"):
            L.append(f"**Recomendacao.** {f['remediation']}")
            L.append("")
        if f.get("references"):
            L.append("**Referencias**")
            L.append("")
            for ref in f["references"]:
                L.append(f"- {ref}")
            L.append("")
        L.append("---")
        L.append("")

    # informativos agrupados
    infos = [f for f in findings if f["severity"] == "info"]
    if infos:
        L.append("### Achados informativos")
        L.append("")
        for f in infos:
            L.append(f"- **{f['title']}** em `{_esc(f['target'])}`: "
                     f"{_esc(f['summary'])[:400]}")
        L.append("")

    # ------------------------------------------------------------- objetos
    L.append("## 5. Objetos GeneXus mapeados")
    L.append("")
    objs = [o for o in res["objects"] if o["confirmed"]]
    if objs:
        L.append(f"{len(objs)} objetos confirmados. "
                 "Acesso: `open` = responde sem sessao; `protected` = exige "
                 "autenticacao; `redirect` = redireciona.")
        L.append("")
        L.append("| Objeto | Tipo | Acesso | HTTP | Bytes | Risco | URL | Origem |")
        L.append("|---|---|---|---|---|---|---|---|")
        for o in sorted(objs, key=lambda x: (x["access"] != "open", x["name"])):
            L.append(f"| `{_esc(o['name'])}` | {o['kind']} | **{o['access']}** | "
                     f"{o.get('status') or '-'} | {o.get('length') or '-'} | "
                     f"{', '.join(o['risk_tags']) or '-'} | "
                     f"`{_esc((o['urls'] or ['-'])[0])}` | {_esc(o['source'])[:40]} |")
        L.append("")
    else:
        L.append("Nenhum objeto confirmado.")
        L.append("")

    # ------------------------------------------------------------ endpoints
    L.append("## 6. Endpoints e artefatos catalogados")
    L.append("")
    eps = [e for e in res["endpoints"] if e.get("status")]
    if eps:
        L.append("| Caminho | Tipo | HTTP | Bytes | Content-Type | Observacao |")
        L.append("|---|---|---|---|---|---|")
        for e in sorted(eps, key=lambda x: (x["kind"], x["path"])):
            L.append(f"| `{_esc(e['path'])}` | {_esc(e['kind'])} | {e['status']} | "
                     f"{e.get('length') or '-'} | {_esc(e.get('ctype') or '-')} | "
                     f"{_esc(e.get('note') or e.get('access') or '')} |")
        L.append("")

    # ------------------------------------------------------------- GXState
    if res["gxstates"]:
        L.append("## 7. GXState coletado")
        L.append("")
        for i, g in enumerate(res["gxstates"][:6], 1):
            L.append(f"### 7.{i} `{_esc(g.get('object') or g.get('page'))}`")
            L.append("")
            L.append(f"- Codificacao: `{g.get('encoding')}`")
            L.append(f"- Tamanho bruto: {g.get('raw_len')} bytes · "
                     f"{g.get('key_count', 0)} chaves")
            if g.get("signed_hint"):
                L.append(f"- Campos com aparencia de assinatura: "
                         f"`{', '.join(g['signed_hint'][:6])}`")
            if g.get("sensitive"):
                L.append("")
                L.append("| Caminho | Motivo | Valor |")
                L.append("|---|---|---|")
                for s in g["sensitive"][:20]:
                    L.append(f"| `{_esc(s['caminho'])}` | {_esc(s['motivo'])} | "
                             f"`{_esc(s['valor'])}` |")
            if g.get("pretty"):
                L.append("")
                L.append("<details><summary>Conteudo decodificado</summary>")
                L.append("")
                L.append("```json")
                L.append(str(g["pretty"])[:2500])
                L.append("```")
                L.append("")
                L.append("</details>")
            L.append("")

    # ----------------------------------------------------------- parametros
    params = res["params"]
    if params:
        L.append("## 8. Parametros observados")
        L.append("")
        L.append("| Parametro | Classificacao | Significado | Onde |")
        L.append("|---|---|---|---|")
        for p in sorted(params, key=lambda x: (x["kind"], x["name"]))[:200]:
            L.append(f"| `{_esc(p['name'])}` | {p['kind']} | "
                     f"{_esc(p['description'])} | {_esc('; '.join(p['seen_in'][:2]))} |")
        L.append("")

    # ---------------------------------------------------------------- notas
    if res["notes"]:
        L.append("## 9. Observacoes de coleta")
        L.append("")
        for n in res["notes"]:
            L.append(f"- **{n['kind']}**: {_esc(n['text'])}")
        L.append("")

    # ------------------------------------------------------------ apendice
    L.append("## 10. Apendice: estatisticas HTTP")
    L.append("")
    L.append("| Status | Respostas |")
    L.append("|---|---|")
    for k, v in sorted(res["http"]["by_status"].items(),
                       key=lambda kv: (kv[0] == "ERR", kv[0])):
        L.append(f"| {k} | {v} |")
    L.append("")
    L.append(f"Total: {res['http']['requests']} requisicoes, "
             f"{res['http']['errors']} erros de transporte, "
             f"{_fmt_bytes(res['http']['bytes'])} recebidos.")
    L.append("")
    L.append("---")
    L.append("")
    L.append(f"*Gerado por {res['tool']['name']} v{res['tool']['version']} em "
             f"{_ts(scan['finished'] or scan['started'])}. "
             f"Achados marcados como 'Indicio' requerem validacao manual.*")
    L.append("")
    return "\n".join(L)

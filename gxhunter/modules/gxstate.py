"""
GXHunter :: modules.gxstate
Decodificacao e analise do campo GXState.

O GXState carrega o estado do web panel entre requisicoes. O que importa no
pentest e duplo:
  CONTEUDO. Se transporta identificador de usuario, papel ou flag de
      privilegio, a modelagem interna esta no cliente;
  INTEGRIDADE. Se o servidor aceita um GXState alterado sem rejeitar a
      requisicao, o estado do objeto e controlado pelo cliente.

O teste de integridade so roda com --active, porque altera estado submetido.
Ele e reportado com a confianca que realmente tem: aceitar a requisicao nao
prova, por si, que o valor alterado foi honrado pela logica de negocio.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import urllib.parse
import zlib
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ScanContext
from ..core.http import Resp

NAME = "gxstate"
TITLE = "Analise do GXState (estado do cliente)"
PHASE = 6
ACTIVE_ONLY = False

# Chaves cujo valor no cliente e indicio de decisao de privilegio/negocio
SENSITIVE_KEYS = [
    (re.compile(r"^(?:is)?admin|administrador|issuper|superuser|root$", re.I),
     "flag de privilegio administrativo"),
    (re.compile(r"user_?id$|usuario_?id$|idusuario|coduser|userkey", re.I),
     "identificador do usuario"),
    (re.compile(r"role|perfil|profile|grupo|group|permiss|nivel|level", re.I),
     "papel/perfil do usuario"),
    (re.compile(r"password|senha|pwd|clave|secret|token|apikey", re.I),
     "credencial ou token"),
    (re.compile(r"^(?:is)?auth|autentic|logged|logado", re.I),
     "flag de autenticacao"),
    (re.compile(r"preco|price|valor|amount|total|desconto|discount|limite|limit|"
                r"saldo|credito", re.I),
     "valor financeiro (regra de negocio)"),
    (re.compile(r"empresa|tenant|filial|company|org|cliente_?id", re.I),
     "escopo de tenant/organizacao"),
    (re.compile(r"mode$|trn_?mode|modo", re.I),
     "modo de operacao da transacao (INS/UPD/DLT)"),
    (re.compile(r"sql|where|filter|orderby|order_?by", re.I),
     "fragmento de consulta no estado do cliente"),
    (re.compile(r"path|dir|file|arquivo", re.I),
     "caminho de arquivo no estado do cliente"),
]

SIGNATURE_KEYS = re.compile(r"sign|hmac|mac$|hash|integrity|checksum|_sig|digest", re.I)


# --------------------------------------------------------------------------- #
# Decodificacao
# --------------------------------------------------------------------------- #

def decode_gxstate(raw: str) -> Dict[str, Any]:
    """Tenta todas as formas de codificacao usadas pelo GXState."""
    attempts: List[str] = []
    s = (raw or "").strip()
    if not s:
        return {"ok": False, "encoding": None, "data": None, "attempts": ["vazio"]}

    def try_json(text: str, enc: str) -> Optional[Dict[str, Any]]:
        t = text.strip()
        if not (t.startswith("{") or t.startswith("[")):
            return None
        try:
            return {"ok": True, "encoding": enc, "data": json.loads(t),
                    "plaintext": t, "attempts": attempts}
        except json.JSONDecodeError:
            attempts.append(f"{enc}: json invalido")
            return None

    # 1. JSON direto
    r = try_json(s, "json")
    if r:
        return r

    # 2. URL-decoded
    try:
        unq = urllib.parse.unquote_plus(s)
        if unq != s:
            r = try_json(unq, "urlencoded+json")
            if r:
                return r
            s2 = unq
        else:
            s2 = s
    except Exception:
        s2 = s

    # 3. base64 (com e sem padding) -> json / gzip / zlib
    cleaned = re.sub(r"\s+", "", s2)
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{8,}", cleaned or ""):
        b64 = cleaned.replace("-", "+").replace("_", "/")
        for pad in ("", "=", "==", "==="):
            try:
                blob = base64.b64decode(b64 + pad, validate=False)
            except (binascii.Error, ValueError):
                continue
            if not blob:
                continue
            for dec_name, dec in (
                ("base64", lambda b: b),
                ("base64+gzip", lambda b: gzip.decompress(b)),
                ("base64+deflate", lambda b: zlib.decompress(b)),
                ("base64+raw-deflate", lambda b: zlib.decompress(b, -zlib.MAX_WBITS)),
            ):
                try:
                    data = dec(blob)
                except Exception:
                    continue
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    try:
                        text = data.decode("latin-1")
                    except Exception:
                        continue
                r = try_json(text, f"{dec_name}+json")
                if r:
                    return r
                if sum(ch.isprintable() for ch in text[:400]) > len(text[:400]) * 0.85:
                    attempts.append(f"{dec_name}: texto nao-json")
                    return {"ok": True, "encoding": f"{dec_name}+texto", "data": None,
                            "plaintext": text[:8000], "attempts": attempts}
            break
        attempts.append("base64: nao decodificou para conteudo legivel")
    else:
        attempts.append("nao parece base64")
    return {"ok": False, "encoding": "opaco", "data": None,
            "plaintext": s[:400], "attempts": attempts}


def walk(obj: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Achata a estrutura em pares (caminho, valor)."""
    out: List[Tuple[str, Any]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                out += walk(v, p)
            else:
                out.append((p, v))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:60]):
            p = f"{prefix}[{i}]"
            if isinstance(v, (dict, list)):
                out += walk(v, p)
            else:
                out.append((p, v))
    return out


def classify_keys(pairs: List[Tuple[str, Any]]) -> List[Dict[str, Any]]:
    hits = []
    for path, val in pairs:
        leaf = path.split(".")[-1].split("[")[0]
        for rx, why in SENSITIVE_KEYS:
            if rx.search(leaf):
                sval = str(val)
                hits.append({"caminho": path, "motivo": why,
                             "valor": (sval[:60] + "...") if len(sval) > 60 else sval,
                             "tipo": type(val).__name__})
                break
    return hits


# --------------------------------------------------------------------------- #

def run(ctx: ScanContext) -> None:
    c = ctx.console

    # garante que temos amostras: tenta objetos abertos se nada foi colhido
    if not ctx.gxstates:
        _collect_from_open_objects(ctx)

    if not ctx.gxstates:
        c.detail("Nenhum campo GXState encontrado (pode ser SPA/REST ou .NET com ViewState)")
        ctx.event(NAME, "nenhum GXState coletado")
        return

    c.step(f"Analisando {len(ctx.gxstates)} amostras de GXState")
    analysed = 0
    for gs in ctx.gxstates:
        dec = decode_gxstate(gs["raw"])
        gs["encoding"] = dec.get("encoding")
        gs["decoded_ok"] = dec.get("ok", False)
        gs["raw_len"] = len(gs["raw"])
        gs["raw_sample"] = gs["raw"][:300]

        if dec.get("data") is not None:
            pairs = walk(dec["data"])
            gs["keys"] = [p for p, _ in pairs][:200]
            gs["key_count"] = len(pairs)
            gs["sensitive"] = classify_keys(pairs)
            gs["signed_hint"] = [p for p, _ in pairs if SIGNATURE_KEYS.search(p.split(".")[-1])]
            gs["pretty"] = json.dumps(dec["data"], indent=2, ensure_ascii=False)[:6000]
            analysed += 1
        else:
            gs["keys"] = []
            gs["key_count"] = 0
            gs["sensitive"] = []
            gs["signed_hint"] = []
            gs["pretty"] = (dec.get("plaintext") or "")[:2000]

    decoded = [g for g in ctx.gxstates if g.get("decoded_ok") and g.get("key_count")]
    opaque = [g for g in ctx.gxstates if not g.get("key_count")]
    if decoded:
        c.ok(f"{len(decoded)} GXState decodificados "
             f"({decoded[0].get('encoding')}), "
             f"{decoded[0].get('key_count')} chaves na primeira amostra")
    if opaque:
        c.detail(f"{len(opaque)} GXState opacos, cifrados ou em formato proprietario. "
                 "indicio de versao com estado protegido")

    # ------------------------------------------- achado: estado sensivel
    all_sensitive: Dict[str, Dict[str, Any]] = {}
    for g in decoded:
        for s in g.get("sensitive", []):
            all_sensitive.setdefault(s["caminho"], s)
    if all_sensitive:
        worst = sorted(all_sensitive.values(),
                       key=lambda s: 0 if "privilegio" in s["motivo"] or "credencial" in s["motivo"]
                       else 1)
        sev = ("high" if any("privilegio" in s["motivo"] or "credencial" in s["motivo"]
                             for s in worst) else "medium")
        pages = sorted({g.get("object") or g.get("page") for g in decoded})
        c.finding(sev, f"GXState expoe {len(all_sensitive)} chaves sensiveis",
                  pages[0] if pages else ctx.http.base_url)
        ctx.findings.add(
            "gx-gxstate-sensitive", module=NAME,
            target=ctx.http.url(pages[0]) if pages else ctx.http.base_url,
            severity=sev, confidence="confirmed",
            summary=(f"O campo GXState foi decodificado ({decoded[0].get('encoding')}) e "
                     f"expoe {len(all_sensitive)} chaves com semantica sensivel, entre elas: "
                     + "; ".join(f"{s['caminho']} ({s['motivo']})" for s in worst[:6])
                     + f". Amostras colhidas em: {', '.join(str(p) for p in pages[:5])}."),
            detail={"chaves_sensiveis": worst[:40],
                    "codificacao": decoded[0].get("encoding"),
                    "total_chaves": decoded[0].get("key_count"),
                    "paginas": [str(p) for p in pages[:20]]},
            evidence=[{"tipo": "GXState decodificado (trecho)",
                       "valor": (decoded[0].get("pretty") or "")[:1800],
                       "url": ctx.http.url(decoded[0].get("page", "/"))}],
        )

    # --------------------------------------- teste de integridade (ativo)
    if ctx.is_active and decoded:
        _tamper_test(ctx, decoded)
    elif decoded:
        c.detail("Teste de integridade do GXState exige --active (altera dado submetido)")
        ctx.note("gxstate", "teste de integridade nao executado: requer --active")

    ctx.event(NAME, f"{len(ctx.gxstates)} amostras, {analysed} decodificadas, "
                    f"{len(all_sensitive)} chaves sensiveis")


def _collect_from_open_objects(ctx: ScanContext) -> None:
    """Busca GXState nos objetos abertos descobertos."""
    urls = []
    for obj in ctx.objects.values():
        if obj.get("confirmed") and obj.get("access") in ("open", None):
            urls += obj.get("urls", [])[:1]
    urls = urls[:12]
    if not urls:
        return
    for r in ctx.http.map(urls, lambda u: ctx.http.get(u, tag="gxstate-collect"),
                          desc="coleta GXState"):
        if isinstance(r, tuple) or r is None or not r.ok:
            continue
        for m in re.finditer(r'name=["\']?GXState["\']?[^>]*?value=["\']([^"\']*)["\']',
                             r.body or "", re.I):
            val = m.group(1)
            if val and not any(g["raw"] == val for g in ctx.gxstates):
                ctx.gxstates.append({"page": r.path, "raw": val, "form_action": r.path})


def _tamper_test(ctx: ScanContext, decoded: List[Dict[str, Any]]) -> None:
    """
    Submete o objeto com GXState alterado e observa se o servidor rejeita.
    Conclusao honesta: 'nao rejeitou' indica ausencia de validacao de
    integridade; nao prova que o valor alterado foi honrado pela regra.
    """
    c = ctx.console
    c.step("Testando integridade do GXState (modo ativo)")
    sample = decoded[0]
    raw = sample["raw"]
    url = sample.get("form_action") or sample.get("page") or "/"

    # baseline: submete o GXState original
    base = ctx.http.post(url, data={"GXState": raw, "_EventName": "ENTER"},
                         tag="gxstate:baseline")
    if not base.ok:
        c.warn("Nao foi possivel estabelecer baseline de submissao do GXState")
        return

    mutations = _mutations(raw)
    if not mutations:
        c.detail("GXState nao permitiu mutacao segura (formato opaco)")
        return

    results = []
    for label, mutated in mutations:
        r = ctx.http.post(url, data={"GXState": mutated, "_EventName": "ENTER"},
                          tag=f"gxstate:tamper:{label}")
        if not r.ok:
            continue
        rejected = _looks_rejected(r, base)
        results.append({"mutacao": label, "status": r.status, "bytes": r.raw_len,
                        "rejeitada": rejected, "resp": r})
        c.detail(f"mutacao {label}: HTTP {r.status} {r.raw_len}B "
                 f"{'rejeitada' if rejected else 'ACEITA'}")

    accepted = [x for x in results if not x["rejeitada"]]
    sample["tamper_results"] = [{k: v for k, v in x.items() if k != "resp"} for x in results]

    if accepted and len(accepted) == len(results):
        c.finding("critical", "GXState aceito apos alteracao (integridade nao verificada)", url)
        ctx.findings.add(
            "gx-gxstate-tamper", module=NAME, target=ctx.http.url(url),
            confidence="firm", severity="high",
            summary=(f"Todas as {len(results)} mutacoes do GXState foram aceitas pelo "
                     f"servidor sem erro de integridade (status e tamanho de resposta "
                     f"equivalentes a submissao original). Indica que o estado nao e "
                     f"assinado nem validado no servidor. "
                     f"IMPORTANTE: isto demonstra ausencia de validacao de integridade; "
                     f"a elevacao de privilegio efetiva depende de qual variavel a "
                     f"logica do objeto consome e deve ser confirmada manualmente "
                     f"alterando um campo de negocio especifico."),
            detail={"mutacoes": [x["mutacao"] for x in results],
                    "baseline_status": base.status, "baseline_bytes": base.raw_len,
                    "url_submissao": url},
            evidence=([base.to_evidence(500)] +
                      [x["resp"].to_evidence(700) for x in accepted[:3]]),
        )
    elif accepted:
        ctx.note("gxstate", f"{len(accepted)} de {len(results)} mutacoes aceitas: "
                            "validacao parcial do estado")
        c.detail(f"{len(accepted)} de {len(results)} mutacoes aceitas: validacao parcial")
    else:
        c.ok("Servidor rejeitou as mutacoes do GXState (integridade verificada)")
        ctx.note("gxstate", "servidor rejeitou GXState alterado: integridade verificada")


def _mutations(raw: str) -> List[Tuple[str, str]]:
    """Gera variacoes do GXState preservando a codificacao original."""
    dec = decode_gxstate(raw)
    out: List[Tuple[str, str]] = []
    enc = dec.get("encoding") or ""

    # 1. byte flip: qualquer validacao de integridade deve rejeitar
    if len(raw) > 20:
        mid = len(raw) // 2
        ch = raw[mid]
        repl = "A" if ch != "A" else "B"
        out.append(("byte-flip", raw[:mid] + repl + raw[mid + 1:]))

    # 2. truncamento
    if len(raw) > 40:
        out.append(("truncado", raw[:-8]))

    # 3. alteracao semantica, se o JSON foi decodificado
    data = dec.get("data")
    if isinstance(data, (dict, list)):
        import copy
        mutated = copy.deepcopy(data)
        changed = _bump_first_sensitive(mutated)
        if changed:
            text = json.dumps(mutated, ensure_ascii=False, separators=(",", ":"))
            if enc.startswith("json"):
                out.append((f"valor:{changed}", text))
            elif enc.startswith("base64"):
                out.append((f"valor:{changed}",
                            base64.b64encode(text.encode()).decode()))
    return out


def _bump_first_sensitive(obj: Any) -> Optional[str]:
    """Altera o primeiro valor de aparencia sensivel. Retorna o caminho."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            leaf = str(k)
            if any(rx.search(leaf) for rx, _ in SENSITIVE_KEYS):
                if isinstance(v, bool):
                    obj[k] = not v
                    return leaf
                if isinstance(v, int):
                    obj[k] = 1 if v != 1 else 2
                    return leaf
                if isinstance(v, str) and v.strip() in ("N", "0", "false", "No", "n"):
                    obj[k] = {"N": "S", "0": "1", "false": "true", "No": "Yes", "n": "s"}[v.strip()]
                    return leaf
            if isinstance(v, (dict, list)):
                got = _bump_first_sensitive(v)
                if got:
                    return got
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, (dict, list)):
                got = _bump_first_sensitive(v)
                if got:
                    return got
    return None


def _looks_rejected(r: Resp, base: Resp) -> bool:
    """Heuristica: o servidor sinalizou erro de estado?"""
    if r.status in (400, 403, 409, 419, 500):
        return True
    low = r.body[:20000].lower()
    for marker in ("gxstate", "estado inv", "invalid state", "viewstate",
                   "integridade", "integrity", "tamper", "assinatura",
                   "signature", "mac validation", "sessao expirada",
                   "session expired", "sesion expirada"):
        if marker in low and marker not in base.body[:20000].lower():
            return True
    if base.ok and abs(r.raw_len - base.raw_len) > max(2000, base.raw_len * 0.6):
        return True
    return False

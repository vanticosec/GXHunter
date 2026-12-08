"""
GXHunter :: modules.gam
GeneXus Access Manager: endpoints OAuth, enumeracao de usuario, rate limit e JWT.

Os caminhos aqui nao sao adivinhacao: vem dos mapeamentos reais de servlet que
o GeneXus escreve no web.xml da aplicacao (GAMOAuthAccessToken, GAMOAuthUserInfo,
GAMOAuthSignIn/Callback/SignOut) mais os endpoints documentados do GAM
($ServerURL/oauth/gam/access_token e /oauth/gam/v2.0/*).

Os testes que enviam credencial (enumeracao e rate limit) exigem --active.
"""

from __future__ import annotations

import base64
import json
import re
import statistics
import time
from typing import Any, Dict, List, Optional, Tuple

from ..core.context import ScanContext
from ..core.http import Resp

NAME = "gam"
TITLE = "GeneXus Access Manager (autenticacao)"
PHASE = 7
ACTIVE_ONLY = False

# (caminho, rotulo, espera_dado_sensivel)
GAM_ENDPOINTS: List[Tuple[str, str, bool]] = [
    ("/oauth/gam/userinfo", "GAM userinfo, dados do usuario autenticado", True),
    ("/oauth/gam/v2.0/userinfo", "GAM userinfo v2", True),
    ("/oauth/userinfo", "OAuth userinfo", True),
    ("/oauth/gam/access_token", "GAM access_token", False),
    ("/oauth/gam/v2.0/access_token", "GAM access_token v2", False),
    ("/oauth/access_token", "OAuth access_token", False),
    ("/oauth/gam/signin", "GAM signin", False),
    ("/oauth/gam/callback", "GAM callback (OAuth externo)", False),
    ("/oauth/gam/signout", "GAM signout", False),
    ("/oauth/logout", "OAuth logout", False),
    ("/oauth/authorize", "OAuth authorize", False),
    ("/gam/rest/oauth/roles", "GAM roles (REST)", True),
    ("/rest/gam/roles", "GAM roles (REST alt)", True),
    ("/rest/gam/users", "GAM users (REST)", True),
    ("/rest/gam/userinfo", "GAM userinfo (REST)", True),
    ("/gam/oauth/userinfo", "GAM userinfo (prefixo /gam)", True),
    ("/gam/gxportal.aspx", "GAM portal entry", False),
    ("/.well-known/openid-configuration", "metadados OpenID Connect", False),
]

# Indicios de que a resposta carrega dado de usuario/papel de verdade
RX_USERDATA = re.compile(
    r'"(?:user_?name|given_?name|family_?name|email|sub|guid|user_?guid|'
    r'roles?|permissions?|repository|GAMUser|userId|login)"\s*:', re.I)

RX_GAM_ERROR = re.compile(
    r'"(?:error|error_description|Message|GAMError)"\s*:\s*"([^"]{0,200})', re.I)

# Mensagens que diferenciam "usuario nao existe" de "senha incorreta"
RX_NO_USER = re.compile(
    r"usuario\s+(?:nao|não|no)\s+(?:encontrado|existe|cadastrado)|"
    r"user\s+(?:not\s+found|does\s+not\s+exist|unknown)|"
    r"usuario\s+inexistente|invalid\s+user\b|nombre\s+de\s+usuario", re.I)
RX_BAD_PASS = re.compile(
    r"senha\s+(?:incorreta|invalida|inválida|errada)|"
    r"(?:invalid|wrong|incorrect)\s+password|"
    r"contrase[nñ]a\s+(?:incorrecta|invalida)|credenciais\s+inv", re.I)
RX_LOCKED = re.compile(
    r"bloquead|blocked|locked|too\s+many|muitas\s+tentativas|"
    r"excedido|exceeded|captcha|aguarde", re.I)


def run(ctx: ScanContext) -> None:
    c = ctx.console
    c.step(f"Sondando {len(GAM_ENDPOINTS)} endpoints do GAM/OAuth sem autenticacao")

    def probe(item: Tuple[str, str, bool]) -> Optional[Dict[str, Any]]:
        path, label, sensitive = item
        r = ctx.http.anon(path, tag="gam")
        if not r.ok:
            return None
        verdict, why = ctx.access_verdict(r)
        if verdict == "notfound":
            return None
        return {"path": path, "label": label, "sensitive": sensitive,
                "resp": r, "verdict": verdict, "why": why}

    hits = [h for h in ctx.http.map(GAM_ENDPOINTS, probe, desc="GAM",
                                    progress=c.progress) if isinstance(h, dict)]
    live = len(hits)
    if live:
        ctx.fingerprint["gam"]["detected"] = True
    c.ok(f"{live} endpoints GAM/OAuth respondem")

    for h in hits:
        r: Resp = h["resp"]
        ctx.add_endpoint(h["path"], status=r.status, length=r.raw_len, ctype=r.ctype,
                         kind="gam", exists=True, note=h["label"], access=h["verdict"])

        # erro estruturado do GAM: endpoint existe e esta funcional
        gerr = RX_GAM_ERROR.search(r.body[:4000])
        if gerr:
            ctx.note("gam_error", f"{h['path']}: {gerr.group(1)[:140]}")

        # vazamento de dados de usuario/papel sem token
        if r.status == 200 and RX_USERDATA.search(r.body[:20000]):
            sev = "high" if h["sensitive"] else "medium"
            c.finding(sev, f"GAM expoe dados sem token: {h['path']}", h["path"])
            ctx.findings.add(
                "gam-endpoint-unauth", module=NAME, target=ctx.http.url(h["path"]),
                severity=sev, confidence="confirmed",
                summary=(f"O endpoint {h['path']} ({h['label']}) retornou HTTP 200 com "
                         f"campos de usuario/papel para requisicao SEM token de "
                         f"autenticacao ({r.raw_len} bytes)."),
                detail={"endpoint": h["path"], "rotulo": h["label"]},
                evidence=[r.to_evidence(1400)],
            )
        elif h["sensitive"] and r.status == 200 and r.raw_len > 40 and "json" in r.ctype:
            c.finding("medium", f"GAM responde 200 sem token: {h['path']}", h["path"])
            ctx.findings.add(
                "gam-endpoint-unauth", module=NAME, target=ctx.http.url(h["path"]),
                severity="medium", confidence="tentative",
                summary=(f"O endpoint {h['path']} ({h['label']}) respondeu HTTP 200 "
                         f"com JSON sem token. O conteudo nao apresenta campos de "
                         f"usuario reconheciveis: validar manualmente se ha dado sensivel."),
                evidence=[r.to_evidence(1000)],
            )

        # OpenID metadata: mapeia os endpoints declarados
        if "openid-configuration" in h["path"] and r.status == 200:
            _parse_openid(ctx, r)

        # token no corpo (mesmo sem autenticar): analisa JWT
        tokens = list(dict.fromkeys(re.findall(
            r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*",
            r.body[:40000])))[:3]
        for jwt in tokens:
            _analyse_jwt(ctx, jwt, f"corpo de {h['path']}")

    # ---------------------------------------------------- testes ativos
    login_url = _find_login_target(ctx)
    if not ctx.is_active:
        if login_url:
            c.detail(f"Enumeracao de usuario e rate limit em {login_url} exigem --active")
            ctx.note("gam", f"testes de autenticacao nao executados em {login_url}: "
                            "requer --active")
        ctx.event(NAME, f"{live} endpoints GAM ativos (modo passivo)")
        return

    if login_url:
        _test_user_enumeration(ctx, login_url)
        _test_rate_limit(ctx, login_url)
    else:
        c.detail("Nenhum endpoint de login identificado para teste ativo")

    ctx.event(NAME, f"{live} endpoints GAM ativos")


# --------------------------------------------------------------------------- #

def _parse_openid(ctx: ScanContext, r: Resp) -> None:
    try:
        cfg = json.loads(r.body)
    except Exception:
        return
    eps = {k: v for k, v in cfg.items() if isinstance(v, str) and k.endswith("_endpoint")}
    ctx.note("openid", f"{len(eps)} endpoints declarados no OpenID metadata", eps)
    for v in eps.values():
        if ctx.http.in_scope(v):
            ctx.add_endpoint(v, kind="oauth", note="declarado no OpenID metadata")
    algs = cfg.get("id_token_signing_alg_values_supported")
    if isinstance(algs, list) and any(str(a).lower() == "none" for a in algs):
        ctx.findings.add("gam-jwt-weak", module=NAME, target=r.url, confidence="confirmed",
                         summary=("O metadata OpenID anuncia suporte ao algoritmo de "
                                  "assinatura 'none' para id_token, o que permite token "
                                  "sem assinatura valida."),
                         detail={"algoritmos": algs}, evidence=[r.to_evidence(900)])


def _analyse_jwt(ctx: ScanContext, token: str, where: str) -> None:
    parts = token.split(".")
    if len(parts) < 2:
        return
    def b64d(s: str) -> Optional[dict]:
        s = s.replace("-", "+").replace("_", "/")
        s += "=" * (-len(s) % 4)
        try:
            return json.loads(base64.b64decode(s))
        except Exception:
            return None
    header, payload = b64d(parts[0]), b64d(parts[1])
    if not header:
        return
    alg = str(header.get("alg", "")).lower()
    issues: List[str] = []
    if alg in ("none", ""):
        issues.append("algoritmo 'none' (token sem assinatura)")
    if alg.startswith("hs"):
        issues.append(f"algoritmo simetrico {alg.upper()} (chave compartilhada)")
    if len(parts) == 3 and not parts[2]:
        issues.append("assinatura vazia")
    priv_claims = []
    if payload:
        if "exp" not in payload:
            issues.append("sem claim de expiracao (exp)")
        for k in payload:
            if re.search(r"admin|role|perfil|permiss|scope|is_?super", str(k), re.I):
                priv_claims.append(k)
    if priv_claims:
        issues.append("claims de privilegio no token: " + ", ".join(priv_claims[:6]))
    ctx.note("jwt", f"JWT observado em {where}: alg={alg or 'n/d'}",
             {"header": header, "payload_keys": list(payload or {})[:30],
              "problemas": issues})
    if issues and any(k in i for i in issues for k in ("none", "vazia", "expiracao")):
        ctx.console.finding("high", "JWT do GAM com configuracao fraca", where)
        ctx.findings.add("gam-jwt-weak", module=NAME, target=ctx.http.base_url,
                         confidence="firm",
                         summary=(f"Token JWT observado em {where} apresenta: "
                                  + "; ".join(issues) + "."),
                         detail={"header": header, "problemas": issues,
                                 "claims": list(payload or {})[:30]},
                         evidence=[{"tipo": "cabecalho JWT", "valor": json.dumps(header)}])


def _find_login_target(ctx: ScanContext) -> Optional[str]:
    """Escolhe o endpoint onde submeter credencial de teste."""
    if getattr(ctx.opts, "login_url", None):
        return ctx.opts.login_url
    # formulario com campo de senha e a melhor opcao
    for f in ctx.forms:
        if f.get("has_password"):
            return f.get("action") or f.get("page")
    if ctx.baseline.login_url:
        return ctx.baseline.login_url
    for p, e in ctx.endpoints.items():
        if e.get("kind") == "login":
            return p
    return None


def _login_payload(ctx: ScanContext, user: str, pwd: str) -> Dict[str, str]:
    """Monta o corpo de login a partir do formulario descoberto, se houver."""
    form = next((f for f in ctx.forms if f.get("has_password")), None)
    data: Dict[str, str] = {}
    if form:
        for fld in form["fields"]:
            nm, typ = fld["name"], (fld.get("type") or "").lower()
            if typ == "password":
                data[nm] = pwd
            elif re.search(r"user|usuario|login|email|conta|nome", nm, re.I) and typ != "hidden":
                data[nm] = user
            else:
                data[nm] = fld.get("value", "")
    else:
        data = {"vUSERNAME": user, "vUSERPASSWORD": pwd,
                "username": user, "password": pwd,
                "GXState": "", "_EventName": "ENTER"}
    return data


def _test_user_enumeration(ctx: ScanContext, login_url: str) -> None:
    c = ctx.console
    c.step(f"Testando enumeracao de usuario em {login_url} (ativo)")
    probe_user = getattr(ctx.opts, "probe_user", None) or "admin"
    bogus = "gxh_nao_existe_" + str(int(time.time()))[-6:]

    cases = [
        ("usuario_provavel_senha_errada", probe_user, "Gxh!Senha#Errada123"),
        ("usuario_inexistente", bogus, "Gxh!Senha#Errada123"),
        ("usuario_inexistente_2", bogus[::-1], "Outra!Senha#456"),
    ]
    out = []
    for label, u, p in cases:
        r = ctx.http.post(login_url, data=_login_payload(ctx, u, p),
                          use_session=False, tag=f"gam:enum:{label}")
        if not r.ok:
            continue
        body = r.body[:30000]
        out.append({
            "caso": label, "usuario": u, "status": r.status, "bytes": r.raw_len,
            "ms": round(r.elapsed * 1000, 1),
            "no_user_msg": bool(RX_NO_USER.search(body)),
            "bad_pass_msg": bool(RX_BAD_PASS.search(body)),
            "locked_msg": bool(RX_LOCKED.search(body)),
            "gam_error": (RX_GAM_ERROR.search(body).group(1)[:120]
                          if RX_GAM_ERROR.search(body) else None),
            "resp": r,
        })
        c.detail(f"{label}: HTTP {r.status} {r.raw_len}B "
                 f"{round(r.elapsed*1000)}ms "
                 f"nouser={out[-1]['no_user_msg']} badpass={out[-1]['bad_pass_msg']}")

    if len(out) < 2:
        return
    known = out[0]
    unknowns = out[1:]
    signals: List[str] = []

    if known["bad_pass_msg"] and any(u["no_user_msg"] for u in unknowns):
        signals.append("mensagens distintas: 'senha incorreta' para a conta provavel "
                       "e 'usuario nao encontrado' para a inexistente")
    errs = {o["caso"]: o["gam_error"] for o in out if o["gam_error"]}
    if len(set(v for v in errs.values() if v)) > 1:
        signals.append(f"codigos de erro do GAM diferentes entre os casos: {errs}")
    unk_lens = [u["bytes"] for u in unknowns]
    if unk_lens and all(abs(known["bytes"] - L) > max(48, 0.05 * max(L, 1)) for L in unk_lens) \
            and len(set(unk_lens)) == 1:
        signals.append(f"tamanho de resposta consistente e diferente "
                       f"({known['bytes']}B para conta provavel vs {unk_lens[0]}B "
                       f"para inexistente)")
    if known["status"] != unknowns[0]["status"]:
        signals.append(f"status HTTP diferente ({known['status']} vs {unknowns[0]['status']})")

    ctx.note("gam_enum", f"resultado do teste de enumeracao em {login_url}",
             {"casos": [{k: v for k, v in o.items() if k != "resp"} for o in out]})

    if signals:
        c.finding("medium", "Enumeracao de usuarios possivel no login", login_url)
        ctx.findings.add(
            "gam-user-enumeration", module=NAME, target=ctx.http.url(login_url),
            confidence="firm",
            summary=("O endpoint de autenticacao responde de forma distinguivel para "
                     "conta existente e inexistente. Sinais observados: "
                     + "; ".join(signals) + ". Confirmacao definitiva requer uma conta "
                     "valida conhecida para comparacao."),
            detail={"sinais": signals,
                    "casos": [{k: v for k, v in o.items() if k != "resp"} for o in out]},
            evidence=[o["resp"].to_evidence(900) for o in out[:3]],
        )
    else:
        c.ok("Respostas de login indistinguiveis (sem enumeracao evidente)")
        ctx.note("gam_enum", "respostas de login indistinguiveis entre conta "
                             "existente e inexistente")


def _test_rate_limit(ctx: ScanContext, login_url: str) -> None:
    c = ctx.console
    n = int(getattr(ctx.opts, "bruteforce_probes", 12) or 12)
    c.step(f"Testando limite de tentativas: {n} autenticacoes invalidas em "
           f"{login_url} (ativo)")
    user = getattr(ctx.opts, "probe_user", None) or "admin"
    samples = []
    for i in range(n):
        r = ctx.http.post(login_url,
                          data=_login_payload(ctx, user, f"GxhInvalid!{i}#{int(time.time())}"),
                          use_session=False, tag=f"gam:ratelimit:{i}")
        if not r.ok:
            samples.append({"i": i, "error": r.error})
            continue
        body = r.body[:20000]
        samples.append({"i": i, "status": r.status, "bytes": r.raw_len,
                        "ms": round(r.elapsed * 1000, 1),
                        "locked": bool(RX_LOCKED.search(body)),
                        "retry_after": r.header("retry-after") or None})
        if RX_LOCKED.search(body) or r.status == 429 or r.header("retry-after"):
            c.ok(f"Bloqueio/limite detectado na tentativa {i + 1} "
                 f"(HTTP {r.status})")
            ctx.note("gam_ratelimit", f"bloqueio na tentativa {i+1} de {n}",
                     {"amostras": samples})
            return

    ok = [s for s in samples if "status" in s]
    if len(ok) < max(5, n // 2):
        c.warn("Amostras insuficientes para concluir sobre rate limit")
        return
    times = [s["ms"] for s in ok]
    delayed = len(times) > 3 and statistics.mean(times[-3:]) > 2.5 * max(
        statistics.mean(times[:3]), 1)
    if delayed:
        c.ok("Atraso progressivo observado nas tentativas (mitigacao presente)")
        ctx.note("gam_ratelimit", "atraso progressivo observado", {"tempos_ms": times})
        return

    c.finding("high", f"{len(ok)} tentativas invalidas aceitas sem bloqueio", login_url)
    ctx.findings.add(
        "gam-no-rate-limit", module=NAME, target=ctx.http.url(login_url),
        confidence="firm",
        summary=(f"Foram submetidas {len(ok)} tentativas de autenticacao invalidas "
                 f"consecutivas para o usuario '{user}' sem qualquer bloqueio, CAPTCHA, "
                 f"cabecalho Retry-After, HTTP 429 ou atraso progressivo "
                 f"(tempo medio das 3 primeiras: "
                 f"{round(statistics.mean(times[:3]),1)}ms; das 3 ultimas: "
                 f"{round(statistics.mean(times[-3:]),1)}ms). Viabiliza forca bruta e "
                 f"password spraying."),
        detail={"tentativas": len(ok), "usuario_testado": user,
                "tempos_ms": times, "amostras": samples[-6:]},
        evidence=[{"tipo": "resumo", "valor": json.dumps(samples[-6:], ensure_ascii=False)}],
    )

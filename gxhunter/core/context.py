"""
GXHunter :: core.context
Estado compartilhado do scan + calibracao de respostas (anti falso-positivo).

A calibracao e a parte que faz o fuzzing valer algo: aplicacoes GeneXus
costumam responder 200 com pagina de erro amigavel, ou 302 para o login, em vez
de 404. Sem uma linha de base, qualquer wordlist "acha" tudo.
"""

from __future__ import annotations

import difflib
import random
import re
import string
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from .findings import FindingStore
from .http import HttpClient, Resp


# --------------------------------------------------------------------------- #
# Linha de base (soft-404 / soft-403)
# --------------------------------------------------------------------------- #

@dataclass
class Baseline:
    """Assinatura das respostas para recursos que NAO existem."""

    statuses: Set[int] = field(default_factory=set)
    lengths: List[int] = field(default_factory=list)
    bodies: List[str] = field(default_factory=list)
    locations: List[str] = field(default_factory=list)
    login_url: Optional[str] = None
    login_markers: List[str] = field(default_factory=list)
    samples: List[Dict[str, Any]] = field(default_factory=list)
    ready: bool = False
    _ub: Optional[List[str]] = None
    _ub_n: int = -1

    LEN_TOLERANCE = 0.04      # 4% de variacao de tamanho ainda e "a mesma pagina"
    SIM_THRESHOLD = 0.92      # similaridade textual acima disso = mesma pagina

    def _norm(self, body: str) -> str:
        b = body[:6000]
        b = re.sub(r"\b[0-9a-fA-F]{16,}\b", "", b)          # tokens/hashes
        b = re.sub(r"\d{2}[:/]\d{2}[:/]\d{2,4}", "", b)     # datas/horas
        b = re.sub(r"\d+", "0", b)                           # numeros variaveis
        b = re.sub(r"\s+", " ", b)
        return b

    def looks_like_notfound(self, r: Resp) -> Tuple[bool, str]:
        """
        True se a resposta for indistinguivel do 'recurso nao existe'.

        A decisao e pelo CONTEUDO, nunca pelo tamanho sozinho. Tamanho e um
        proxy fraco: um /oauth/gam/userinfo devolvendo 174 bytes de JSON com
        dados do usuario cai dentro da tolerancia de um soft-404 de 173 bytes
        e seria descartado em silencio, justamente o achado que interessa.
        O tamanho entra apenas como pre-filtro barato para evitar comparar
        corpo quando a diferenca ja e grande demais para ser a mesma pagina.
        """
        if not self.ready:
            return (r.status == 404, "status-404")
        if r.status == 404:
            return True, "status-404"
        if r.status not in self.statuses:
            return False, ""

        cand = self._norm(r.body)
        cand_empty = not cand.strip()

        # corpo vazio dos dois lados: mesma coisa
        if cand_empty and any(not b.strip() for b in self.bodies):
            return True, "baseline-vazia"
        if cand_empty != any(not b.strip() for b in self.bodies) and cand_empty:
            return False, ""

        # pre-filtro: se nenhum tamanho de baseline esta na mesma ordem de
        # grandeza, nem vale comparar o corpo
        if self.lengths and r.raw_len:
            close = any(L and abs(r.raw_len - L) <= max(32, L * 0.35)
                        for L in self.lengths)
            if not close:
                return False, ""

        best = 0.0
        for b in self._uniq_bodies():
            sm = difflib.SequenceMatcher(None, cand, b)
            # atalhos baratos do difflib antes do ratio() completo
            if sm.real_quick_ratio() < self.SIM_THRESHOLD:
                continue
            if sm.quick_ratio() < self.SIM_THRESHOLD:
                continue
            ratio = sm.ratio()
            best = max(best, ratio)
            if ratio >= self.SIM_THRESHOLD:
                return True, f"corpo {ratio:.2f} similar a baseline"
        return False, ""

    def _uniq_bodies(self) -> List[str]:
        """Corpos de baseline distintos (no maximo 4), em cache."""
        if getattr(self, "_ub", None) is None or self._ub_n != len(self.bodies):
            seen, out = set(), []
            for b in self.bodies:
                k = (len(b), b[:160])
                if k not in seen:
                    seen.add(k)
                    out.append(b)
                if len(out) >= 4:
                    break
            self._ub = out
            self._ub_n = len(self.bodies)
        return self._ub

    def is_login_redirect(self, r: Resp) -> bool:
        loc = (r.location or "").lower()
        if r.is_redirect and loc:
            if any(m in loc for m in ("login", "signin", "sign-in", "autentic", "gam",
                                      "acceso", "wplogin", "default.aspx?")):
                return True
            if self.login_url and self.login_url.lower().split("/")[-1] in loc:
                return True
        return False

    def is_login_page(self, r: Resp) -> bool:
        if r.status != 200:
            return False
        low = r.body.lower()
        if 'type="password"' in low or "type='password'" in low:
            return True
        hits = sum(1 for m in ("usuario", "password", "senha", "entrar", "iniciar sesion",
                               "login", "autentic") if m in low)
        return hits >= 3 and len(r.body) < 60000


LOGIN_CANDIDATES = [
    "/login.aspx", "/wplogin.aspx", "/gamexampleentry.aspx", "/gamlogin.aspx",
    "/login", "/signin", "/wplogin", "/gamexampleentry",
    "/servlet/com.genexus.security.wplogin", "/wwlogin.aspx",
]


# --------------------------------------------------------------------------- #
# Contexto
# --------------------------------------------------------------------------- #

class ScanContext:
    def __init__(self, http: HttpClient, opts: Any, console: Any):
        self.http = http
        self.opts = opts
        self.console = console
        self.findings = FindingStore()
        self.baseline = Baseline()

        self.started = time.time()
        self.finished: Optional[float] = None

        # --- dados coletados (tudo isso vai pro dashboard) ---
        self.fingerprint: Dict[str, Any] = {
            "is_genexus": False,
            "confidence": 0.0,
            "generator": "unknown",      # java | dotnet | dotnetcore | ruby | spa
            "markers": [],               # [{marker, where, sample}]
            "version": None,
            "version_source": None,
            "java_package": None,
            "gam": {"detected": False, "evidence": []},
            "server": {},
            "technologies": [],
        }
        self.objects: Dict[str, Dict[str, Any]] = {}   # nome -> info
        self.endpoints: Dict[str, Dict[str, Any]] = {} # path -> info
        self.params: Dict[str, Dict[str, Any]] = {}    # nome param -> info
        self.gxstates: List[Dict[str, Any]] = []
        self.forms: List[Dict[str, Any]] = []
        self.notes: List[Dict[str, Any]] = []
        self.timeline: List[Dict[str, Any]] = []
        self.module_status: Dict[str, Dict[str, Any]] = {}
        self.wordlist_stats: Dict[str, Any] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------ registros

    def note(self, kind: str, text: str, data: Optional[Dict] = None) -> None:
        with self._lock:
            self.notes.append({"kind": kind, "text": text, "data": data or {},
                               "ts": time.time()})

    def event(self, module: str, text: str, level: str = "info") -> None:
        with self._lock:
            self.timeline.append({"module": module, "text": text, "level": level,
                                  "ts": time.time()})

    def add_endpoint(self, path: str, **info) -> Dict[str, Any]:
        with self._lock:
            e = self.endpoints.setdefault(path, {"path": path, "first_seen": time.time()})
            for k, v in info.items():
                if v is not None:
                    e[k] = v
            return e

    def add_object(self, name: str, **info) -> Dict[str, Any]:
        key = name.upper()
        with self._lock:
            o = self.objects.setdefault(key, {
                "name": name, "kind": classify_object(name),
                "urls": [], "auth": "unknown", "source": info.get("source", ""),
                "first_seen": time.time(),
            })
            for k, v in info.items():
                if k == "url" and v:
                    if v not in o["urls"]:
                        o["urls"].append(v)
                elif v is not None:
                    o[k] = v
            return o

    def add_param(self, name: str, **info) -> Dict[str, Any]:
        with self._lock:
            p = self.params.setdefault(name, {"name": name, "kind": classify_param(name),
                                               "seen_in": []})
            where = info.pop("where", None)
            if where and where not in p["seen_in"]:
                p["seen_in"].append(where)
            p.update({k: v for k, v in info.items() if v is not None})
            return p

    @property
    def gen(self) -> str:
        return self.fingerprint.get("generator", "unknown")

    @property
    def is_active(self) -> bool:
        return bool(getattr(self.opts, "active", False))

    # ----------------------------------------------------------- calibracao

    def calibrate(self) -> None:
        """Descobre como o alvo responde a recurso inexistente + acha o login."""
        c = self.console
        c.step("Calibrando linha de base (soft-404 / pagina de login)")
        probes: List[str] = []
        for _ in range(3):
            rnd = "".join(random.choices(string.ascii_lowercase, k=14))
            probes += [f"/{rnd}", f"/{rnd}.aspx", f"/servlet/{rnd}", f"/rest/{rnd}",
                       f"/{rnd}/", f"/gxres/{rnd}.js"]
        results = self.http.map(probes, lambda p: self.http.get(p, tag="calibrate"),
                                desc="calibrate")
        bl = self.baseline
        for r in results:
            if isinstance(r, tuple) or r is None or not r.ok:
                continue
            bl.statuses.add(r.status)
            bl.lengths.append(r.raw_len)
            bl.bodies.append(bl._norm(r.body))
            if r.location:
                bl.locations.append(r.location)
            if len(bl.samples) < 4:
                bl.samples.append({"path": r.path, "status": r.status, "len": r.raw_len,
                                   "location": r.location})
        bl.ready = bool(bl.statuses)

        # localizar pagina de login real
        for cand in LOGIN_CANDIDATES:
            r = self.http.get(cand, tag="login-discovery")
            if not r.ok:
                continue
            nf, _ = bl.looks_like_notfound(r)
            if nf:
                continue
            if bl.is_login_page(r):
                bl.login_url = cand
                self.add_endpoint(cand, kind="login", status=r.status,
                                  note="pagina de login identificada")
                c.ok(f"Login identificado em {cand}")
                break
        # redirects da baseline tambem apontam o login
        for loc in bl.locations:
            if any(m in loc.lower() for m in ("login", "gam", "signin", "autentic")):
                bl.login_markers.append(loc)

        statuses = ",".join(str(s) for s in sorted(bl.statuses)) or "n/d"
        c.detail(f"status para inexistente: {statuses} | "
                 f"tamanhos: {sorted(set(bl.lengths))[:4]}")
        if bl.statuses and 404 not in bl.statuses:
            c.warn(f"Alvo nao usa 404, responde {statuses}. Filtro por similaridade ativo")
        self.event("calibrate", f"baseline: status={statuses}, login={bl.login_url or 'n/d'}")

    # ------------------------------------------------------------- acesso

    def access_verdict(self, r: Resp) -> Tuple[str, str]:
        """Classifica o resultado de um acesso sem sessao."""
        if not r.ok:
            return "error", r.error or "erro"
        bl = self.baseline
        if bl.is_login_redirect(r):
            return "protected", f"redireciona para login ({r.location})"
        if r.status in (401, 403):
            return "protected", f"HTTP {r.status}"
        nf, why = bl.looks_like_notfound(r)
        if nf:
            return "notfound", why
        if r.status == 200 and bl.is_login_page(r):
            return "protected", "retorna a propria pagina de login"
        if r.is_redirect:
            return "redirect", f"redireciona para {r.location}"
        if r.status == 200:
            return "open", "HTTP 200 com conteudo da aplicacao"
        if r.status in (500, 503):
            return "error500", f"HTTP {r.status} (objeto existe e falhou)"
        return "other", f"HTTP {r.status}"


def dedupe_case_variants(hits, path_of, status_of, len_of):
    """
    Colapsa resultados que sao o MESMO recurso visto por variacao de caixa.

    Servidor IIS e sistema de arquivos Windows sao case-insensitive: o fuzzing
    testa /WUSERS.aspx e /wusers.aspx porque o gerador Java usa minusculas, e
    ambos respondem. Sem este colapso cada objeto apareceria duas vezes, e o
    relatorio inflaria a contagem de achados criticos.

    O colapso so acontece quando caminho (ignorando caixa), status e tamanho
    coincidem. Se o conteudo difere, sao recursos distintos de verdade.
    """
    out, seen = [], {}
    for h in hits:
        key = (str(path_of(h)).lower(), status_of(h), len_of(h))
        if key in seen:
            seen[key].setdefault("case_variants", []).append(path_of(h))
            continue
        seen[key] = h
        out.append(h)
    return out


# --------------------------------------------------------------------------- #
# Convencoes de nome GeneXus
# --------------------------------------------------------------------------- #

OBJ_PREFIX = {
    "H": ("transacao", "Transacao: CRUD gerado sobre a tabela base"),
    "W": ("webpanel", "Web Panel: tela de consulta ou listagem"),
    "WP": ("webpanel", "Web Panel"),
    "WW": ("webpanel", "Work With: listagem padrao"),
    "P": ("procedure", "Procedure exposta: relatorio ou processo"),
    "PR": ("procedure", "Procedure"),
    "A": ("api", "API / Procedure exposta como servico"),
    "BC": ("businesscomponent", "Business Component: CRUD programatico e REST"),
    "SD": ("sdpanel", "Panel para Smart Device"),
    "GAM": ("gam", "Objeto do GeneXus Access Manager"),
    "WF": ("workflow", "Objeto de workflow (GXflow)"),
    "MENU": ("menu", "Menu / ponto de entrada"),
}

ADMIN_HINTS = (
    "ADM", "ADMIN", "CONFIG", "PARAM", "USER", "USUARIO", "USUARIOS", "ROLE", "PERFIL",
    "PERMISS", "SEGURAN", "SECURITY", "AUDIT", "LOG", "BACKUP", "SYS", "SISTEMA",
    "MANUT", "MAINT", "GESTAO", "MANAGE", "RELATORIO", "REPORT", "REL", "EXPORT",
    "DUMP", "MASTER", "ROOT", "SUPER", "GAM", "TEST", "DEBUG", "DEV", "TEMP", "BKP",
)

SENSITIVE_HINTS = (
    "CLIENTE", "CUSTOMER", "FUNCIONARIO", "EMPLOYEE", "PESSOA", "CPF", "CNPJ",
    "CARTAO", "CARD", "PAGAMENTO", "PAYMENT", "FATURA", "INVOICE", "NOTA", "BOLETO",
    "SALARIO", "SALARY", "FOLHA", "CONTRATO", "CONTRACT", "PRONTUARIO", "PACIENTE",
    "EXAME", "SENHA", "PASSWORD", "TOKEN", "CONTA", "ACCOUNT", "BANCO", "PIX",
)


def classify_object(name: str) -> str:
    n = name.upper()
    for pfx in sorted(OBJ_PREFIX, key=len, reverse=True):
        if n.startswith(pfx) and len(n) > len(pfx):
            return OBJ_PREFIX[pfx][0]
    return "unknown"


def object_risk(name: str) -> List[str]:
    """Tags de risco pelo nome do objeto."""
    n = name.upper()
    tags = []
    if any(h in n for h in ADMIN_HINTS):
        tags.append("administrativo")
    if any(h in n for h in SENSITIVE_HINTS):
        tags.append("dado-sensivel")
    if classify_object(name) in ("procedure", "api", "businesscomponent"):
        tags.append("servico")
    return tags


PARAM_KINDS = [
    (re.compile(r"^GXState$", re.I), "gxstate", "Estado serializado do web panel"),
    (re.compile(r"^GXCmpContext$", re.I), "gxcontext", "Contexto de web component"),
    (re.compile(r"^__VIEWSTATE|^__EVENTVALIDATION|^__EVENTTARGET", re.I), "viewstate",
     "ViewState ASP.NET (gerador .NET)"),
    (re.compile(r"^GXM_.*Sort|Sort(Field|ed|Order)?$|^gxsort", re.I), "sort",
     "Campo de ordenacao de grid (ponto cego de ORDER BY)"),
    (re.compile(r"Filtro|Filter|^vFILTER|Busca|Search|Pesquis", re.I), "filter",
     "Filtro de grid (ponto classico de injecao)"),
    (re.compile(r"(Id|Codigo|Code|Cod|Key|Nro|Numero)$", re.I), "identifier",
     "Identificador de registro (candidato a IDOR)"),
    (re.compile(r"^GXM_gxp\d+_", re.I), "attribute", "Atributo de tabela no form GeneXus"),
    (re.compile(r"^v[A-Z0-9_]{2,}$"), "variable", "Variavel local do objeto (&Var)"),
    (re.compile(r"^gxp\d+_", re.I), "formfield", "Campo de formulario GeneXus"),
    (re.compile(r"Page|Pag|Start|Offset|Rows|Limit", re.I), "paging", "Paginacao de grid"),
    (re.compile(r"url|redirect|return|next|dest|target", re.I), "redirect",
     "Possivel destino de redirecionamento (open redirect)"),
    (re.compile(r"file|path|arquivo|doc|anexo|attach", re.I), "file",
     "Referencia a arquivo (path traversal / upload)"),
]


def classify_param(name: str) -> str:
    for rx, kind, _ in PARAM_KINDS:
        if rx.search(name):
            return kind
    return "other"


def param_desc(name: str) -> str:
    for rx, _, desc in PARAM_KINDS:
        if rx.search(name):
            return desc
    return "Parametro da aplicacao"

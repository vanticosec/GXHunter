"""
GXHunter :: core.jsparse
Extracao de literais de string do JavaScript, com consciencia de comentario.

Por que nao basta regex em cima do texto bruto: o JS gerado pelo GeneXus tem
muito comentario e muita string concatenada. Regex direto casa dentro de
comentario (achado que nao existe), perde caminho montado por juncao de pedacos
e confunde literal de expressao regular com string. O scanner abaixo percorre o
arquivo caractere por caractere, pula comentario de linha e de bloco, entende
aspas simples, duplas e template string (incluindo a interpolacao ${...}), e
devolve apenas o conteudo dos literais.

Nao e um parser completo de JavaScript, e nao precisa ser. O objetivo e obter
uma lista confiavel de strings, para depois classificar quais sao rota, nome de
objeto, parametro ou credencial.
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

MAX_SCAN = 4 * 1024 * 1024   # 4 MiB por arquivo


def strings(code: str, limit: int = MAX_SCAN) -> List[str]:
    """Devolve os literais de string do codigo, na ordem em que aparecem."""
    code = code[:limit]
    out: List[str] = []
    i, n = 0, len(code)
    prev_significant = ""   # ultimo caractere relevante, para achar regex

    while i < n:
        ch = code[i]

        # comentarios
        if ch == "/" and i + 1 < n:
            nxt = code[i + 1]
            if nxt == "/":
                j = code.find("\n", i)
                i = n if j < 0 else j + 1
                continue
            if nxt == "*":
                j = code.find("*/", i + 2)
                i = n if j < 0 else j + 2
                continue
            # literal de expressao regular: /.../ depois de operador ou abertura
            if prev_significant in ("", "(", ",", "=", ":", "[", "!", "&", "|",
                                    "?", "{", "}", ";", "+", "-", "*", "%",
                                    "<", ">", "~", "^"):
                j = i + 1
                while j < n:
                    if code[j] == "\\":
                        j += 2
                        continue
                    if code[j] == "\n":
                        break
                    if code[j] == "/":
                        j += 1
                        break
                    j += 1
                i = j
                prev_significant = "/"
                continue

        # literais de string
        if ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            buf: List[str] = []
            while j < n:
                c = code[j]
                if c == "\\":
                    nxt = code[j + 1:j + 2]
                    buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                    j += 2
                    continue
                if c == quote:
                    break
                if quote == "`" and c == "$" and code[j + 1:j + 2] == "{":
                    # salta a interpolacao, marcando onde ela estava
                    depth, j = 1, j + 2
                    while j < n and depth:
                        if code[j] == "{":
                            depth += 1
                        elif code[j] == "}":
                            depth -= 1
                        j += 1
                    buf.append("${}")
                    continue
                if quote != "`" and c == "\n":
                    break      # string de uma linha nao fecha: desiste
                buf.append(c)
                j += 1
            val = "".join(buf)
            if val:
                out.append(val)
            i = j + 1
            prev_significant = quote
            continue

        if not ch.isspace():
            prev_significant = ch
        i += 1

    return out


def strip_comments(code: str, limit: int = MAX_SCAN) -> str:
    """
    Devolve o codigo sem comentario, preservando posicoes por espacos.

    A busca por credencial precisa rodar aqui, nao no texto bruto: uma senha
    citada dentro de comentario explicativo nao e credencial em uso, e reportar
    isso como achado gasta a confianca de quem le o relatorio.
    """
    code = code[:limit]
    out: List[str] = []
    i, n = 0, len(code)
    prev = ""
    while i < n:
        ch = code[i]
        if ch == "/" and i + 1 < n:
            nxt = code[i + 1]
            if nxt == "/":
                j = code.find("\n", i)
                j = n if j < 0 else j
                out.append(" " * (j - i))
                i = j
                continue
            if nxt == "*":
                j = code.find("*/", i + 2)
                j = n if j < 0 else j + 2
                out.append(" " * (j - i))
                i = j
                continue
        if ch in ("'", '"', "`"):
            quote = ch
            j = i + 1
            while j < n:
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == quote:
                    j += 1
                    break
                if quote != "`" and code[j] == "\n":
                    break
                j += 1
            out.append(code[i:j])
            i = j
            continue
        out.append(ch)
        if not ch.isspace():
            prev = ch
        i += 1
    return "".join(out)


def joined_paths(code: str, limit: int = MAX_SCAN) -> List[str]:
    """
    Reconstroi caminhos montados por concatenacao no codigo.

    O runtime GeneXus escreve coisas como
        gx.ajax.post("/servlet/" + pkg + "." + name.toLowerCase(), p)
        url = base + "/rest/" + entidade
    Nenhum literal isolado contem o caminho inteiro, mas a juncao dos literais
    adjacentes revela o formato da rota, que e o que interessa para montar os
    templates de fuzzing.
    """
    code = strip_comments(code, limit)
    out: Set[str] = set()
    # sequencia de literais ligados por + , com identificadores no meio
    rx = re.compile(
        r"""(["'])([^"'\n]{0,80})\1\s*\+\s*             # literal
            (?:[A-Za-z_$][\w$.\[\]()]{0,40}\s*\+\s*)?    # identificador
            (?:(["'])([^"'\n]{0,80})\3)?                 # literal seguinte
        """, re.X)
    for m in rx.finditer(code):
        a, b = m.group(2) or "", m.group(4) or ""
        cand = (a + "{}" + b) if b else (a + "{}")
        if "/" in cand and 3 <= len(cand) <= 160:
            out.add(cand)
    return sorted(out)


# --------------------------------------------------------------------------- #
# Classificacao dos literais
# --------------------------------------------------------------------------- #

RX_PATHISH = re.compile(r"""
    ^/[\w\-./]{1,120}$                       # caminho absoluto
  | ^[\w\-./]{1,80}\.(?:aspx|asmx|svc|jsp|do|ashx|axd)$
  | ^/?servlet/[\w.]{3,120}$
  | ^/?rest/[\w./{}]{1,100}$
""", re.X | re.I)

RX_ROUTE_HINT = re.compile(
    r"\.aspx\b|/servlet/|/rest/|\.asmx\b|\.svc\b|/oauth/|/gam/|/gx[a-z]+\b|"
    r"/api/|\.ashx\b|\.axd\b", re.I)

# Segredo no cliente. Deliberadamente conservador: chave publica de mapa ou de
# analytics nao e achado, e falso positivo aqui custa credibilidade no relatorio.
SECRET_RX: List[Tuple[str, re.Pattern]] = [
    ("segredo de cliente OAuth",
     re.compile(r"""['"]?client[_-]?secret['"]?\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{12,120})['"]""", re.I)),
    ("senha em codigo",
     re.compile(r"""['"]?(?:password|passwd|senha|pwd|clave)['"]?\s*[:=]\s*['"]([^'"\s]{6,80})['"]""", re.I)),
    ("token de portador",
     re.compile(r"""['"](?:Bearer\s+)?(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]*)['"]"""),),
    ("chave de API privada",
     re.compile(r"""['"]?(?:api[_-]?secret|secret[_-]?key|private[_-]?key|auth[_-]?token|"""
                r"""access[_-]?token)['"]?\s*[:=]\s*['"]([A-Za-z0-9+/=_\-]{16,120})['"]""", re.I)),
    ("credencial AWS",
     re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("chave de cifra GeneXus",
     re.compile(r"""['"]?(?:GX_?CRYPTO_?KEY|CryptoKey|SiteKey|SessionKey)['"]?\s*[:=]\s*"""
                r"""['"]([A-Za-z0-9+/=_\-]{8,80})['"]""", re.I)),
    ("string de conexao",
     re.compile(r"((?:Data\s*Source|Server)\s*=[^'\"\n]{3,80};[^'\"\n]{0,160}?"
                r"(?:Password|Pwd)\s*=[^'\"\n;]{1,60})", re.I)),
]

RX_INTERNAL_HOST = re.compile(
    r"\b(?:https?://)?(?:"
    r"(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|[\w-]+\.(?:local|internal|intranet|corp|lan|test|dev|homolog|hml|qa|staging)"
    r"(?:\.[\w-]+)*"
    r")(?::\d{2,5})?\b", re.I)

RX_SOURCEMAP = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)")

# Nome de objeto citado em chamada do runtime GeneXus
RX_GX_CALL = [
    re.compile(r"""gx\.ajax\.(?:executeCmpEvent|callAjax|requestSubmit|post|get)\s*\(\s*['"]([\w]{3,40})['"]""", re.I),
    re.compile(r"""gx\.(?:fn|evt|O)\.\w+\s*\(\s*['"]([\w]{3,40})['"]""", re.I),
    re.compile(r"""['"](?:GXObjectName|ObjectName|gxObject)['"]\s*:\s*['"]([\w]{3,40})['"]""", re.I),
    re.compile(r"""\bgxObjectName\s*=\s*['"]([\w]{3,40})['"]""", re.I),
]


def classify(literals: Iterable[str]) -> Dict[str, List[str]]:
    """Separa os literais em caminhos, rotas com pista de GeneXus e hosts internos."""
    paths: Set[str] = set()
    routes: Set[str] = set()
    hosts: Set[str] = set()
    for lit in literals:
        v = lit.strip()
        if not v or len(v) > 200:
            continue
        if RX_ROUTE_HINT.search(v):
            routes.add(v)
        if RX_PATHISH.match(v):
            paths.add(v)
        m = RX_INTERNAL_HOST.search(v)
        if m and not v.startswith("/"):
            hosts.add(m.group(0))
    return {"paths": sorted(paths), "routes": sorted(routes), "hosts": sorted(hosts)}


def secrets(code: str) -> List[Tuple[str, str, str]]:
    """Devolve (rotulo, valor mascarado, trecho) para cada segredo encontrado."""
    code = strip_comments(code)
    found: List[Tuple[str, str, str]] = []
    seen: Set[str] = set()
    for label, rx in SECRET_RX:
        for m in rx.finditer(code):
            val = m.group(1) if m.lastindex else m.group(0)
            if not val or val in seen:
                continue
            # descarta placeholder obvio
            low = val.lower()
            if any(p in low for p in ("your", "xxxx", "changeme", "example",
                                      "placeholder", "todo", "null", "undefined",
                                      "{{", "${")):
                continue
            seen.add(val)
            keep = 3 if len(val) > 10 else 0
            masked = val[:keep] + "*" * min(len(val) - keep, 14)
            snippet = code[max(0, m.start() - 70):m.end() + 70].replace("\n", " ")
            snippet = snippet.replace(val, masked)
            found.append((label, masked, snippet[:260]))
    return found


def gx_object_names(code: str) -> List[str]:
    """Nomes de objeto citados em chamada do runtime."""
    code = strip_comments(code)
    names: Dict[str, int] = {}
    for rx in RX_GX_CALL:
        for m in rx.finditer(code):
            nm = m.group(1)
            if nm and 2 < len(nm) <= 40:
                names[nm] = names.get(nm, 0) + 1
    return sorted(names, key=lambda n: -names[n])


def sourcemap_url(code: str) -> Optional[str]:
    m = RX_SOURCEMAP.search(code[-4000:] or "")
    if m:
        return m.group(1).strip()
    m = RX_SOURCEMAP.search(code[:MAX_SCAN])
    return m.group(1).strip() if m else None

"""
GXHunter :: core.wordlist
Carga de wordlists e geracao de candidatos de objeto GeneXus.

Em vez de carregar uma lista estatica gigante, o GXHunter cruza os prefixos da
convencao do GeneXus (H, W, WW, P, A, BC) com nomes de entidade de negocio. E,
durante a varredura, cruza tambem com os nomes que ele mesmo confirmou no alvo:
se existe HCLIENTE, a aplicacao provavelmente tem WWCLIENTE e PRCLIENTE.
"""

from __future__ import annotations

import os
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

WL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      "wordlists")

# Prefixos da convencao GeneXus, do mais ao menos comum.
PREFIXES_FULL = ["H", "W", "WW", "WP", "P", "PR", "A", "BC", "SD", "V", "R"]
PREFIXES_FAST = ["H", "W", "WW", "P"]

# Sufixos frequentes em telas geradas
SUFFIXES = ["", "List", "Detail", "Edit", "View", "Grid", "Cad", "Consulta", "Rel"]


def _read(name: str) -> List[str]:
    path = os.path.join(WL_DIR, name)
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


def load_pairs(name: str) -> List[Tuple[str, str]]:
    """Le wordlist no formato `valor|rotulo`."""
    pairs = []
    for line in _read(name):
        if "|" in line:
            v, _, lab = line.partition("|")
            pairs.append((v.strip(), lab.strip()))
        else:
            pairs.append((line, ""))
    return pairs


def load_list(name: str) -> List[str]:
    return [v for v, _ in load_pairs(name)]


def load_user_wordlist(path: Optional[str]) -> List[str]:
    if not path:
        return []
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                out.append(line.split("|")[0].strip())
    return out


# --------------------------------------------------------------------------- #
# Geracao de candidatos
# --------------------------------------------------------------------------- #

def generate_object_names(
    entities: Sequence[str],
    *,
    prefixes: Sequence[str] = PREFIXES_FAST,
    suffixes: Sequence[str] = ("",),
    include_bare: bool = True,
) -> List[str]:
    """Cruza prefixos x entidades x sufixos, sem duplicar."""
    seen = set()
    out: List[str] = []

    def push(n: str) -> None:
        k = n.upper()
        if k not in seen and 2 < len(n) <= 48:
            seen.add(k)
            out.append(n)

    for ent in entities:
        ent = ent.strip()
        if not ent:
            continue
        if include_bare:
            push(ent)
        for p in prefixes:
            for s in suffixes:
                push(f"{p}{ent}{s}")
    return out


def siblings_from_discovered(discovered: Iterable[str],
                             prefixes: Sequence[str] = PREFIXES_FULL) -> List[str]:
    """
    A partir dos objetos ja confirmados, deriva irmaos:
    HCLIENTE confirmado -> WCLIENTE, WWCLIENTE, PRCLIENTE, BCCLIENTE, HCLIENTELIST...
    """
    roots = set()
    for name in discovered:
        n = name.strip()
        if not n:
            continue
        for p in sorted(prefixes, key=len, reverse=True):
            if n.upper().startswith(p.upper()) and len(n) > len(p):
                roots.add(n[len(p):])
                break
        else:
            roots.add(n)
    out = []
    seen = {d.upper() for d in discovered}
    for root in roots:
        if len(root) < 3:
            continue
        for p in prefixes:
            for s in ("", "List", "Detail", "Adm", "Admin", "Rel", "Export"):
                cand = f"{p}{root}{s}"
                if cand.upper() not in seen:
                    seen.add(cand.upper())
                    out.append(cand)
    return out


# Extracao de nomes de objeto a partir de HTML/JS do alvo ---------------------

RX_OBJECT = [
    # java: /servlet/com.empresa.pacote.wobjeto
    re.compile(r"/servlet/([A-Za-z0-9_.]+\.)?([A-Za-z_][A-Za-z0-9_]{2,40})\b"),
    # .net: /WOBJETO.aspx
    re.compile(r"[\"'/]([A-Za-z_][A-Za-z0-9_]{2,40})\.aspx\b", re.I),
    # rest: /rest/Objeto
    re.compile(r"/rest/([A-Za-z_][A-Za-z0-9_]{2,40})\b"),
    # chamadas no js gerado
    re.compile(r"gx\.ajax\.(?:executeCmp|callAjax)\w*\(\s*[\"']([A-Za-z0-9_]{3,40})[\"']", re.I),
    re.compile(r"[\"'](?:\.\./)?([A-Za-z_][A-Za-z0-9_]{2,40})\.(?:svc|asmx|jsp)\b", re.I),
    re.compile(r"GXObjectName\s*[:=]\s*[\"']([A-Za-z0-9_]{3,40})[\"']", re.I),
]

RX_JAVA_PACKAGE = [
    re.compile(r"/servlet/((?:[a-z][a-z0-9_]*\.){1,6})[A-Za-z_][A-Za-z0-9_]*"),
    re.compile(r"\b((?:com|br|ar|uy|org|net|app)\.(?:[a-z0-9_]+\.){1,5})(?:GXcfg|GXApplication)\b"),
    re.compile(r"at ((?:[a-z][a-z0-9_]*\.){2,6})[A-Za-z_][A-Za-z0-9_]*\.(?:webExecute|execute)"),
]

NOISE = {
    "WEB", "INF", "META", "CSS", "JS", "IMG", "PNG", "JPG", "GIF", "SVG", "ICO",
    "HTML", "HTM", "JSON", "XML", "TXT", "WOFF", "TTF", "EOT", "MAP",
    "HTTP", "HTTPS", "WWW", "COM", "ORG", "NET", "VAR", "FUNCTION", "RETURN",
    "GXRES", "GXWEBRESOURCES", "STATIC", "PUBLIC", "ASSETS", "FONTS", "IMAGES",
    "JQUERY", "BOOTSTRAP", "ANGULAR", "REACT", "NULL", "TRUE", "FALSE",
}


def extract_objects(text: str) -> List[str]:
    """Extrai nomes plausiveis de objeto GeneXus de HTML/JS."""
    found: Dict[str, int] = {}
    for rx in RX_OBJECT:
        for m in rx.finditer(text or ""):
            name = m.group(m.lastindex or 1)
            if not name:
                continue
            name = name.strip(". /")
            if "." in name:
                name = name.split(".")[-1]
            u = name.upper()
            if u in NOISE or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                continue
            if len(name) < 3 or len(name) > 40:
                continue
            found[name] = found.get(name, 0) + 1
    return sorted(found, key=lambda n: -found[n])


def extract_java_package(text: str) -> Optional[str]:
    """Descobre o pacote Java da aplicacao (prefixo dos servlets)."""
    counts: Dict[str, int] = {}
    for rx in RX_JAVA_PACKAGE:
        for m in rx.finditer(text or ""):
            pkg = m.group(1).strip(".")
            if pkg and 1 <= pkg.count(".") <= 6 and not pkg.startswith("com.genexus"):
                counts[pkg] = counts.get(pkg, 0) + 1
    if not counts:
        return None
    return max(counts, key=lambda k: counts[k])

"""
GXHunter :: modules
Registro dos modulos de scan, em ordem de fase.

Cada modulo expoe: NAME, TITLE, PHASE, ACTIVE_ONLY e run(ctx).
A ordem importa: fingerprint define o gerador, que define os templates de URL
do fuzzing; o fuzzing define os objetos, que definem os pontos de injecao.
"""

from __future__ import annotations

from types import ModuleType
from typing import Dict, List

from . import (access, assets, fingerprint, framework, gam, gxstate, injection,
               misconfig, objects, services)

ALL: List[ModuleType] = [
    fingerprint,   # 1: plataforma, gerador, versao, pacote
    framework,     # 2: caminhos do framework e arquivos de config
    assets,        # 3: JS, source map, robots.txt e afins
    objects,       # 4: fuzzing/enumeracao de objetos
    access,        # 5: controle de acesso por objeto
    gxstate,       # 6: GXState
    gam,           # 7: autenticacao GAM
    services,      # 8: REST e SOAP
    misconfig,     # 9: cabecalhos, cookies, transporte, erros
    injection,     # 10: SQLi, XSS, IDOR, open redirect (ativo)
]

BY_NAME: Dict[str, ModuleType] = {m.NAME: m for m in ALL}


def resolve(names: str) -> List[ModuleType]:
    """
    Resolve a selecao de modulos.
      'all'     -> todos
      'passive' -> todos menos os ACTIVE_ONLY
      'a,b,c'   -> apenas os nomeados
      '-a,-b'   -> todos menos os nomeados
    """
    sel = (names or "all").strip().lower()
    if sel in ("all", "todos", "*"):
        return list(ALL)
    if sel in ("passive", "passivo"):
        return [m for m in ALL if not m.ACTIVE_ONLY]
    parts = [p.strip() for p in sel.split(",") if p.strip()]
    excludes = [p[1:] for p in parts if p.startswith("-")]
    includes = [p for p in parts if not p.startswith("-")]
    unknown = [p for p in includes + excludes if p not in BY_NAME]
    if unknown:
        raise ValueError(f"modulo desconhecido: {', '.join(unknown)}. "
                         f"Disponiveis: {', '.join(BY_NAME)}")
    if includes:
        return [m for m in ALL if m.NAME in includes]
    return [m for m in ALL if m.NAME not in excludes]


def describe() -> List[Dict[str, object]]:
    return [{"name": m.NAME, "title": m.TITLE, "phase": m.PHASE,
             "active_only": m.ACTIVE_ONLY} for m in ALL]


__all__ = ["ALL", "BY_NAME", "resolve", "describe"]

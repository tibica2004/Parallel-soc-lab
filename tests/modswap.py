"""Faza 24: inlocuirea unui modul din pachet cu un fals in teste.

Modulele din elasticlab/ importa intre ele pe calea din pachet, fie `from elasticlab.tier1.fast_path
import build_fast_path` (cauta in sys.modules), fie `from elasticlab.tier1 import fast_path` (cauta
atributul pachetului parinte). swap_module pune falsul in ambele locuri; monkeypatch le reface la
sfarsitul testului. Faza 30: testele folosesc doar numele din pachet (fara fisierele subtiri)."""
from __future__ import annotations

import importlib
import sys


def swap_module(monkeypatch, name: str, fake: object) -> None:
    monkeypatch.setitem(sys.modules, name, fake)
    parent, _, child = name.rpartition(".")
    if parent:
        monkeypatch.setattr(importlib.import_module(parent), child, fake, raising=False)

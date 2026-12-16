"""Capa no determinista: redacta y propone, nunca decide; acotada en gasto y a prueba de fallas."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from triage import llm
from triage.engine import run

DATA = Path(__file__).resolve().parent.parent / "data"


class FakeClient:
    def __init__(self, contenido=None, falla=False):
        self.contenido, self.falla, self.llamadas, self.ultimo = contenido, falla, 0, None
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.llamadas += 1
        self.ultimo = kw
        if self.falla:
            raise TimeoutError("sin red")
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=self.contenido))],
                               usage=SimpleNamespace(prompt_tokens=400, completion_tokens=120))


@pytest.fixture()
def ia(monkeypatch):
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://ejemplo.cognitiveservices.azure.com/")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "triage-gpt-5-4-mini")
    yield
    llm.set_for_tests()


def _f(prio="P1"):
    return next(f for f in run(DATA)["hallazgos"] if f["prioridad"] == prio)


def test_redacta_con_hechos_y_cachea(ia):
    f = _f()
    c = FakeClient(json.dumps({"sustento": f'Queda en {f["prioridad"]} porque la app es tier 1.',
                               "hipotesis": ["¿Hay otra ruta interna sin el control?"]}))
    llm.set_for_tests(c)
    r = llm.redactar(f)
    assert r["estado"] == "ok" and r["hipotesis"] and not r["desde_cache"]
    enviado = json.loads(c.ultimo["messages"][1]["content"])
    assert enviado["prioridad"] == f["prioridad"] and "locations" not in enviado  # solo hechos, sin código
    assert llm.redactar(f)["desde_cache"] and c.llamadas == 1


def test_descarta_si_menciona_otra_prioridad(ia):
    f = _f()
    llm.set_for_tests(FakeClient(json.dumps({"sustento": "Debería ser P4, no es grave.", "hipotesis": []})))
    r = llm.redactar(f)
    assert r["estado"] == "descartado" and llm.estado()["descartados"] == 1


def test_solo_p1_p2_y_tope_diario(ia, monkeypatch):
    c = FakeClient(json.dumps({"sustento": "ok", "hipotesis": []}))
    llm.set_for_tests(c)
    assert llm.redactar(_f("P4"))["estado"] == "no_aplica" and c.llamadas == 0
    monkeypatch.setenv("LLM_MAX_LLAMADAS_DIA", "0")
    assert llm.redactar(_f("P1"))["estado"] == "tope" and c.llamadas == 0


def test_falla_del_modelo_no_rompe_nada(ia):
    llm.set_for_tests(FakeClient(falla=True))
    r = llm.redactar(_f())
    assert r["estado"] == "error" and llm.estado()["errores"] == 1


def test_sin_configuracion_queda_inactiva(monkeypatch):
    monkeypatch.delenv("AZURE_OPENAI_ENDPOINT", raising=False)
    assert llm.redactar(_f())["estado"] == "inactivo" and not llm.enabled()

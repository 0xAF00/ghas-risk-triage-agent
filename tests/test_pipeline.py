from pathlib import Path

from triage.ingest import load_alerts
from triage.kb import load_kb
from triage.outputs import build_results
from triage.pipeline import normalize, process

DATA = Path(__file__).resolve().parent.parent / "data"


def _run():
    kb = load_kb(DATA)
    alerts = load_alerts(DATA / "findings")
    findings = process(normalize(alerts, kb), kb)
    return alerts, {f["id"]: f for f in findings}, build_results(alerts, findings, kb, DATA, "determinista")


def test_normaliza_dedup_y_agrupa():
    alerts, f, _ = _run()
    assert len(alerts) == 18 and len(f) == 16
    assert f["CQ-101"]["refs"] == ["CQ-101", "MD-201"]          # CodeQL + MDASH = 1 hallazgo
    assert set(f["CQ-109"]["repos"]) == {"pagos-lib-commons", "pagos-worker"}  # misma causa raíz


def test_pisos():
    _, f, _ = _run()
    assert f["DB-301"]["piso"] == "PISO-KEV-INTERNET" and f["DB-301"]["prioridad"] == "P1"
    assert f["SS-401"]["piso"] == "PISO-SECRETO-VALIDO" and f["SS-401"]["prioridad"] == "P1"
    assert not f["DB-301"]["debate"]                            # los pisos no pasan por el debate


def test_ruta_alterna_niega_credito():
    _, f, _ = _run()
    assert f["CQ-101"]["prioridad"] == "P1"                     # NetworkPolicy ausente en APP-PAGOS
    assert f["CQ-102"]["prioridad"] == "P2"                     # mismo control, ruta única: crédito


def test_modo_registro_y_evidencia_vencida_no_dan_credito():
    _, f, _ = _run()
    assert not f["CQ-103"]["creditos"][0]["elegible"]           # WAF XSS en modo registro
    assert not f["CQ-106"]["creditos"][0]["elegible"]           # evidencia vencida


def test_sin_onboarding_sin_credito():
    _, f, _ = _run()
    assert f["CQ-111"]["app_id"] is None and not f["CQ-111"]["creditos"]


def test_modo_sombra_sin_bajadas_criticas():
    _, _, r = _run()
    assert r["sombra"]["bajadas_incorrectas_p1p2"] == 0

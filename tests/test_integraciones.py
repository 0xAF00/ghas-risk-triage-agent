from pathlib import Path

from triage.engine import diff, run

DATA = Path(__file__).resolve().parent.parent / "data"


def _by_id(r):
    return {f["id"]: f for f in r["hallazgos"]}


def test_linea_base_no_cambia_con_integraciones():
    r = run(DATA)
    assert r["kpis"]["suben"] == 6 and r["kpis"]["bajan"] == 3
    assert r["sombra"]["bajadas_incorrectas_p1p2"] == 0
    f = _by_id(r)
    assert f["CQ-101"]["mdash"]["veredicto"] == "confirmado"
    assert any("MDASH lo reprodujo" in t["texto"] for t in f["CQ-101"]["debate"] if t["rol"] == "Atacante")
    assert r["integraciones"]["perception"]["hallazgos_con_drift"] == 0


def test_mdash_scan_agrega_unicos_y_no_baja_lo_no_alcanzable():
    base, r = run(DATA), run(DATA, ["mdash_scan"])
    nuevos = {c["id"] for c in diff(base, r) if c["nuevo"]}
    assert nuevos == {"MD-202", "MD-203"}
    f = _by_id(r)
    assert "MD-204" in f["CQ-107"]["refs"] and f["CQ-107"]["revision_fp"]
    assert f["CQ-107"]["prioridad"] == _by_id(base)["CQ-107"]["prioridad"]   # "no alcanzable" no baja prioridad


def test_perception_drift_usa_peor_caso_y_corrige_desacuerdo():
    r = run(DATA, ["perception_drift"])
    f = _by_id(r)
    assert f["DB-302"]["exposicion"] == "internet" and f["DB-302"]["drift"]
    assert f["DB-302"]["prioridad"] == "P3"                                  # coincide con el analista
    assert f["DB-302"]["tier"] == 3                                          # el tier no lo cambia el agente
    assert r["sombra"]["coincidencia_exacta"] > run(DATA)["sombra"]["coincidencia_exacta"]

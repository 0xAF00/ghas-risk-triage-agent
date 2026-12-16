"""Casos 2025-2026: se cargan solo en memoria y respetan pisos, tope de crédito y evidencia vigente."""
from pathlib import Path

from triage.engine import run

DATA = Path(__file__).resolve().parent.parent / "data"


def _f(scenarios):
    return {f["id"]: f for f in run(DATA, scenarios)["hallazgos"]}


def test_linea_base_intacta_sin_el_paquete():
    assert not any(i.startswith("CX-") for i in _f([]))


def test_casos_suben_bajan_y_se_mantienen():
    f = _f(["casos_2025_2026"])
    mov = {i: (x["prioridad_antes"], x["prioridad"]) for i, x in f.items() if i.startswith("CX-")}
    assert mov == {
        "CX-501": ("P1", "P1"), "CX-502": ("P1", "P1"), "CX-503": ("P2", "P1"), "CX-504": ("P3", "P2"),
        "CX-505": ("P2", "P1"), "CX-506": ("P1", "P1"), "CX-507": ("P1", "P3"), "CX-508": ("P2", "P3"),
        "CX-509": ("P2", "P3"),
    }
    assert f["CX-501"]["piso"] == "PISO-KEV-INTERNET" and not f["CX-501"]["debate"]   # el WAF probado no compra tiempo
    assert f["CX-505"]["kev"] and f["CX-505"]["piso"] is None                           # KEV interno: sube por contexto, no por piso


def test_modo_registro_y_evidencia_vencida_sin_credito():
    f = _f(["casos_2025_2026"])
    assert any(b["id"] == "BYP-MODO" for b in f["CX-502"]["creditos"][0]["bypasses"])
    assert any(b["id"] == "BYP-EVIDENCIA-VENCIDA" for b in f["CX-506"]["creditos"][0]["bypasses"])


def test_control_corregido_da_un_nivel_y_netpol_refuta_ruta():
    f = _f(["cf_nextmw_bloqueo", "apim_soap_reprueba"])          # implican el paquete
    # pol v3: el crédito que baja un candidato P1 espera validación específica (purple o MDASH real)
    assert f["CX-502"]["prioridad"] == "P1" and f["CX-506"]["prioridad"] == "P1"
    assert f["CX-502"]["validacion_pendiente"]["control"] and f["CX-506"]["validacion_pendiente"]
    byp = f["CX-506"]["creditos"][0]["bypasses"]
    assert any(b["id"] == "BYP-RUTA-ALTERNA" and b["refutado"] for b in byp)


def test_impacto_marca_supuestos():
    r = run(DATA, ["casos_2025_2026"])
    i = r["impacto"]
    assert {x["id"] for x in i["p1_subestimados"]} >= {"CX-503", "CX-505"}
    assert i["supuestos"]["costo_hora_usd"] > 0 and i["dias_exposicion_evitados"] > 0

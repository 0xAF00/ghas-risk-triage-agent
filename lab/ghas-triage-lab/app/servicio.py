"""Servicio de laboratorio VULNERABLE A PROPÓSITO para probar el agente de priorización de GHAS.

NO DESPLEGAR NI REUTILIZAR. Cada endpoint contiene una vulnerabilidad conocida para que CodeQL genere
alertas reales. No contiene datos ni código del banco.
"""
import os
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)
BASE = "/srv/reportes"


@app.route("/clientes")
def buscar_cliente():
    # CWE-89: consulta SQL armada con texto del usuario
    doc = request.args.get("documento", "")
    con = sqlite3.connect("clientes.db")
    filas = con.execute(f"SELECT nombre, email FROM clientes WHERE documento = '{doc}'").fetchall()
    return {"clientes": filas}


@app.route("/diagnostico")
def diagnostico():
    # CWE-78: comando del sistema con texto del usuario
    host = request.args.get("host", "localhost")
    salida = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"salida": salida.stdout}


@app.route("/vista-previa")
def vista_previa():
    # CWE-918: el servidor pide una URL que elige el usuario
    url = request.args.get("url", "")
    r = requests.get(url, timeout=5)
    return {"estado": r.status_code, "largo": len(r.content)}


@app.route("/descargas")
def descargar():
    # CWE-22: ruta de archivo construida con texto del usuario
    nombre = request.args.get("archivo", "")
    with open(os.path.join(BASE, nombre), encoding="utf-8") as fh:
        return {"contenido": fh.read()}


if __name__ == "__main__":
    app.run()

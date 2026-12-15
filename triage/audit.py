"""Auditoría de decisiones del agente: JSONL encadenado por hash, en archivo local o en Blob inmutable.

- Local (por defecto): `out/audit-webhook.jsonl`.
- Azure: si existe `AUDIT_STORAGE_ACCOUNT`, escribe un append blob por día en el contenedor
  `AUDIT_CONTAINER` (por defecto `audit`), que tiene política WORM con escrituras de anexado protegidas.
  Autentica con Managed Identity (`DefaultAzureCredential` + `AZURE_CLIENT_ID`); la cuenta no acepta
  claves compartidas.

Cada registro lleva `hash_previo` y `hash`: si alguien altera o borra una línea, la cadena se rompe y la
verificación (`verify_chain`) lo detecta, además del bloqueo WORM del almacenamiento.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

GENESIS = "0" * 64


def _digest(record: dict) -> str:
    body = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def verify_chain(lines: list[str]) -> bool:
    prev = None
    for line in lines:
        rec = json.loads(line)
        h = rec.pop("hash")
        if prev is not None and rec["hash_previo"] != prev:
            return False
        if _digest(rec) != h:
            return False
        prev = h
    return True


class _LocalSink:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        lines = self.path.read_text(encoding="utf-8").splitlines()
        return json.loads(lines[-1])["hash"] if lines else GENESIS

    def append(self, line: str) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)

    def where(self) -> str:
        return str(self.path)

    def read_recent(self, days: int) -> list[str]:
        return self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []


class _BlobSink:
    def __init__(self, account: str, container: str) -> None:
        from azure.identity import DefaultAzureCredential
        from azure.storage.blob import BlobServiceClient

        svc = BlobServiceClient(f"https://{account}.blob.core.windows.net", credential=DefaultAzureCredential())
        self.container = svc.get_container_client(container)
        self.account = account

    def _blob(self):
        return self.container.get_blob_client(datetime.now(timezone.utc).strftime("%Y/%m/%d") + ".jsonl")

    def last_hash(self) -> str:
        blob = self._blob()
        if not blob.exists():
            blob.create_append_blob()
            return GENESIS
        size = blob.get_blob_properties().size
        if not size:
            return GENESIS
        tail = blob.download_blob(offset=max(0, size - 16384)).readall().decode("utf-8")
        return json.loads(tail.strip().splitlines()[-1])["hash"]

    def append(self, line: str) -> None:
        blob = self._blob()
        if not blob.exists():
            blob.create_append_blob()
        blob.append_block(line.encode("utf-8"))

    def where(self) -> str:
        return f"https://{self.account}.blob.core.windows.net/{self.container.container_name}"

    def read_recent(self, days: int) -> list[str]:
        lines: list[str] = []
        today = datetime.now(timezone.utc)
        for d in range(days - 1, -1, -1):  # del más antiguo al más reciente
            name = (today - timedelta(days=d)).strftime("%Y/%m/%d") + ".jsonl"
            blob = self.container.get_blob_client(name)
            if blob.exists():
                lines += blob.download_blob().readall().decode("utf-8").splitlines()
        return lines


class AuditLog:
    def __init__(self, root: Path) -> None:
        account = os.environ.get("AUDIT_STORAGE_ACCOUNT")
        self.sink = (_BlobSink(account, os.environ.get("AUDIT_CONTAINER", "audit")) if account
                     else _LocalSink(Path(os.environ.get("AUDIT_LOCAL_PATH", root / "out" / "audit-webhook.jsonl"))))
        self._lock = threading.Lock()
        self._prev: str | None = None

    def write(self, record: dict) -> dict:
        with self._lock:
            if self._prev is None:
                self._prev = self.sink.last_hash()
            rec = {"ts": datetime.now(timezone.utc).isoformat(), **record, "hash_previo": self._prev}
            rec["hash"] = _digest(rec)
            self.sink.append(json.dumps(rec, ensure_ascii=False, sort_keys=True, default=str) + "\n")
            self._prev = rec["hash"]
            return rec

    def where(self) -> str:
        return self.sink.where()

    def recent(self, days: int = 7) -> list[dict]:
        """Registros de los últimos días, del más antiguo al más reciente (solo lectura)."""
        return [json.loads(x) for x in self.sink.read_recent(days) if x.strip()]


def decision_record(finding: dict, alert: dict, politica: str, delivery: str | None) -> dict:
    """Lo que Auditoría necesita para reconstruir la decisión sin volver a correr el agente."""
    return {
        "evento": "priorizacion", "delivery": delivery, "alerta": alert["ref"], "hallazgo": finding["id"],
        "repo_github": alert.get("repo_github"), "app_id": finding.get("app_id"), "politica": politica,
        "severidad_ghas": finding["severity"], "prioridad_ghas": finding["prioridad_antes"],
        "prioridad": finding["prioridad"], "sla_dias": finding["sla_dias"], "piso": finding["piso"],
        "creditos": [{k: c[k] for k in ("control", "elegible", "niveles")} for c in finding["creditos"]],
        "sustento": finding["sustento"], "aprobador": None,
        # La alerta normalizada permite reconstruir el feed tras un reinicio sin volver a pedirla a GitHub.
        "alerta_datos": {k: v for k, v in alert.items() if k != "validacion"},
    }

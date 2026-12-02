"""CLI del MVP.

  python -m triage run  --data data --out out [--llm foundry]
  python -m triage demo --out out           # genera out/demo.html con los resultados embebidos
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import run
from .llm import maybe_writer
from .outputs import write_outputs

ROOT = Path(__file__).resolve().parent.parent


def cmd_run(args) -> dict:
    writer = maybe_writer(args.llm)
    results = run(Path(args.data), modo="foundry" if writer else "determinista")
    if writer:
        for f in results["hallazgos"]:
            f["sustento_llm"] = writer.rationale(f)
    for p in write_outputs(results, Path(args.out)):
        print(f"escrito: {p}")
    k = results["kpis"]
    s = results["sombra"]
    print(f'{results["meta"]["alertas_recibidas"]} alertas → {results["meta"]["hallazgos"]} hallazgos · '
          f'suben {k["suben"]}, bajan {k["bajan"]}, por piso {k["por_piso"]}, con crédito {k["con_credito"]} · '
          f'sombra: {s["coincidencia_exacta"]:.0%} exacta, bajadas incorrectas P1/P2 = {s["bajadas_incorrectas_p1p2"]}')
    return results


def cmd_demo(args) -> None:
    out = Path(args.out)
    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    tpl = (ROOT / "web" / "template.html").read_text(encoding="utf-8")
    payload = json.dumps(results, ensure_ascii=False).replace("</", "<\\/")
    html = tpl.replace("/*__RESULTS__*/null", payload).replace("/*__LIVE__*/false", "false")
    (out / "demo.html").write_text(html, encoding="utf-8")
    print(f"escrito: {out / 'demo.html'}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="triage", description="Agente de priorización contextual de GHAS — MVP")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--data", default=str(ROOT / "data"))
    r.add_argument("--out", default=str(ROOT / "out"))
    r.add_argument("--llm", choices=["none", "foundry"], default="none")
    d = sub.add_parser("demo")
    d.add_argument("--out", default=str(ROOT / "out"))
    args = ap.parse_args(argv)
    cmd_run(args) if args.cmd == "run" else cmd_demo(args)


if __name__ == "__main__":
    main()

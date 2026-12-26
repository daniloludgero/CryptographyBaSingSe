#!/usr/bin/env python3
"""
Gera os vetores KAT congelados de RSD-S v5.3 (`testes/vetores_v53.json`).

Reaproveita as mesmas entradas (x, y, s, n_sess, rounds) dos vetores da v5.2 e
recalcula todas as saídas, que mudam por causa da correção estrutural da v5.3:
escala de linhas da MDS (V53-M1).

Cada vetor é conferido bit a bit contra o núcleo C99 antes de ser escrito.
Sem o acerto, nada é gravado.

Uso:
    python3 ferramentas/gerar_vetores_v53.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "implementacao"))

from bandlimited_dual_key import BandlimitedDualKeyEngine  # noqa: E402
from rsd_s_v5_hardened import (  # noqa: E402
    R_V5,
    diffuse_rsd_s_v5,
    diffuse_rsd_s_v5_pre_sha,
    run_c_core_pre_sha,
    serialize_state_v5,
)

ORIGEM = ROOT / "testes" / "vetores_v52.json"
DESTINO = ROOT / "testes" / "vetores_v53.json"
C_SRC = ROOT / "implementacao" / "c_core" / "rsd_s_v5_ct.c"

NOTA = (
    "Vetores KAT congelados de RSD-S v5.3 verificados bit-a-bit entre Python e núcleo "
    "C99 AVX2; protótipo experimental conforme especificacao/RESTRICOES_DE_PROJETO.md. "
    "As saídas diferem das da v5.2 por causa da correção estrutural V53-M1 (escala de "
    "linhas da MDS)."
)


def main() -> int:
    antigo = json.loads(ORIGEM.read_text(encoding="utf-8"))
    engine = BandlimitedDualKeyEngine()

    with tempfile.TemporaryDirectory(prefix="rsd_v53_kat_") as tmp:
        so_path = Path(tmp) / "lib_rsd_v53_kat.so"
        subprocess.run(
            ["gcc", "-O3", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             str(C_SRC), "-o", str(so_path)],
            check=True,
        )

        vetores = []
        for v in antigo["vectors"]:
            x, y = int(v["x"]), int(v["y"])
            s = bytes.fromhex(v["s_hex"])
            n_sess, rounds = int(v["n_sess"]), int(v["rounds"])

            st_py = diffuse_rsd_s_v5_pre_sha(x, y, s, n_sess, rounds=rounds)
            rc, st_c = run_c_core_pre_sha(so_path, x, y, s, n_sess, rounds=rounds)
            if rc != 0 or not np.array_equal(st_py, st_c):
                print(f"FALHA de paridade Python/C99 no vetor {v['name']!r}", file=sys.stderr)
                return 1

            novo = {
                "name": v["name"],
                "x": v["x"],
                "y": v["y"],
                "s_hex": v["s_hex"],
                "n_sess": v["n_sess"],
                "rounds": rounds,
                "pre_sha_hex": serialize_state_v5(st_py).hex(),
                "output_256_hex": diffuse_rsd_s_v5(x, y, s, n_sess, rounds=rounds,
                                                   output_bytes=32).hex(),
                "output_512_hex": diffuse_rsd_s_v5(x, y, s, n_sess, rounds=rounds,
                                                   output_bytes=64).hex(),
            }
            if rounds == R_V5:
                pub = engine.refactor_public_output(x, y, s, n_sess)
                if "s_priv_state" in pub:
                    print("FALHA: s_priv_state exposto [RT-F2-03]", file=sys.stderr)
                    return 1
                if not engine.verify_public_output(x, y, s, n_sess, pub["y_pub_bytes"]):
                    print(f"FALHA de verify_public_output em {v['name']!r}", file=sys.stderr)
                    return 1
                novo.update(
                    dual_key_y_pub_bytes_hex=pub["y_pub_bytes"].hex(),
                    dual_key_y_pub_z65537_hex=pub["y_pub_z65537_bytes"].hex(),
                    dual_key_digest_256_hex=pub["y_pub_digest_256"].hex(),
                    dual_key_digest_512_hex=pub["y_pub_digest_512"].hex(),
                )
            vetores.append(novo)
            print(f"  {v['name']:<32} conferido Python == C99")

    doc = {
        "schema_version": antigo["schema_version"],
        "primitive": "RSD-S v5.3",
        "remediations_active": antigo["remediations_active"] + ["V53-M1"],
        "note": NOTA,
        "vectors": vetores,
    }
    DESTINO.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\n{len(vetores)} vetores escritos em {DESTINO.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

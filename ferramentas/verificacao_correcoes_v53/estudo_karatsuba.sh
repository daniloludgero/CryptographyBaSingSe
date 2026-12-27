#!/usr/bin/env bash
# Karatsuba diádico em lote para a camada MDS: paridade, ganho da camada, e
# quanto a camada pesa no núcleo (por ablação).
#
# Uso: ./estudo_karatsuba.sh [cpu]
set -euo pipefail
CPU="${1:-1}"
AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

echo "# camada MDS: base de bits (1 bloco) contra Karatsuba (lote de 16)" >&2
gcc -O3 -mavx2 -o "$TMP/kara" "$AQUI/karatsuba_diadico_lote.c"
taskset -c "$CPU" "$TMP/kara"

echo "# quanto a camada MDS pesa no núcleo: ablação pela identidade" >&2
python3 - "$RAIZ" "$TMP" <<'PY'
import io, sys
raiz, tmp = sys.argv[1], sys.argv[2]
t = io.open(f"{raiz}/implementacao/c_core/rsd_s_v5_ct.c", encoding="utf-8").read()
ini = t.index("static void mds_mult_ct(const uint16_t in_vec[RSD_W], uint16_t out_vec[RSD_W]) {")
fim = t.index("static void single_round_ct(")
nova = ("static void mds_mult_ct(const uint16_t in_vec[RSD_W], uint16_t out_vec[RSD_W]) {\n"
        "    /* ABLACAO: identidade. So para medir o peso da camada MDS.\n"
        "       Nao e uma variante valida da cifra. */\n"
        "    for (int i = 0; i < RSD_W; ++i) out_vec[i] = in_vec[i];\n}\n\n")
io.open(f"{tmp}/sem_mds.c", "w", encoding="utf-8").write(t[:ini] + nova + t[fim:])
PY
gcc -O3 -mavx2 -o "$TMP/b_com" "$RAIZ/ferramentas/medicao_v53/bench_core.c" "$RAIZ/implementacao/c_core/rsd_s_v5_ct.c"
gcc -O3 -mavx2 -o "$TMP/b_sem" "$RAIZ/ferramentas/medicao_v53/bench_core.c" "$TMP/sem_mds.c"
for _ in 1 2 3; do
  taskset -c "$CPU" "$TMP/b_com" 8 20000 21
  taskset -c "$CPU" "$TMP/b_sem" 8 20000 21
done

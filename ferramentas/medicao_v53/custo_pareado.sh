#!/usr/bin/env bash
# Custo da v5.3 contra a v5.2 na MESMA máquina e com a MESMA compilação.
# A v5.2 é lida do ramo `main`. 8 passes intercalados de 21 repetições, CPU fixa.
# Uso: ferramentas/medicao_v53/custo_pareado.sh [cpu_fixa] [pasta_de_saida]
# Requisitos: gcc, git, python3. Leva cerca de 2 minutos. Rode com a máquina livre.
set -euo pipefail
CPU="${1:-2}"; AQUI="$(cd "$(dirname "$0")" && pwd)"; RAIZ="$(cd "$AQUI/../.." && pwd)"
SAIDA="${2:-$RAIZ/resultados/v5_3}"; TMP="$(mktemp -d)"; mkdir -p "$SAIDA"
git -C "$RAIZ" show main:implementacao/c_core/rsd_s_v5_ct.c > "$TMP/v52.c"
cp "$RAIZ/implementacao/c_core/rsd_s_v5_ct.c" "$TMP/v53.c"
for v in v52 v53; do gcc -O3 -mavx2 -I"$RAIZ/implementacao/c_core" "$AQUI/bench_core.c" "$TMP/$v.c" -o "$TMP/b_$v"; done
: > "$SAIDA/custo_v52_vs_v53.jsonl"
for p in 1 2 3 4 5 6 7 8; do for v in v52 v53; do for r in 8 4; do
  echo "{\"passe\":$p,\"versao\":\"$v\",\"r\":$r,\"x\":$(taskset -c "$CPU" "$TMP/b_$v" $r 4000 21)}" >> "$SAIDA/custo_v52_vs_v53.jsonl"
done; done; done
python3 - "$SAIDA" <<'PY' | tee "$SAIDA/custo_v52_vs_v53.txt"
import json, statistics as st, sys
d = [json.loads(l) for l in open(sys.argv[1] + "/custo_v52_vs_v53.jsonl")]
print("Mesma maquina, mesma compilacao (-O3 -mavx2), CPU fixa, 8 passes intercalados de 21 repeticoes")
print("versao     R   mediana us   minimo us   cpb (mediana)")
for r in (8, 4):
    res = {}
    for v in ("v52", "v53"):
        xs = [e["x"] for e in d if e["versao"] == v and e["r"] == r]
        res[v] = (st.median(x["us_median"] for x in xs), min(x["us_min"] for x in xs), st.median(x["cpb_median"] for x in xs))
        print(f"{v:6} {r:6} {res[v][0]:12.2f} {res[v][1]:11.2f} {res[v][2]:11.0f}")
    print(f"  custo da v5.3 em {r}R: {100*(res['v53'][0]/res['v52'][0]-1):+.1f}% pela mediana, {100*(res['v53'][1]/res['v52'][1]-1):+.1f}% pelo minimo")
PY

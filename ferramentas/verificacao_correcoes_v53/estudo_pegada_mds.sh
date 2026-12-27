#!/usr/bin/env bash
# Estudo da pegada de cache da tabela MDS (metade do achado RT-F2-06).
#
# Compara o núcleo publicado (CAUCHY_BIT_BASIS de 32 KiB) com a variante de
# pegada reduzida (CAUCHY_COL de 2 KiB, potências derivadas por duplicação em
# registrador). Três medições: paridade bit a bit, latência do núcleo, e
# atraso que cada um impõe ao conjunto de trabalho de quem chama.
#
# Uso: ./estudo_pegada_mds.sh [cpu]
set -euo pipefail
CPU="${1:-1}"
AQUI="$(cd "$(dirname "$0")" && pwd)"
RAIZ="$(cd "$AQUI/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "# compilando os dois núcleos" >&2
for par in "ref:$RAIZ/implementacao/c_core/rsd_s_v5_ct.c" "var:$AQUI/variante_mds_2kib.c"; do
  p="${par%%:*}"; src="${par#*:}"
  gcc -O3 -mavx2 -c -o "$TMP/$p.o" "$src"
  objcopy --redefine-sym rsd_s_v5_core_ct=${p}_rsd_s_v5_core_ct \
          --redefine-sym rsd_s_v5_core_ct_ex=${p}_rsd_s_v5_core_ct_ex \
          --redefine-sym rsd_s_v5_verify_wipe_ct=${p}_rsd_s_v5_verify_wipe_ct \
          "$TMP/$p.o" "$TMP/${p}_p.o"
done

echo "# paridade" >&2
gcc -O3 -mavx2 -o "$TMP/paridade" "$AQUI/paridade_variante_mds.c" "$TMP/ref_p.o" "$TMP/var_p.o"
"$TMP/paridade"

echo "# latência, intercalada" >&2
gcc -O3 -mavx2 -o "$TMP/b32" "$RAIZ/ferramentas/medicao_v53/bench_core.c" "$RAIZ/implementacao/c_core/rsd_s_v5_ct.c"
gcc -O3 -mavx2 -o "$TMP/b02" "$RAIZ/ferramentas/medicao_v53/bench_core.c" "$AQUI/variante_mds_2kib.c"
for _ in 1 2 3 4 5; do
  taskset -c "$CPU" "$TMP/b32" 8 20000 21
  taskset -c "$CPU" "$TMP/b02" 8 20000 21
done

echo "# poluição do conjunto de trabalho de quem chama" >&2
gcc -O2 -mavx2 -o "$TMP/pol" "$AQUI/pegada_de_cache.c" "$TMP/ref_p.o" "$TMP/var_p.o"
for k in 8 16 32 48; do taskset -c "$CPU" "$TMP/pol" "$k" 2001; done

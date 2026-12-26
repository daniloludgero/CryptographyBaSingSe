#!/bin/sh
# Soma zero de ordem superior em cubos de dimensão alta, usando o núcleo C99.
# Em Python a bateria ampla para em d = 17; aqui dá para ir a d = 32 e além.
#
#   ./cubo_dimensao_alta.sh [dir_de_saida]
#
# Gera as chaves e as posições com o motor Python (mesma agenda de 8 rodadas para todas as
# contagens de rodadas, porque a agenda depende da contagem), compila o enumerador e roda a
# escada. O enumerador é conferido contra o Python em d = 16 e d = 17 antes de qualquer
# dimensão alta: sem essa conferência os números não valem nada.
set -eu
RAIZ=$(cd "$(dirname "$0")/../.." && pwd)
SAIDA=${1:-$RAIZ/resultados/v5_3/cubo_dimensao_alta}
mkdir -p "$SAIDA"
cd "$RAIZ"

python3 - "$SAIDA" <<'PY'
import importlib.util, numpy as np, struct, io, sys, pathlib
saida = pathlib.Path(sys.argv[1])
aqui = pathlib.Path("ferramentas/verificacao_correcoes_v53")
sys.argv = ["bateria", "--versao", "v53"]
spec = importlib.util.spec_from_file_location("motor", aqui / "bateria_qualidade.py")
B = importlib.util.module_from_spec(spec); spec.loader.exec_module(B)
ok, total = B.conferir_motor()
assert ok == total, f"motor divergente: {ok}/{total}"
rk, rc = B.agenda(bytes(range(32)), 3, 8)
rc = np.array(rc)
assert bool(np.all(rc == rc[:, :1])), "rc não é constante por rodada"
base = np.array(B.fragment_full_v5(55555, 77777), dtype=np.int64)
with io.open(saida / "chaves.bin", "wb") as f:
    f.write(struct.pack("<32H", *[int(v) for v in base]))
    for k in rk:
        f.write(struct.pack("<32H", *[int(v) for v in np.array(k)]))
    f.write(struct.pack("<8H", *[int(v) for v in rc[:, 0]]))
colocacoes = {
    "concentrado": [(7 + t // 16, t % 16) for t in range(40)],
    "duas_palavras": [(t // 16, t % 16) for t in range(32)],
    "espalhado": [(t, (t * 7 + 3) % 16) for t in range(32)],
}
for nome, pos in colocacoes.items():
    with io.open(saida / f"pos_{nome}.bin", "wb") as f:
        for w, b in pos:
            f.write(bytes([w, b]))
# referência em Python, para conferir o enumerador em C
ref = {}
for dd in (16, 17):
    pos = colocacoes["concentrado"][:dd]
    n = 1 << dd
    lote = np.tile(base, (n, 1)); idx = np.arange(n, dtype=np.int64)
    for t, (w, b) in enumerate(pos):
        lote[:, w] ^= ((idx >> t) & 1) << b
    ref[dd] = [not np.bitwise_xor.reduce(B.rodar(lote, rk, rc, r), axis=0).any() for r in (1, 2, 3, 4)]
    print(f"python d={dd}: soma zero em 1R..4R = {ref[dd]}")
io.open(saida / "referencia_python.txt", "w").write(repr(ref) + "\n")
PY

gcc -O3 -mavx2 -pthread -I implementacao/c_core -Wall -Wextra \
    -o "$SAIDA/cubo" ferramentas/verificacao_correcoes_v53/cubo_dimensao_alta.c
NT=$(nproc)
echo "conferindo o enumerador em C contra o Python:"
for d in 16 17; do "$SAIDA/cubo" "$d" 4 1 "$SAIDA/pos_concentrado.bin" "$SAIDA/chaves.bin"; done
echo "escada:"
for d in 18 20 22 24 26; do
  printf '{"colocacao":"concentrado","r":'; "$SAIDA/cubo" "$d" 5 "$NT" "$SAIDA/pos_concentrado.bin" "$SAIDA/chaves.bin"
done
for d in 20 24 26; do
  printf '{"colocacao":"espalhado","r":'; "$SAIDA/cubo" "$d" 5 "$NT" "$SAIDA/pos_espalhado.bin" "$SAIDA/chaves.bin"
done
echo "duas palavras inteiras, d = 32 (2^32 estados, horas):"
"$SAIDA/cubo" 32 4 "$NT" "$SAIDA/pos_duas_palavras.bin" "$SAIDA/chaves.bin"

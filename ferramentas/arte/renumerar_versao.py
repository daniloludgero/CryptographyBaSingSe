#!/usr/bin/env python3
"""Troca o dígito final de "v5.2" por "3" nas artes em pixel art, sem tocar no resto.

Não há gerador das cenas: elas são edição de pixels. Esta ferramenta faz a troca
de forma determinística e verificável, em vez de à mão.

Como funciona: a fonte do título é um bitmap de 5×7 desenhado em escala inteira.
O script procura a sequência de glifos `5`, `.`, `2` lado a lado, no passo da
fonte, e reescreve só a célula do `2`. O glifo `3` não foi inventado: o topo é o
do próprio `2` desta fonte, a base é a do próprio `5`, e o encaixe do meio é o
que o `2` já usa. Se a sequência não for achada, o arquivo não é tocado.

Uso:
    python3 ferramentas/arte/renumerar_versao.py            # confere, não grava
    python3 ferramentas/arte/renumerar_versao.py --gravar   # grava
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np
from numpy.lib.stride_tricks import sliding_window_view
from PIL import Image

RAIZ = Path(__file__).resolve().parents[2]

GLIFOS = {
    "5": ["#####", "#....", "####.", "....#", "....#", "#...#", ".###."],
    "2": [".###.", "#...#", "....#", "..##.", ".#...", "#....", "#####"],
    "3": [".###.", "#...#", "....#", "..##.", "....#", "#...#", ".###."],
    ".": [".....", ".....", ".....", ".....", ".....", ".##..", ".##.."],
}
LARG, ALT = 5, 7


def _mascara_do_glifo(glifo: list[str], escala: int) -> "np.ndarray":
    """O glifo como matriz booleana, já na escala pedida."""
    base = np.array([[c == "#" for c in linha] for linha in glifo])
    return np.kron(base, np.ones((escala, escala), dtype=bool))


def _posicoes(aceso: "np.ndarray", glifo: list[str], escala: int) -> "np.ndarray":
    """Onde o glifo casa exatamente, incluindo os pixels que têm de estar apagados.

    `aceso` é a imagem reduzida a "este pixel é da cor da tinta". Somar a janela
    sobre os pixels que o glifo acende e sobre os que ele apaga dá o casamento
    exato sem laço em Python.
    """
    m = _mascara_do_glifo(glifo, escala)
    ja, ji = m.shape
    alt, larg = aceso.shape
    if alt < ja or larg < ji:
        return np.zeros((0, 2), dtype=int)
    janelas = sliding_window_view(aceso, (ja, ji))
    casa = (janelas == m).all(axis=(2, 3))
    return np.argwhere(casa)


def _plano_de_tinta(caminho: Path):
    """A imagem como plano de índices, mais o que for preciso para gravá-la igual.

    As artes são PNG de paleta. Converter para RGBA e voltar requantiza a paleta
    inteira e muda todos os pixels do arquivo — o que foi observado aqui antes de
    esta função existir. Trabalhar no índice da paleta deixa cada pixel fora da
    edição byte a byte idêntico.
    """
    im = Image.open(caminho)
    if im.mode == "P":
        return im, np.asarray(im), True
    return im, np.asarray(im.convert("RGBA")), False


def _candidatas(plano: "np.ndarray", indexado: bool, quantas: int = 24) -> list:
    """As cores (ou índices) mais frequentes, candidatas a tinta do título.

    Não dá para escolher a tinta por luminosidade: na cena de dia o título é
    escuro sobre areia e na de noite é claro sobre céu escuro, e um limiar que
    serve a uma exclui a outra. Deixamos o casamento dos três glifos decidir: são
    105 pixels lógicos em três formas, lado a lado, no passo exato da fonte, o
    que não casa por acaso.
    """
    if indexado:
        valores, contagens = np.unique(plano, return_counts=True)
        return [int(v) for v in valores[np.argsort(-contagens)][:quantas]]
    achatado = plano.reshape(-1, plano.shape[2])
    unicas, contagens = np.unique(achatado, axis=0, return_counts=True)
    return [tuple(int(c) for c in u) for u in unicas[np.argsort(-contagens)][:quantas]]


def processar(caminho: Path, gravar: bool) -> str:
    im, plano, indexado = _plano_de_tinta(caminho)

    for tinta in _candidatas(plano, indexado):
        aceso = plano == tinta if indexado else (plano == np.array(tinta, dtype=plano.dtype)).all(axis=2)
        if not aceso.any():
            continue
        for escala in (1, 2, 3, 4):
            passo = (LARG + 1) * escala  # a fonte deixa uma coluna de respiro
            dois = _posicoes(aceso, GLIFOS["2"], escala)
            if len(dois) == 0:
                continue
            ponto = {(y, x) for y, x in _posicoes(aceso, GLIFOS["."], escala)}
            cinco = {(y, x) for y, x in _posicoes(aceso, GLIFOS["5"], escala)}
            for y, x in dois:
                y, x = int(y), int(x)
                if (y, x - passo) not in ponto or (y, x - 2 * passo) not in cinco:
                    continue
                fundo = plano[y, x] if indexado else tuple(int(c) for c in plano[y, x])
                if (fundo == tinta) if indexado else (fundo == tinta):
                    continue
                if not gravar:
                    return f'"5.2" em ({x},{y}), escala {escala} — seria trocado'

                m = _mascara_do_glifo(GLIFOS["3"], escala)
                ja, ji = m.shape
                novo_plano = plano.copy()
                if indexado:
                    recorte = novo_plano[y:y + ja, x:x + ji]
                    recorte[m] = tinta
                    recorte[~m] = fundo
                    saida = Image.fromarray(novo_plano, mode="P")
                    saida.putpalette(im.getpalette())
                    if "transparency" in im.info:
                        saida.info["transparency"] = im.info["transparency"]
                    saida.save(caminho, optimize=True)
                else:
                    recorte = novo_plano[y:y + ja, x:x + ji]
                    recorte[m] = np.array(tinta, dtype=novo_plano.dtype)
                    recorte[~m] = np.array(fundo, dtype=novo_plano.dtype)
                    Image.fromarray(novo_plano).convert(im.mode).save(caminho)
                return f'"5.2" em ({x},{y}), escala {escala} — gravado'
    return 'sem "5.2"'


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gravar", action="store_true", help="grava as mudanças; sem isto, só confere")
    args = ap.parse_args()

    pngs = sorted(p for p in RAIZ.rglob("*.png") if "node_modules" not in p.parts and "dist" not in p.parts)
    tocados = 0
    for p in pngs:
        estado = processar(p, args.gravar)
        if "5.2" in estado and "sem" not in estado:
            tocados += 1
            print(f"  {p.relative_to(RAIZ)}: {estado}")
    print(f"\n{len(pngs)} PNG conferidos, {tocados} com o título \"v5.2\".")
    return 0


if __name__ == "__main__":
    sys.exit(main())

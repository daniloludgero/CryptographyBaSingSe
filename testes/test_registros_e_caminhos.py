"""Guarda duas correções de defeitos que a suíte tinha contra si mesma.

1. **Nenhum teste pode escrever direto em `resultados/`.** Cinco testes geravam o
   seu relatório por cima de um arquivo datado — `r3_metric1_siv_z65537_20261122.json`
   e companhia. Como esses relatórios trazem amostras aleatórias, tempos e medições
   de TVLA, rodar a suíte reescrevia um registro de 22/11/2026 com números de hoje,
   em silêncio. Numa execução completa, quatro arquivos datados mudaram de conteúdo.
   A escrita passa por `registro_de_resultado.gravar_registro`, que preserva o
   registro a menos que `REGRAVAR_REGISTRO=1` peça o contrário.

2. **Nenhum teste pode compilar e carregar `.so` de caminho fixo em `/tmp`.** Seis
   locais usavam caminhos como `/tmp/r5_build`. Em máquina com mais de um usuário,
   `/tmp` é gravável por todos: outro usuário pode deixar um `.so` naquele nome
   antes do teste rodar, e o teste o carrega com `ctypes.CDLL`. Mesmo sozinho, um
   artefato de outra versão fica em cache sem aviso. Passa por
   `registro_de_resultado.diretorio_de_build`, que isola por usuário sob `TMPDIR`.

São verificações estáticas sobre o texto dos testes, não sobre o que eles medem.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
DIRETORIO_DE_TESTES = RAIZ / "testes"

if str(DIRETORIO_DE_TESTES) not in sys.path:
    sys.path.insert(0, str(DIRETORIO_DE_TESTES))

from registro_de_resultado import diretorio_de_build, gravar_registro  # noqa: E402

# `historico_v5_1/` fica fora: é cópia congelada do código da v5.1, e um registro
# congelado não se altera. O acoplamento está comentado em
# `ferramentas/verificacao_correcoes_v52/reproduzir.py`.
_ARQUIVOS = sorted(p for p in DIRETORIO_DE_TESTES.rglob("*.py") if "__pycache__" not in p.parts)

_CAMINHO_FIXO_EM_TMP = re.compile(r'Path\(\s*["\']/tmp/')


def _nomes_que_apontam_para_resultados(arvore: ast.Module) -> set[str]:
    """Nomes atribuídos a um caminho que passa por `resultados/`.

    Pegar pelo sufixo do nome (`_PATH`, `_JSON`) daria falso positivo em variáveis
    que apontam para o diretório de build, que é efêmero e pode ser sobrescrito à
    vontade. O que importa é o destino.
    """
    nomes: set[str] = set()
    for no in ast.walk(arvore):
        if not isinstance(no, ast.Assign):
            continue
        texto_do_valor = ast.unparse(no.value)
        if "resultados" not in texto_do_valor:
            continue
        for alvo in no.targets:
            if isinstance(alvo, ast.Name):
                nomes.add(alvo.id)
    return nomes


def _escritas_diretas(arvore: ast.Module, nomes: set[str]) -> list[str]:
    """Chamadas `<alvo>.write_text(...)` cujo alvo passa por `resultados/`."""
    achados: list[str] = []
    for no in ast.walk(arvore):
        if not (isinstance(no, ast.Call) and isinstance(no.func, ast.Attribute)):
            continue
        if no.func.attr != "write_text":
            continue
        alvo = ast.unparse(no.func.value)
        raiz = alvo.split("/")[0].strip().strip("()")
        if raiz in nomes or "resultados" in alvo:
            achados.append(f"{alvo}.write_text(...)")
    return achados


def _sem_docstrings_nem_comentarios(texto: str) -> str:
    """Remove comentários e literais triplos, para a busca não bater na própria documentação."""
    texto = re.sub(r'"""(?:.|\n)*?"""', '""', texto)
    texto = re.sub(r"'''(?:.|\n)*?'''", "''", texto)
    return "\n".join(linha.split("#", 1)[0] for linha in texto.splitlines())


@pytest.mark.parametrize("arquivo", _ARQUIVOS, ids=lambda p: p.name)
def test_nenhum_teste_escreve_direto_em_resultados(arquivo: Path) -> None:
    arvore = ast.parse(arquivo.read_text(encoding="utf-8"))
    achados = _escritas_diretas(arvore, _nomes_que_apontam_para_resultados(arvore))
    assert not achados, (
        f"{arquivo.name} escreve direto num caminho de registro: {achados}. "
        "Use registro_de_resultado.gravar_registro, que preserva o arquivo datado."
    )


@pytest.mark.parametrize("arquivo", _ARQUIVOS, ids=lambda p: p.name)
def test_nenhum_teste_usa_caminho_fixo_em_tmp(arquivo: Path) -> None:
    corpo = _sem_docstrings_nem_comentarios(arquivo.read_text(encoding="utf-8"))
    achados = _CAMINHO_FIXO_EM_TMP.findall(corpo)
    assert not achados, (
        f"{arquivo.name} usa caminho fixo em /tmp. Use registro_de_resultado.diretorio_de_build, "
        "que isola por usuário sob TMPDIR."
    )


def test_gravar_registro_preserva_arquivo_existente(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("REGRAVAR_REGISTRO", raising=False)
    monkeypatch.setattr("registro_de_resultado.DIRETORIO_DE_EXECUCOES_LOCAIS", tmp_path / "locais")

    registro = tmp_path / "r3_exemplo_20261122.json"
    registro.write_text('{"original": true}', encoding="utf-8")

    destino = gravar_registro(registro, '{"novo": true}')

    assert registro.read_text(encoding="utf-8") == '{"original": true}', "o registro datado foi alterado"
    assert destino != registro
    assert destino.read_text(encoding="utf-8") == '{"novo": true}'
    assert "preservado" in capsys.readouterr().err


def test_gravar_registro_regrava_quando_autorizado(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("REGRAVAR_REGISTRO", "1")
    registro = tmp_path / "r3_exemplo_20261122.json"
    registro.write_text('{"original": true}', encoding="utf-8")

    destino = gravar_registro(registro, '{"novo": true}')

    assert destino == registro
    assert registro.read_text(encoding="utf-8") == '{"novo": true}'


def test_gravar_registro_cria_arquivo_novo(tmp_path) -> None:
    destino = gravar_registro(tmp_path / "sub" / "novo.json", "{}")
    assert destino == tmp_path / "sub" / "novo.json"
    assert destino.read_text(encoding="utf-8") == "{}"


def test_diretorio_de_build_isola_por_usuario(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("RSD_DIRETORIO_DE_BUILD", str(tmp_path))
    d = diretorio_de_build("exemplo_build")

    assert d.is_dir()
    assert d.parent.name.startswith("rsd_build_"), "o diretório deve ser por usuário"
    assert d.parent.parent == tmp_path
    assert (d.parent.stat().st_mode & 0o077) == 0, "o diretório por usuário não pode ser legível por outros"


@pytest.mark.parametrize("nome", ["", "../fuga", "sub/dir", ".oculto"])
def test_diretorio_de_build_recusa_nome_invalido(nome: str, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("RSD_DIRETORIO_DE_BUILD", str(tmp_path))
    with pytest.raises(ValueError):
        diretorio_de_build(nome)

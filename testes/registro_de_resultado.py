"""Gravação de relatórios de teste sem falsificar o histórico, e build fora de caminho previsível.

**Por que este módulo existe.**

1. *Registros datados eram regravados pela própria suíte.* Vários testes geravam o
   seu relatório direto por cima de um arquivo datado de `resultados/v5_sandbox/`
   — por exemplo `r3_metric1_siv_z65537_20261122.json`. Parte desses relatórios
   traz amostras aleatórias, tempos de execução e medições de TVLA, então rodar a
   suíte substituía um registro de 22/11/2026 por números de hoje, em silêncio.
   Foi observado: numa execução completa da suíte, quatro arquivos datados
   mudaram de conteúdo. Um registro datado é um registro — ele não pode mudar
   porque alguém rodou os testes.

2. *Compilação e carga de `.so` a partir de caminho fixo em `/tmp`.* Seis locais
   usavam caminhos como `/tmp/r5_build`, compilavam um módulo ali e em seguida o
   carregavam com `ctypes.CDLL`. Numa máquina com mais de um usuário, `/tmp` é
   gravável por todos: outro usuário pode deixar um `.so` naquele nome antes do
   teste rodar, e o teste o carrega. Mesmo sozinho na máquina, um artefato velho
   de outra versão fica em cache sem aviso.

**Como usar.**

- `gravar_registro(caminho, conteudo)` em lugar de `caminho.write_text(conteudo)`.
  Por padrão, se `caminho` já existe e está versionado, a escrita vai para
  `resultados/execucoes_locais/<nome>` e o registro fica intacto. Para regravar o
  registro de propósito (ao publicar uma medição nova), exporte
  `REGRAVAR_REGISTRO=1`.
- `diretorio_de_build(nome)` em lugar de `Path("/tmp/<nome>")`.

Nada disto muda o que os testes medem ou afirmam; muda apenas onde escrevem.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

__all__ = ["RAIZ_DO_REPOSITORIO", "DIRETORIO_DE_EXECUCOES_LOCAIS", "gravar_registro", "diretorio_de_build"]

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
DIRETORIO_DE_EXECUCOES_LOCAIS = RAIZ_DO_REPOSITORIO / "resultados" / "execucoes_locais"

_VARIAVEL_DE_REGRAVACAO = "REGRAVAR_REGISTRO"


def _regravacao_autorizada() -> bool:
    return os.environ.get(_VARIAVEL_DE_REGRAVACAO, "").strip() in {"1", "true", "sim", "yes"}


def _exibir(caminho: Path) -> str:
    """Caminho relativo à raiz quando possível; absoluto quando está fora dela (testes com tmp_path)."""
    try:
        return str(caminho.relative_to(RAIZ_DO_REPOSITORIO))
    except ValueError:
        return str(caminho)


def gravar_registro(caminho: Path | str, conteudo: str, *, encoding: str = "utf-8") -> Path:
    """Grava `conteudo`, desviando de um registro já existente a menos que a regravação seja pedida.

    Devolve o caminho realmente escrito, que pode não ser o pedido.
    """
    caminho = Path(caminho)

    if not caminho.exists() or _regravacao_autorizada():
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(conteudo, encoding=encoding)
        return caminho

    DIRETORIO_DE_EXECUCOES_LOCAIS.mkdir(parents=True, exist_ok=True)
    destino = DIRETORIO_DE_EXECUCOES_LOCAIS / caminho.name
    destino.write_text(conteudo, encoding=encoding)
    print(
        f"[registro] {_exibir(caminho)} preservado; esta execução foi para {_exibir(destino)}. "
        f"Para regravar o registro de propósito: {_VARIAVEL_DE_REGRAVACAO}=1",
        file=sys.stderr,
    )
    return destino


def diretorio_de_build(nome: str) -> Path:
    """Diretório de build por usuário, sob TMPDIR, com permissão 0700.

    Substitui caminhos fixos como `/tmp/r5_build`, que qualquer usuário da máquina
    pode criar antes do teste e preencher com um `.so` de sua escolha.
    """
    if not nome or "/" in nome or nome.startswith("."):
        raise ValueError(f"nome de build inválido: {nome!r}")

    base = Path(os.environ.get("RSD_DIRETORIO_DE_BUILD") or tempfile.gettempdir())
    try:
        dono = os.getuid()
    except AttributeError:  # Windows
        dono = os.getpid()

    raiz = base / f"rsd_build_{dono}"
    raiz.mkdir(parents=True, exist_ok=True)
    try:
        raiz.chmod(stat.S_IRWXU)
    except OSError:
        pass

    destino = raiz / nome
    destino.mkdir(parents=True, exist_ok=True)
    return destino

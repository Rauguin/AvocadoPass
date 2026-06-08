"""Leitura do Excel de colaboradores + mapeamento de colunas na tela.

O operador escolhe quais colunas correspondem a Login/sAMAccountName, Nome,
Email e Área. O join com o AD é feito pelo login normalizado (strip_domain).

Observação: planilhas protegidas por DRM/Azure RMS (Information Protection)
não podem ser lidas — o operador deve fornecer um .xlsx desprotegido.
"""
from __future__ import annotations

from typing import Optional

from openpyxl import load_workbook

from .parsers import strip_domain

# pistas para pré-seleção heurística das colunas
HINTS = {
    "login": ["login", "samaccount", "sam", "usuario", "user", "conta", "rede", "matricula"],
    "nome": ["nome", "name", "colaborador", "funcionario", "completo"],
    "email": ["email", "e-mail", "mail", "correio"],
    "area": ["area", "área", "setor", "departamento", "depto", "lotacao", "gerencia", "diretoria"],
}


def read_headers(path: str, sheet: Optional[str] = None) -> tuple[str, list[str]]:
    """Retorna (nome_da_aba, lista de cabeçalhos da primeira linha)."""
    wb = load_workbook(path, read_only=True, data_only=True)
    ws = wb[sheet] if sheet else wb.worksheets[0]
    headers = []
    for row in ws.iter_rows(min_row=1, max_row=1, values_only=True):
        headers = [str(c).strip() if c is not None else f"col{i}"
                   for i, c in enumerate(row)]
        break
    name = ws.title
    wb.close()
    return name, headers


def list_sheets(path: str) -> list[str]:
    wb = load_workbook(path, read_only=True, data_only=True)
    names = list(wb.sheetnames)
    wb.close()
    return names


def guess_mapping(headers: list[str]) -> dict:
    """Pré-seleção heurística: campo -> índice de coluna (ou -1)."""
    guess = {k: -1 for k in HINTS}
    low = [h.lower() for h in headers]
    for field, hints in HINTS.items():
        for i, h in enumerate(low):
            if any(hint in h for hint in hints):
                guess[field] = i
                break
    return guess


def load_employees(path: str, mapping: dict, sheet: Optional[str] = None) -> dict:
    """Lê a planilha e retorna {sam: {nome, email, area}}.

    mapping = {'login': idx, 'nome': idx, 'email': idx, 'area': idx}
    (idx -1 = coluna não usada). 'login' é obrigatório para o join.
    """
    li = mapping.get("login", -1)
    if li is None or li < 0:
        raise ValueError("Coluna de Login/sAMAccountName é obrigatória para o cruzamento.")

    def cell(row, idx):
        if idx is None or idx < 0 or idx >= len(row):
            return ""
        v = row[idx]
        return str(v).strip() if v is not None else ""

    wb = load_workbook(path, read_only=True, data_only=True)
    ws = wb[sheet] if sheet else wb.worksheets[0]
    out: dict[str, dict] = {}
    first = True
    for row in ws.iter_rows(values_only=True):
        if first:           # pula cabeçalho
            first = False
            continue
        login_raw = cell(row, li)
        if not login_raw:
            continue
        sam = strip_domain(login_raw)
        if not sam:
            continue
        out[sam] = {
            "nome": cell(row, mapping.get("nome", -1)),
            "email": cell(row, mapping.get("email", -1)),
            "area": cell(row, mapping.get("area", -1)) or "NAO MAPEADO",
        }
    wb.close()
    return out

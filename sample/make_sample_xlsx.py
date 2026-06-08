#!/usr/bin/env python3
"""Gera um Excel de colaboradores de exemplo (colaboradores_sample.xlsx)."""
import os
from openpyxl import Workbook

ROWS = [
    ("Login de Rede", "Nome Completo", "E-mail Corporativo", "Área"),
    ("joao.silva", "João da Silva", "joao.silva@caramelostorm.local", "Financeiro"),
    ("maria.souza", "Maria Souza", "maria.souza@caramelostorm.local", "RH"),
    ("pedro.lima", "Pedro Lima", "pedro.lima@caramelostorm.local", "TI"),
    ("ana.costa", "Ana Costa", "ana.costa@caramelostorm.local", "Financeiro"),
    ("adm-rafael", "Rafael Admin", "rafael@caramelostorm.local", "TI"),
    ("svc_backup", "Conta de Serviço Backup", "", "TI"),
]


def main():
    wb = Workbook()
    ws = wb.active
    ws.title = "Quadro de Pessoal"
    for r in ROWS:
        ws.append(list(r))
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "colaboradores_sample.xlsx")
    wb.save(out)
    print("gerado:", out)


if __name__ == "__main__":
    main()

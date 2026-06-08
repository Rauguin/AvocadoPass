"""Geração dos relatórios finais: DOCX (modelo AvocadoPass), XLSX dashboard e CSV.

- DOCX: estrutura padrão de relatório de password assessment (Introdução, Metodologia,
  Objetivo, Escopo, Análise -> Política de senhas, Taxa de reuso, Taxa de
  descoberta, Senhas mais reutilizadas, Distribuição por tamanho, Considerações
  finais) com as tabelas de dados preenchidas pelos KPIs.
- XLSX: aba Dados + Dashboard (pizza por área, faixas de dias sem trocar senha),
  portado de csvParaXLSX.py.
- CSV: consolidado por usuário para conferência manual.
"""
from __future__ import annotations

import csv
import datetime
import os
from collections import Counter, defaultdict

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.chart.label import DataLabelList
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

NAVY = RGBColor(0x1F, 0x4E, 0x79)
GOLD = RGBColor(0xE0, 0x9F, 0x1E)

# assinatura do time (logo opcional embarcada no rodapé do DOCX)
_LOGO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "static", "caramelo.jpeg")
TOOL_NAME = "AvocadoPass"
TEAM_NAME = "Caramelo Storm"


# =========================================================================
# DOCX
# =========================================================================
def _h(doc, text, level=1):
    p = doc.add_heading(text, level=level)
    return p


def _kv_table(doc, pairs):
    t = doc.add_table(rows=0, cols=2)
    t.style = "Light Grid Accent 1"
    for k, v in pairs:
        row = t.add_row().cells
        row[0].text = str(k)
        row[1].text = str(v)
    return t


def _policy_section(doc, policy: dict | None) -> None:
    """Seção 'Política de senhas' preenchida com os dados coletados via LDAP."""
    _h(doc, "4.1. Política de senhas", level=2)
    if not policy:
        doc.add_paragraph(
            "A política de senhas não foi coletada via LDAP nesta execução "
            "(etapa de enriquecimento pulada ou indisponível). Recomenda-se "
            "preencher manualmente: comprimento mínimo, validade máxima, histórico "
            "e exigência de complexidade."
        )
        return

    def fmt_days(v):
        if v is None:
            return "—"
        if v == 0:
            return "Nunca expira / não definido"
        return f"{v:g} dias"

    doc.add_paragraph(
        "A política de senhas vigente no domínio, coletada via LDAP, apresenta as "
        "seguintes configurações:"
    )
    _kv_table(doc, [
        ("Comprimento mínimo da senha",
         f"{policy.get('min_length')} caracteres" if policy.get('min_length') is not None else "—"),
        ("Validade máxima", fmt_days(policy.get("max_age_days"))),
        ("Idade mínima", fmt_days(policy.get("min_age_days"))),
        ("Histórico de senhas",
         f"{policy.get('history_length')} senhas lembradas" if policy.get('history_length') is not None else "—"),
        ("Complexidade habilitada", "Sim" if policy.get("complexity") else "Não"),
        ("Bloqueio após tentativas",
         (f"{policy.get('lockout_threshold')} tentativas"
          if policy.get('lockout_threshold') else "Desabilitado")),
        ("Duração do bloqueio",
         (f"{policy.get('lockout_duration_min')} min"
          if policy.get('lockout_duration_min') else "—")),
        ("Armazenamento reversível (inseguro)",
         "Sim ⚠" if policy.get("reversible_encryption") else "Não"),
    ])


def generate_docx(path: str, *, client: str, kpis: dict,
                  crack_kpis: dict | None = None, policy: dict | None = None) -> str:
    doc = Document()

    title = doc.add_heading(f"Relatório — Password Assessment — {client}", level=0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub = doc.add_paragraph(
        "Este documento contém informações privilegiadas. Seu uso é apenas para "
        "destinatários autorizados. Gerado em "
        + datetime.datetime.now().strftime("%d/%m/%Y %H:%M") + "."
    )
    sub.runs[0].italic = True

    _h(doc, "1. Introdução")
    doc.add_paragraph(
        "O presente relatório apresenta o resultado da avaliação de robustez da "
        "política de senhas do Active Directory do ambiente avaliado, conduzida de "
        "forma controlada, não intrusiva e sem impacto à disponibilidade dos serviços."
    )

    _h(doc, "2. Metodologia")
    doc.add_paragraph(
        "A metodologia combinou coleta de informações (política de senhas e atributos "
        "de contas via LDAP), extração controlada de hashes (prova de conceito DCSync), "
        "quebra de senhas com Hashcat e análise estatística consolidada."
    )
    for item in (
        "Coleta da política de senhas e atributos das contas (LDAP em todos os DCs).",
        "Extração controlada de hashes NTLM (prova de conceito, sem replicar o ntds.dit).",
        "Quebra de senhas com Hashcat em três modos: lista de palavras (rockyou), "
        "regras de permutação (oneruletorulethemall) e força bruta incremental até 8.",
        "Análise estatística: senhas únicas x reutilizadas, % de quebra e risco em "
        "contas administrativas.",
    ):
        doc.add_paragraph(item, style="List Bullet")

    _h(doc, "3. Objetivo")
    doc.add_paragraph(
        "Avaliar a robustez da política de senhas, identificando reuso de credenciais, "
        "senhas fracas e práticas inadequadas no ciclo de vida das senhas."
    )

    _h(doc, "4. Análise")

    _policy_section(doc, policy)

    _h(doc, "4.2. Visão geral das contas", level=2)
    _kv_table(doc, [
        ("Contas de usuário (sem máquinas)", kpis["n_users"]),
        ("Contas ativas", f"{kpis['n_active']} ({kpis['pct_active']:.2f}%)"),
        ("Contas desativadas", f"{kpis['n_disabled']} ({kpis['pct_disabled']:.2f}%)"),
        ("Contas com status indefinido", kpis["n_unknown_status"]),
        ("Contas de máquina ($)", kpis["n_machine"]),
        ("Contas privilegiadas (heurística)", kpis["n_privileged"]),
        ("Dormentes (>90 dias sem login)", kpis["n_dormant"]),
        ("Nunca logaram", kpis["n_never_logged"]),
        ("Senha em branco (ativas)", kpis["n_empty_active"]),
    ])

    _h(doc, "4.3. Taxa de reuso de senhas", level=2)
    doc.add_paragraph(
        f"De {kpis['total_nt']} hashes NTLM de contas de usuário, "
        f"{kpis['unique_nt']} são únicos. A taxa de reuso (repetições além da "
        f"primeira ocorrência) é de {kpis['pct_reuso']:.2f}%, com "
        f"{kpis['pct_contas_reuso']:.2f}% das contas compartilhando senha com "
        f"outra. {kpis['n_history_reused']} contas repetiram senha pelo histórico "
        f"e {kpis['n_no_change']} nunca trocaram (histórico idêntico)."
    )
    if kpis["top_shared"]:
        t = doc.add_table(rows=1, cols=2)
        t.style = "Light Grid Accent 1"
        t.rows[0].cells[0].text = "Hash (prefixo)"
        t.rows[0].cells[1].text = "Contas compartilhando"
        for item in kpis["top_shared"]:
            c = t.add_row().cells
            c[0].text = item["hash"]
            c[1].text = str(item["count"])

    _h(doc, "4.4. Risco por histórico de senhas", level=2)
    rc = kpis["risk_counts"]
    _kv_table(doc, [
        ("Crítico (reuso imediato / histórico estático)", rc[0]),
        ("Alto (4+ repetições recentes)", rc[1]),
        ("Médio (3 repetições)", rc[2]),
        ("Baixo (2 repetições)", rc[3]),
        ("Informativo (reuso no passado)", rc[4]),
        ("Limpo", rc[5]),
    ])

    if crack_kpis:
        _h(doc, "4.5. Taxa de descoberta de senhas", level=2)
        doc.add_paragraph(
            f"Foram quebradas {crack_kpis['cracked_unique']} de "
            f"{crack_kpis['universe']} senhas únicas ({crack_kpis['pct_cracked']:.2f}%). "
            f"Entre as contas afetadas: {crack_kpis['n_cracked_active']} ativas, "
            f"{crack_kpis['n_cracked_disabled']} desativadas e "
            f"{crack_kpis['n_cracked_privileged']} privilegiadas."
        )

        _h(doc, "4.6. Senhas mais reutilizadas", level=2)
        t = doc.add_table(rows=1, cols=2)
        t.style = "Light Grid Accent 1"
        t.rows[0].cells[0].text = "Senha"
        t.rows[0].cells[1].text = "Ocorrências"
        for item in crack_kpis["top_total"][:15]:
            c = t.add_row().cells
            c[0].text = str(item["senha"])
            c[1].text = str(item["count"])

        _h(doc, "4.7. Distribuição por tamanho", level=2)
        t = doc.add_table(rows=1, cols=2)
        t.style = "Light Grid Accent 1"
        t.rows[0].cells[0].text = "Tamanho (caracteres)"
        t.rows[0].cells[1].text = "Quantidade"
        for item in crack_kpis["dist_tam"]:
            c = t.add_row().cells
            c[0].text = str(item["tam"])
            c[1].text = str(item["count"])

    _h(doc, "5. Considerações finais")
    doc.add_paragraph(
        "Recomenda-se reforçar a política de senhas (comprimento e complexidade), "
        "impedir reuso via histórico, revisar contas dormentes/privilegiadas e "
        "promover rotação periódica das credenciais identificadas como fracas. "
        "Todos os hashes foram tratados em ambiente isolado e devem ser descartados "
        "após a conclusão dos trabalhos."
    )

    _signature(doc)
    doc.save(path)
    return path


def _signature(doc) -> None:
    """Assinatura do time no rodapé do relatório (logo + créditos)."""
    doc.add_paragraph()
    if os.path.isfile(_LOGO):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        try:
            p.add_run().add_picture(_LOGO, width=Inches(1.1))
        except Exception:  # noqa: BLE001 - logo é opcional, nunca quebra o relatório
            pass
    sig = doc.add_paragraph()
    sig.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = sig.add_run(f"Relatório gerado com {TOOL_NAME} · equipe {TEAM_NAME}")
    run.italic = True
    run.font.size = Pt(9)
    run.font.color.rgb = NAVY


# =========================================================================
# XLSX dashboard (portado de csvParaXLSX.py)
# =========================================================================
def _bin_dias(dias):
    if dias is None:
        return "Sem data"
    if dias <= 30:
        return "0-30"
    if dias <= 60:
        return "31-60"
    if dias <= 90:
        return "61-90"
    if dias <= 180:
        return "91-180"
    if dias <= 365:
        return "181-365"
    return ">365"


def _auto_width(ws, max_width=55):
    for col in ws.columns:
        m = 0
        letter = get_column_letter(col[0].column)
        for cell in col:
            if cell.value is not None:
                m = max(m, len(str(cell.value)))
        ws.column_dimensions[letter].width = min(m + 2, max_width)


def generate_xlsx(path: str, rows: list[dict]) -> str:
    """rows = linhas da análise (analysis.rows), com area/pwd_days."""
    bins_ordem = ["0-30", "31-60", "61-90", "91-180", "181-365", ">365", "Sem data"]
    cont_area = Counter((r.get("area") or "NAO MAPEADO") for r in rows)
    matriz = defaultdict(Counter)
    for r in rows:
        area = r.get("area") or "NAO MAPEADO"
        matriz[area][_bin_dias(r.get("pwd_days"))] += 1

    wb = Workbook()
    ws_dash = wb.active
    ws_dash.title = "Dashboard"
    ws_dados = wb.create_sheet("Dados")

    cab = ["Usuario", "Nome", "Email", "Area", "Status", "Risco",
           "Seq_Atual", "TrocaSenha_Data", "DiasSenha", "UltimoLogin"]
    ws_dados.append(cab)
    hf = PatternFill("solid", fgColor="1F4E79")
    ff = Font(color="FFFFFF", bold=True)
    for j, h in enumerate(cab, start=1):
        c = ws_dados.cell(row=1, column=j, value=h)
        c.fill, c.font = hf, ff
        c.alignment = Alignment(horizontal="center")
    for r in rows:
        ws_dados.append([
            r["sam"], r.get("nome", ""), r.get("email", ""), r.get("area", ""),
            r.get("status", ""), r.get("risk_label", ""), r.get("seq", 0),
            r.get("pwd_fmt", ""), r.get("pwd_days") if r.get("pwd_days") is not None else "",
            r.get("log_fmt", ""),
        ])
    ws_dados.freeze_panes = "A2"
    last = len(rows) + 1
    ref = f"A1:{get_column_letter(len(cab))}{last}"
    ws_dados.auto_filter.ref = ref
    tab = Table(displayName="TabelaDados", ref=ref)
    tab.tableStyleInfo = TableStyleInfo(name="TableStyleMedium9", showRowStripes=True)
    ws_dados.add_table(tab)
    _auto_width(ws_dados)

    ws_dash["A1"] = "Dashboard - Password Assessment"
    ws_dash["A1"].font = Font(bold=True, size=16)
    ws_dash["A2"] = f"Gerado em: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M')}"
    ws_dash["A4"] = "Distribuição por Área"
    ws_dash["A4"].font = Font(bold=True, size=12)
    ws_dash["A5"], ws_dash["B5"] = "Área", "Qtde"
    ws_dash["A5"].font = ws_dash["B5"].font = Font(bold=True)

    area_lista = sorted(cont_area.items(), key=lambda x: x[1], reverse=True)
    for i, (area, qtd) in enumerate(area_lista, start=6):
        ws_dash[f"A{i}"] = area
        ws_dash[f"B{i}"] = qtd

    if area_lista:
        pie = PieChart()
        pie.title = "Áreas (contagem)"
        labels = Reference(ws_dash, min_col=1, min_row=6, max_row=5 + len(area_lista))
        data = Reference(ws_dash, min_col=2, min_row=5, max_row=5 + len(area_lista))
        pie.add_data(data, titles_from_data=True)
        pie.set_categories(labels)
        pie.dataLabels = DataLabelList()
        pie.dataLabels.showPercent = True
        ws_dash.add_chart(pie, "D5")

    start = 6 + len(area_lista) + 3
    ws_dash[f"A{start}"] = "Dias sem trocar senha (empilhado por Área)"
    ws_dash[f"A{start}"].font = Font(bold=True, size=12)
    header_row = start + 1
    ws_dash.cell(row=header_row, column=1, value="Faixa (dias)").font = Font(bold=True)
    areas_ord = [a for a, _ in area_lista]
    for j, area in enumerate(areas_ord, start=2):
        ws_dash.cell(row=header_row, column=j, value=area).font = Font(bold=True)
    for i, b in enumerate(bins_ordem, start=header_row + 1):
        ws_dash.cell(row=i, column=1, value=b)
        for j, area in enumerate(areas_ord, start=2):
            ws_dash.cell(row=i, column=j, value=matriz[area][b])

    if areas_ord:
        chart = BarChart()
        chart.type = "col"
        chart.grouping = "stacked"
        chart.overlap = 100
        chart.title = "Faixas de dias sem troca de senha"
        data = Reference(ws_dash, min_col=2, min_row=header_row,
                         max_col=1 + len(areas_ord), max_row=header_row + len(bins_ordem))
        cats = Reference(ws_dash, min_col=1, min_row=header_row + 1,
                         max_row=header_row + len(bins_ordem))
        chart.add_data(data, titles_from_data=True)
        chart.set_categories(cats)
        ws_dash.add_chart(chart, f"D{header_row + 1}")

    _auto_width(ws_dash)
    wb.save(path)
    return path


# =========================================================================
# CSV consolidado
# =========================================================================
def generate_csv(path: str, rows: list[dict]) -> str:
    cols = ["sam", "nome", "email", "area", "status", "is_active", "privileged",
            "risk_label", "seq", "n_history", "log_fmt", "log_days",
            "pwd_fmt", "pwd_days", "empty_pw"]
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Usuario", "Nome", "Email", "Area", "Status", "Ativo",
                    "Privilegiado", "Risco", "Seq_Atual", "Hist_Qtd",
                    "UltimoLogin", "Dias_Login", "TrocaSenha_Data", "Dias_Senha",
                    "Senha_Vazia"])
        for r in rows:
            w.writerow([r.get(c, "") for c in cols])
    return path

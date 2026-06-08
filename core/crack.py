"""Cruzamento do resultado do hashcat com o dump + LDAP + colaboradores.

Combina a lógica de cross_hash.py, geraRelatorio.py e quebrouSenha.py:
  - % de senhas descobertas (sobre hashes únicos)
  - quebrados ativos x desativados x privilegiados
  - top senhas mais reutilizadas (total e ativos)
  - distribuição por tamanho de senha
  - usuários ativos com senha em branco
"""
from __future__ import annotations

from collections import Counter
from typing import Optional

from .analysis import is_privileged
from .parsers import EMPTY_NTLM, ParsedDump


def cross(dump: ParsedDump, cracked: dict, ldap_users: Optional[dict] = None,
          employees: Optional[dict] = None, include_empty: bool = False) -> dict:
    """cracked = {nthash: senha}. Retorna KPIs de quebra + linhas detalhadas."""
    ldap_users = ldap_users or {}
    employees = employees or {}

    # universo: hashes NT únicos das contas de usuário
    universe: set[str] = set()
    for acc in dump.accounts.values():
        if acc.is_machine or not acc.nt_current:
            continue
        if not include_empty and acc.nt_current == EMPTY_NTLM:
            continue
        universe.add(acc.nt_current)

    cracked_in_scope = universe & set(cracked.keys())
    pct_cracked = (len(cracked_in_scope) / len(universe) * 100) if universe else 0.0

    rows = []
    n_active = n_disabled = n_priv = n_blank_active = 0
    senhas_total: list[str] = []
    senhas_ativos: list[str] = []
    tamanhos: list[int] = []

    for sam, acc in dump.accounts.items():
        if acc.is_machine or not acc.nt_current:
            continue
        if acc.nt_current not in cracked:
            continue
        senha = cracked[acc.nt_current]
        if not include_empty and acc.nt_current == EMPTY_NTLM:
            continue

        lu = ldap_users.get(sam, {})
        if "is_active" in lu:
            is_active = bool(lu["is_active"])
        elif acc.status:
            is_active = acc.status == "Enabled"
        else:
            is_active = None

        priv = is_privileged(sam, acc.rid, lu.get("member_of", ""))
        if priv:
            n_priv += 1
        if is_active:
            n_active += 1
            senhas_ativos.append(senha)
            if senha == "":
                n_blank_active += 1
        elif is_active is False:
            n_disabled += 1

        senhas_total.append(senha)
        tamanhos.append(len(senha))

        emp = employees.get(sam, {})
        rows.append({
            "sam": sam,
            "nome": emp.get("nome", lu.get("displayname", "")),
            "email": emp.get("email", ""),
            "area": emp.get("area", ""),
            "senha": senha if senha != "" else "[EM BRANCO]",
            "tamanho": len(senha),
            "status": "Ativo" if is_active else ("Inativo" if is_active is False else "?"),
            "privileged": priv,
        })

    top_total = [{"senha": s or "[EM BRANCO]", "count": c}
                 for s, c in Counter(senhas_total).most_common(20)]
    top_ativos = [{"senha": s or "[EM BRANCO]", "count": c}
                  for s, c in Counter(senhas_ativos).most_common(20)]
    dist_tam = [{"tam": t, "count": c}
                for t, c in sorted(Counter(tamanhos).items())]

    n_cracked = len(rows)
    kpis = {
        "universe": len(universe),
        "cracked_unique": len(cracked_in_scope),
        "pct_cracked": pct_cracked,
        "n_cracked_accounts": n_cracked,
        "n_cracked_active": n_active,
        "n_cracked_disabled": n_disabled,
        "n_cracked_privileged": n_priv,
        "n_blank_active": n_blank_active,
        "cracked_list_total": len(cracked),
        "cracked_not_in_domain": len(set(cracked.keys()) - universe),
        "top_total": top_total,
        "top_ativos": top_ativos,
        "dist_tam": dist_tam,
    }
    return {"kpis": kpis, "rows": rows}

"""Análise consolidada (antes da quebra de senhas).

Combina:
  - reuso global de NTLM           (temNTLMRepetido.py)
  - reuso por histórico + risco    (audit-pro14.py: sequência estrita)
  - ativo/inativo                  (status do dump e/ou UAC do LDAP)
  - dormente / nunca logou         (último login via LDAP)
  - contas privilegiadas (heur.)   (cross_hash.py / audit-pro14)
  - senha vazia, contas de máquina, Kerberos por tipo
"""
from __future__ import annotations

import datetime
from collections import Counter
from typing import Optional

from .parsers import EMPTY_NTLM, KERB_TYPES, ParsedDump, Account

RISK_LABELS = {0: "CRITICO", 1: "ALTO", 2: "MEDIO", 3: "BAIXO", 4: "INFO", 5: "LIMPO"}


def is_privileged(sam: str, rid: Optional[int], member_of: str = "") -> bool:
    """Heurística de privilégio (sem grupos do AD é estimativa)."""
    u = (sam or "").lower()
    if rid == 500:
        return True
    if u.startswith(("adm-", "adm_", "dev-", "admin")):
        return True
    if u in ("administrator", "administrador"):
        return True
    mo = (member_of or "").lower()
    for g in ("domain admins", "enterprise admins", "administrators",
              "schema admins", "account operators", "admins do domínio"):
        if g in mo:
            return True
    return False


def _history_risk(acc: Account) -> tuple[int, int]:
    """Risco + tamanho da sequência repetida recente. Portado de audit-pro14."""
    u_h = acc.history
    indices = sorted(u_h.keys())
    h_list = [u_h[i] for i in indices]

    recent_seq = 0
    if h_list:
        recent_seq = 1
        for i in range(len(h_list) - 1):
            if h_list[i] == h_list[i + 1]:
                recent_seq += 1
            else:
                break

    reused_imm = (-1 in u_h and 0 in u_h and u_h[-1] == u_h[0])
    unique = set(h_list)
    all_eq = (len(unique) == 1 and len(h_list) > 1)

    if reused_imm or all_eq:
        risk = 0
    elif recent_seq >= 4:
        risk = 1
    elif recent_seq == 3:
        risk = 2
    elif recent_seq == 2:
        risk = 3
    elif len(unique) < len(h_list):
        risk = 4
    else:
        risk = 5
    return risk, recent_seq


def analyze(dump: ParsedDump, ldap_users: Optional[dict] = None,
            employees: Optional[dict] = None,
            dormant_days: int = 90) -> dict:
    """Produz o dicionário de KPIs + linhas por usuário.

    ldap_users: {sam: {last_logon, pwd_last_set, is_active, member_of, uac, ...}}
    employees:  {sam: {nome, email, area}}
    """
    ldap_users = ldap_users or {}
    employees = employees or {}
    now = datetime.datetime.now()

    rows = []
    risk_counts = [0] * 6
    nt_for_reuse: list[str] = []     # hashes atuais de contas de usuário (p/ reuso global)
    n_active = n_disabled = n_unknown = 0
    n_dormant = n_never = 0
    n_priv = 0
    n_empty_active = 0
    n_history_reused = 0             # contas que repetiram senha pelo histórico
    n_no_change = 0                  # contas cujo histórico é todo igual (nunca trocou)

    for sam, acc in dump.accounts.items():
        if acc.is_machine:
            continue
        lu = ldap_users.get(sam, {})

        # status: LDAP (UAC) tem prioridade; senão usa o status do dump
        if "is_active" in lu:
            is_active = bool(lu["is_active"])
            status = "Enabled" if is_active else "Disabled"
        elif acc.status:
            status = acc.status
            is_active = (status == "Enabled")
        else:
            status, is_active = "Unknown", None

        if is_active is True:
            n_active += 1
        elif is_active is False:
            n_disabled += 1
        else:
            n_unknown += 1

        member_of = lu.get("member_of", "")
        priv = is_privileged(sam, acc.rid, member_of)
        if priv:
            n_priv += 1

        # último login (via LDAP)
        last_logon = lu.get("last_logon")
        if last_logon:
            log_days = max((now - last_logon).days, 0)
            log_fmt = last_logon.strftime("%d/%m/%Y %H:%M")
            if log_days > dormant_days:
                n_dormant += 1
        elif lu:
            log_days, log_fmt = -1, "NUNCA"
            n_never += 1
        else:
            log_days, log_fmt = None, ""   # sem LDAP

        # pwdLastSet (dump ou LDAP)
        pls = acc.pwd_last_set or lu.get("pwd_last_set")
        pwd_days = max((now - pls).days, 0) if pls else None
        pwd_fmt = pls.strftime("%d/%m/%Y %H:%M") if pls else ""

        risk, recent_seq = _history_risk(acc)
        risk_counts[risk] += 1
        if risk <= 4 and len(set(acc.ordered_hashes())) < len(acc.ordered_hashes()):
            n_history_reused += 1
        if len(set(acc.ordered_hashes())) == 1 and len(acc.history) > 1:
            n_no_change += 1

        if acc.nt_current and acc.nt_current != EMPTY_NTLM:
            nt_for_reuse.append(acc.nt_current)
        if acc.nt_current == EMPTY_NTLM and is_active:
            n_empty_active += 1

        emp = employees.get(sam, {})
        rows.append({
            "sam": sam,
            "nome": emp.get("nome", lu.get("displayname", "")),
            "email": emp.get("email", ""),
            "area": emp.get("area", ""),
            "status": status,
            "is_active": 1 if is_active else (0 if is_active is False else None),
            "privileged": priv,
            "risk": risk,
            "risk_label": RISK_LABELS[risk],
            "seq": recent_seq,
            "log_days": log_days,
            "log_fmt": log_fmt,
            "pwd_days": pwd_days,
            "pwd_fmt": pwd_fmt,
            "empty_pw": acc.nt_current == EMPTY_NTLM,
            "n_history": len(acc.history),
        })

    # --- reuso global de NTLM (temNTLMRepetido.py) -----------------------
    total_nt = len(nt_for_reuse)
    counts = Counter(nt_for_reuse)
    uniq = len(counts)
    repeticoes = sum(c - 1 for c in counts.values() if c > 1)
    contas_em_reuso = sum(c for c in counts.values() if c > 1)
    perc_reuso = (repeticoes / total_nt * 100) if total_nt else 0.0
    perc_contas_reuso = (contas_em_reuso / total_nt * 100) if total_nt else 0.0
    top_shared = [
        {"hash": h[:8] + "…", "count": c}
        for h, c in counts.most_common(10) if c > 1
    ]

    n_users = len([a for a in dump.accounts.values() if not a.is_machine])
    den_status = n_active + n_disabled
    kerb = {t: dump.kerberos_by_type.get(t, 0) for t in KERB_TYPES}

    kpis = {
        "n_users": n_users,
        "n_machine": dump.n_machine,
        "n_active": n_active,
        "n_disabled": n_disabled,
        "n_unknown_status": n_unknown,
        "pct_active": (n_active / den_status * 100) if den_status else 0.0,
        "pct_disabled": (n_disabled / den_status * 100) if den_status else 0.0,
        "total_nt": total_nt,
        "unique_nt": uniq,
        "pct_reuso": perc_reuso,
        "pct_contas_reuso": perc_contas_reuso,
        "n_history_reused": n_history_reused,
        "n_no_change": n_no_change,
        "n_privileged": n_priv,
        "n_empty_active": n_empty_active,
        "n_dormant": n_dormant,
        "n_never_logged": n_never,
        "has_ldap": bool(ldap_users),
        "has_employees": bool(employees),
        "risk_counts": risk_counts,
        "top_shared": top_shared,
        "kerberos": kerb,
        "kerberos_total": dump.n_kerb_lines,
    }
    return {"kpis": kpis, "rows": rows}

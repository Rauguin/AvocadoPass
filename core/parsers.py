"""Parsers do secretsdump / NTDS.

Formatos reais suportados (confirmados em dumps de produção):

    USER:RID:LM:NT:::
    USER:RID:LM:NT::: (pwdLastSet=2025-07-21 18:45) (status=Enabled)
    DOM\\administrator_history0:500:LM:NT:::          (entradas de histórico)
    USER:aes256-cts-hmac-sha1-96:HEXKEY               (chaves Kerberos)

Regexes derivadas de:
  - audit-pro14.py  (SECRETDUMP, _history(\\d+), universal_date_parse)
  - preparaHash.py  (KERB_RE)
  - cross_hash.py   (status= / pwdLastSet=)
"""
from __future__ import annotations

import datetime
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

# --- senha NTLM vazia e LM desabilitado ----------------------------------
EMPTY_NTLM = "31d6cfe0d16ae931b73c59d7e0c089c0"
LM_DISABLED = "aad3b435b51404eeaad3b435b51404ee"

# user:rid:lm:nt:::  (garante pegar NT, não LM)
SECRETDUMP_RE = re.compile(
    r"^(?P<user>[^:]+):(?P<rid>\d+):(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):",
    re.IGNORECASE,
)

# sufixo "_historyN" no nome do usuário
HISTORY_RE = re.compile(r"^(?P<base>.+?)_history(?P<idx>\d+)$", re.IGNORECASE)

# anotações do -user-status
STATUS_RE = re.compile(r"\(status=(?P<st>[A-Za-z]+)\)", re.IGNORECASE)
PWDLASTSET_RE = re.compile(
    r"\(pwdLastSet=(?P<d>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(?::\d{2})?)\)"
)

KERB_TYPES = (
    "aes256-cts-hmac-sha1-96",
    "aes128-cts-hmac-sha1-96",
    "des-cbc-md5",
    "des-cbc-crc",
    "rc4_hmac",
)
KERB_RE = re.compile(
    r"^(?P<user>.+?):(?:(?P<rid>\d+):)?(?P<ktype>"
    + "|".join(re.escape(t) for t in KERB_TYPES)
    + r"):(?P<key>[0-9a-fA-F]+)",
    re.IGNORECASE,
)


def universal_date_parse(val) -> Optional[datetime.datetime]:
    """Converte FILETIME (AD) ou strings ISO/BR em datetime naive.

    Portado de audit-pro14.py:universal_date_parse.
    """
    if val is None or val == "":
        return None
    if isinstance(val, datetime.datetime):
        return val.replace(tzinfo=None)
    # FILETIME (100ns desde 1601) — só se for inteiro plausível
    try:
        num = int(val)
        if 0 < num < 2650467743990000000:
            dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=num / 1e7)
            return dt.replace(tzinfo=None)
    except (TypeError, ValueError):
        pass
    s = str(val).strip().replace("T", " ")
    formats = (
        "%Y-%m-%d %H:%M:%S.%f%z", "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S%z", "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M", "%Y-%m-%d",
    )
    for fmt in formats:
        try:
            return datetime.datetime.strptime(s, fmt).replace(tzinfo=None)
        except ValueError:
            continue
    try:
        return datetime.datetime.fromisoformat(s).replace(tzinfo=None)
    except ValueError:
        return None


def strip_domain(user: str) -> str:
    """DOM\\user -> user ; user@dom -> user. Sempre minúsculo."""
    u = (user or "").strip()
    if "\\" in u:
        u = u.split("\\")[-1]
    if "@" in u:
        u = u.split("@")[0]
    return u.lower()


@dataclass
class Account:
    """Conta consolidada a partir do secretsdump (NTLM atual + histórico)."""

    sam: str
    nt_current: Optional[str] = None
    rid: Optional[int] = None
    status: Optional[str] = None            # 'Enabled' | 'Disabled' | None
    pwd_last_set: Optional[datetime.datetime] = None
    # history_index -> nt_hash  (-1 = atual, 0..n = histórico, 0 = mais recente)
    history: dict = field(default_factory=dict)

    def ordered_hashes(self) -> list[str]:
        """Lista de hashes na ordem [-1(atual), 0, 1, 2, ...]."""
        return [self.history[i] for i in sorted(self.history.keys())]

    @property
    def is_machine(self) -> bool:
        return self.sam.endswith("$")


@dataclass
class ParsedDump:
    accounts: dict                          # sam -> Account
    kerberos_by_type: dict                  # ktype -> count
    n_ntlm_lines: int = 0
    n_history_lines: int = 0
    n_kerb_lines: int = 0
    n_machine: int = 0
    n_empty_pw: int = 0
    n_unrecognized: int = 0

    @property
    def n_accounts(self) -> int:
        return len(self.accounts)


def parse_secretsdump(text: str) -> ParsedDump:
    """Parseia o conteúdo completo de um secretsdump em estruturas analisáveis."""
    accounts: dict[str, Account] = {}
    kerb = defaultdict(int)
    n_ntlm = n_hist = n_kerb = n_empty = n_bad = 0

    def get_acc(sam: str) -> Account:
        a = accounts.get(sam)
        if a is None:
            a = Account(sam=sam)
            accounts[sam] = a
        return a

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        m = SECRETDUMP_RE.match(line)
        if m:
            full_user = m.group("user").strip()
            nt = m.group("nt").lower()
            rid = int(m.group("rid"))
            short = strip_domain(full_user)

            hm = HISTORY_RE.match(short)
            if hm:
                n_hist += 1
                base = hm.group("base").lower()
                idx = int(hm.group("idx"))
                acc = get_acc(base)
                acc.history[idx] = nt
            else:
                n_ntlm += 1
                if nt == EMPTY_NTLM:
                    n_empty += 1
                acc = get_acc(short)
                acc.nt_current = nt
                acc.rid = rid
                acc.history[-1] = nt
                st = STATUS_RE.search(line)
                if st:
                    s = st.group("st").lower()
                    acc.status = "Disabled" if s == "disabled" else "Enabled"
                pls = PWDLASTSET_RE.search(line)
                if pls:
                    acc.pwd_last_set = universal_date_parse(pls.group("d"))
            continue

        k = KERB_RE.match(line)
        if k:
            n_kerb += 1
            kerb[k.group("ktype").lower()] += 1
            continue

        n_bad += 1

    n_machine = sum(1 for a in accounts.values() if a.is_machine)
    return ParsedDump(
        accounts=accounts,
        kerberos_by_type=dict(kerb),
        n_ntlm_lines=n_ntlm,
        n_history_lines=n_hist,
        n_kerb_lines=n_kerb,
        n_machine=n_machine,
        n_empty_pw=n_empty,
        n_unrecognized=n_bad,
    )


def parse_cracked(text: str) -> dict[str, str]:
    """Lê o resultado do hashcat (formato 'hash:senha') -> {nthash: senha}.

    Aceita também linhas 'user:hash:senha' (com --user): pega o token 32-hex.
    """
    cracked: dict[str, str] = {}
    nt_token = re.compile(r"\b[0-9a-fA-F]{32}\b")
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        parts = s.split(":")
        # caso simples hash:senha
        if re.fullmatch(r"[0-9a-fA-F]{32}", parts[0].strip()):
            cracked[parts[0].strip().lower()] = ":".join(parts[1:])
            continue
        # caso user:hash:senha
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]{32}", parts[1].strip()):
            cracked[parts[1].strip().lower()] = ":".join(parts[2:])
            continue
        # fallback: primeiro token 32-hex da linha
        m = nt_token.search(s)
        if m:
            h = m.group(0).lower()
            after = s.split(m.group(0), 1)[1].lstrip(":")
            cracked[h] = after
    return cracked

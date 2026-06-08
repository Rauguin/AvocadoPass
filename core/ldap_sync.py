"""Enriquecimento LDAP multi-DC.

Conecta em N controladores de domínio para coletar, por usuário, o último login
(consolidando o máximo entre todos os nós), pwdLastSet, UAC, displayName, etc.

Portado de audit-pro14.py:run_multi_ldap_sync, com:
  - validação/normalização/dedup dos IPs informados pelo operador;
  - retry >= N tentativas por DC (timeout/erro) com backoff;
  - relato de status individual por DC (para a tela /ldap_status);
  - credenciais usadas apenas em memória (nunca persistidas).

O gate de confirmação ("Vou conectar... posso continuar?") é responsabilidade da
camada web (app.py); aqui só conectamos quando explicitamente chamados.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass, field
from typing import Optional

from .parsers import strip_domain, universal_date_parse

try:
    import ldap3
    from ldap3 import NTLM
    LDAP_AVAILABLE = True
except ImportError:  # pragma: no cover
    LDAP_AVAILABLE = False

_HOST_RE = re.compile(r"^[A-Za-z0-9.\-]+$")


def normalize_targets(raw: str) -> tuple[list[str], list[str]]:
    """Recebe texto livre (1 por linha, vírgula ou espaço) com IPs/hosts de DC.

    Retorna (validos_dedup, invalidos). Mantém a ordem de aparição.
    """
    tokens = re.split(r"[\s,;]+", (raw or "").strip())
    seen: set[str] = set()
    valid: list[str] = []
    invalid: list[str] = []
    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        ok = False
        try:
            ipaddress.ip_address(t)
            ok = True
        except ValueError:
            ok = bool(_HOST_RE.match(t)) and "." in t
        key = t.lower()
        if ok:
            if key not in seen:
                seen.add(key)
                valid.append(t)
        else:
            invalid.append(t)
    return valid, invalid


def base_dn_from_domain(domain: str) -> str:
    domain = (domain or "").strip().strip(".")
    if not domain or "." not in domain:
        return ""
    return ",".join(f"DC={p}" for p in domain.split("."))


@dataclass
class DCResult:
    server: str
    status: str = "pending"      # ok | timeout | error
    read: int = 0
    attempts: int = 0
    message: str = ""


@dataclass
class LdapSyncResult:
    users: dict = field(default_factory=dict)   # sam -> dados consolidados
    per_dc: list = field(default_factory=list)  # list[DCResult]
    policy: dict = field(default_factory=dict)  # política de senhas do domínio

    @property
    def ok(self) -> bool:
        return any(d.status == "ok" for d in self.per_dc)

    @property
    def total_read(self) -> int:
        return sum(d.read for d in self.per_dc)


ATTRS = [
    "sAMAccountName", "displayName", "description", "memberOf",
    "userAccountControl", "pwdLastSet", "lastLogon", "lastLogonTimestamp",
]

# atributos da política de senhas (no objeto raiz do domínio)
POLICY_ATTRS = [
    "minPwdLength", "maxPwdAge", "minPwdAge", "pwdHistoryLength",
    "lockoutThreshold", "lockoutDuration", "pwdProperties",
]


def _interval_seconds(val):
    """Segundos (absolutos) de um atributo de intervalo do AD.

    Aceita int (100ns), datetime.timedelta ou string. None se inválido;
    0 / valor mínimo (Int64.Min) = 0 (nunca/não definido).
    """
    import datetime as _dt
    if val is None:
        return None
    if isinstance(val, _dt.timedelta):
        return abs(val.total_seconds())
    try:
        n = int(val)
    except (TypeError, ValueError):
        return None
    if n == 0 or n == -0x8000000000000000:
        return 0
    return abs(n) / 1e7


def _interval_to_days(val):
    """Intervalo do AD em dias (1 casa). 0 = nunca / não definido."""
    secs = _interval_seconds(val)
    if secs is None:
        return None
    return round(secs / 86400, 1)


def _interval_to_minutes(val):
    """Intervalo do AD em minutos (inteiro). 0 = não definido."""
    secs = _interval_seconds(val)
    if secs is None:
        return None
    return round(secs / 60)


def _parse_policy(attrs) -> dict:
    """Interpreta os atributos crus da política em valores legíveis."""
    def first(v):
        if isinstance(v, (list, tuple)):
            return v[0] if v else None
        return v

    pwd_props = first(attrs.get("pwdProperties"))
    try:
        pwd_props = int(pwd_props) if pwd_props is not None else 0
    except (TypeError, ValueError):
        pwd_props = 0
    min_len = first(attrs.get("minPwdLength"))
    hist = first(attrs.get("pwdHistoryLength"))
    lockout = first(attrs.get("lockoutThreshold"))

    return {
        "min_length": int(min_len) if min_len not in (None, "") else None,
        "max_age_days": _interval_to_days(first(attrs.get("maxPwdAge"))),
        "min_age_days": _interval_to_days(first(attrs.get("minPwdAge"))),
        "history_length": int(hist) if hist not in (None, "") else None,
        "lockout_threshold": int(lockout) if lockout not in (None, "") else None,
        "lockout_duration_min": (
            _interval_to_minutes(first(attrs.get("lockoutDuration")))
            if attrs.get("lockoutDuration") is not None else None
        ),
        "complexity": bool(pwd_props & 0x1),
        "reversible_encryption": bool(pwd_props & 0x10),
        "pwd_properties_raw": pwd_props,
    }


def _fetch_policy(conn, base_dn: str) -> dict:
    """Lê a política de senhas no objeto raiz do domínio (search BASE)."""
    try:
        ok = conn.search(base_dn, "(objectClass=*)", search_scope=ldap3.BASE,
                         attributes=POLICY_ATTRS)
        if ok and conn.entries:
            return _parse_policy(conn.entries[0].entry_attributes_as_dict)
    except Exception:
        pass
    return {}


def _merge_user(master: dict, sam: str, attrs) -> None:
    """Consolida atributos de um usuário escolhendo o melhor login entre DCs."""
    dt_pwd = universal_date_parse(attrs.get("pwdLastSet"))
    dt_rep = universal_date_parse(attrs.get("lastLogonTimestamp"))
    dt_loc = universal_date_parse(attrs.get("lastLogon"))
    best = dt_rep
    if dt_loc and (best is None or dt_loc > best):
        best = dt_loc
    uac = attrs.get("userAccountControl") or 0
    try:
        uac = int(uac)
    except (TypeError, ValueError):
        uac = 0

    cur = master.get(sam)
    if cur is None:
        master[sam] = {
            "samaccountname": sam,
            "displayname": str(attrs.get("displayName") or sam),
            "description": str(attrs.get("description") or ""),
            "member_of": str(attrs.get("memberOf") or ""),
            "uac": uac,
            "pwd_last_set": dt_pwd,
            "last_logon": best,
            "is_active": 0 if uac & 2 else 1,
        }
    else:
        if best and (cur["last_logon"] is None or best > cur["last_logon"]):
            cur["last_logon"] = best
        if dt_pwd and (cur["pwd_last_set"] is None or dt_pwd > cur["pwd_last_set"]):
            cur["pwd_last_set"] = dt_pwd


def _query_one_dc(server_ip: str, base_dn: str, bind_user: str, bind_pass: str,
                  master: dict, timeout: int, policy_holder: dict) -> DCResult:
    """Consulta um único DC (sem retry). Lança em caso de erro.

    policy_holder: dict compartilhado; a política de senhas é coletada uma única
    vez (do primeiro DC que responder).
    """
    res = DCResult(server=server_ip)
    server = ldap3.Server(server_ip, get_info=ldap3.ALL, connect_timeout=timeout)
    conn = ldap3.Connection(
        server, user=bind_user, password=bind_pass,
        authentication=NTLM, auto_bind=True, receive_timeout=timeout,
    )
    try:
        if not policy_holder:
            pol = _fetch_policy(conn, base_dn)
            if pol:
                policy_holder.update(pol)
        gen = conn.extend.standard.paged_search(
            search_base=base_dn,
            search_filter="(&(objectClass=user)(objectCategory=person))",
            search_scope=ldap3.SUBTREE,
            attributes=ATTRS,
            paged_size=1000,
            generator=True,
        )
        count = 0
        for entry in gen:
            if "attributes" not in entry:
                continue
            attrs = entry["attributes"]
            sam_raw = attrs.get("sAMAccountName")
            if not sam_raw:
                continue
            sam = strip_domain(str(sam_raw))
            if not sam:
                continue
            _merge_user(master, sam, attrs)
            count += 1
        res.read = count
        res.status = "ok"
        res.message = f"{count} contas lidas"
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
    return res


def sync_dcs(targets: list[str], domain: str, base_dn: Optional[str],
             bind_user: str, bind_pass: str, *, retries: int = 3,
             timeout: int = 10, backoff: float = 2.0) -> LdapSyncResult:
    """Sincroniza todos os DCs. retries>=3 por DC, com backoff em falha/timeout."""
    out = LdapSyncResult()
    if not LDAP_AVAILABLE:
        for ip in targets:
            out.per_dc.append(DCResult(server=ip, status="error",
                                       message="ldap3 não instalado"))
        return out

    bdn = base_dn or base_dn_from_domain(domain)
    if not bdn:
        for ip in targets:
            out.per_dc.append(DCResult(server=ip, status="error",
                                       message="Base DN/domínio inválido"))
        return out

    retries = max(3, int(retries))   # nunca menos de 3 tentativas
    for ip in targets:
        last_msg = ""
        result: Optional[DCResult] = None
        for attempt in range(1, retries + 1):
            try:
                r = _query_one_dc(ip, bdn, bind_user, bind_pass, out.users,
                                  timeout, out.policy)
                r.attempts = attempt
                result = r
                break
            except Exception as exc:  # noqa: BLE001 - reporta motivo ao operador
                last_msg = f"{type(exc).__name__}: {exc}"
                is_to = "timeout" in last_msg.lower() or "timed out" in last_msg.lower()
                if attempt < retries:
                    time.sleep(backoff * attempt)
                    continue
                result = DCResult(
                    server=ip,
                    status="timeout" if is_to else "error",
                    attempts=attempt,
                    message=f"Falhou após {attempt} tentativas — {last_msg}",
                )
        if result is not None:
            out.per_dc.append(result)
    return out

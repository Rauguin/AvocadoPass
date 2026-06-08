"""Estado por job em disco (storage/<job_id>/).

Cada job é uma pasta isolada com:
  meta.json         -> estado do assistente + nome do cliente
  dump.txt          -> secretsdump enviado
  ldap.json         -> usuários consolidados do LDAP (datas em ISO)
  employees.json    -> colaboradores cruzados {sam: {...}}
  cracked.json      -> {nthash: senha}
  ntlm_para_quebrar.txt, reports/...

Sem banco externo; tudo local e expurgável.
"""
from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import shutil
from typing import Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STORAGE = os.path.join(BASE_DIR, "storage")

# ordem do assistente
STATES = ["new", "collected", "ldap", "mapping", "analysis", "crack", "report"]


def _ensure_storage() -> None:
    os.makedirs(STORAGE, exist_ok=True)


def job_dir(job_id: str) -> str:
    return os.path.join(STORAGE, job_id)


def _safe(job_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{6,40}", job_id or ""):
        raise ValueError("job_id inválido")
    return job_id


def create_job(client: str) -> str:
    _ensure_storage()
    job_id = secrets.token_urlsafe(9).replace("-", "_")
    d = job_dir(job_id)
    os.makedirs(d, exist_ok=True)
    save_meta(job_id, {
        "job_id": job_id,
        "client": (client or "Cliente").strip(),
        "state": "new",
        "created": datetime.datetime.now().isoformat(timespec="seconds"),
        "ldap_status": None,      # None | 'waiting' | 'done' | 'skipped'
    })
    return job_id


def list_jobs() -> list[dict]:
    _ensure_storage()
    out = []
    for name in sorted(os.listdir(STORAGE)):
        meta_path = os.path.join(STORAGE, name, "meta.json")
        if os.path.isfile(meta_path):
            try:
                with open(meta_path, encoding="utf-8") as f:
                    out.append(json.load(f))
            except (OSError, json.JSONDecodeError):
                continue
    out.sort(key=lambda m: m.get("created", ""), reverse=True)
    return out


# --- meta ----------------------------------------------------------------
def get_meta(job_id: str) -> dict:
    with open(os.path.join(job_dir(_safe(job_id)), "meta.json"), encoding="utf-8") as f:
        return json.load(f)


def save_meta(job_id: str, meta: dict) -> None:
    with open(os.path.join(job_dir(_safe(job_id)), "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)


def update_meta(job_id: str, **kw) -> dict:
    meta = get_meta(job_id)
    meta.update(kw)
    save_meta(job_id, meta)
    return meta


def advance_state(job_id: str, state: str) -> None:
    """Avança o estado apenas se for adiante na ordem do assistente."""
    meta = get_meta(job_id)
    cur = meta.get("state", "new")
    if STATES.index(state) > STATES.index(cur):
        meta["state"] = state
        save_meta(job_id, meta)


# --- arquivos de texto/JSON ---------------------------------------------
def path_for(job_id: str, name: str) -> str:
    return os.path.join(job_dir(_safe(job_id)), name)


def save_text(job_id: str, name: str, text: str) -> str:
    p = path_for(job_id, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write(text)
    return p


def read_text(job_id: str, name: str) -> Optional[str]:
    p = path_for(job_id, name)
    if not os.path.isfile(p):
        return None
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read()


def _json_default(o):
    if isinstance(o, datetime.datetime):
        return {"__dt__": o.isoformat()}
    raise TypeError(f"não serializável: {type(o)}")


def _json_object_hook(d):
    if "__dt__" in d:
        try:
            return datetime.datetime.fromisoformat(d["__dt__"])
        except ValueError:
            return None
    return d


def save_json(job_id: str, name: str, obj) -> None:
    with open(path_for(job_id, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, default=_json_default)


def load_json(job_id: str, name: str):
    p = path_for(job_id, name)
    if not os.path.isfile(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f, object_hook=_json_object_hook)


def exists(job_id: str, name: str) -> bool:
    return os.path.isfile(path_for(job_id, name))


def purge(job_id: str) -> None:
    d = job_dir(_safe(job_id))
    if os.path.isdir(d):
        shutil.rmtree(d, ignore_errors=True)

"""Testes rápidos dos parsers e da análise contra a amostra."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.parsers import parse_secretsdump, parse_cracked, EMPTY_NTLM  # noqa: E402
from core.analysis import analyze  # noqa: E402
from core.crack import cross  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample")


def _dump():
    with open(os.path.join(SAMPLE, "dump_sample.txt"), encoding="utf-8") as f:
        return parse_secretsdump(f.read())


def test_parse_counts():
    d = _dump()
    # 9 contas de usuário + 1 máquina (DC01$)
    assert d.n_machine == 1
    # administrator e pedro.lima têm histórico
    assert d.accounts["administrator"].history.get(0) is not None
    assert d.accounts["pedro.lima"].history.get(0) is not None
    # kerberos detectado
    assert d.n_kerb_lines == 2
    assert d.kerberos_by_type.get("aes256-cts-hmac-sha1-96") == 1


def test_history_critical():
    d = _dump()
    res = analyze(d)
    rows = {r["sam"]: r for r in res["rows"]}
    # administrator reusou a senha imediatamente (atual == history0) -> risco crítico (0)
    assert rows["administrator"]["risk"] == 0
    # pedro trocou (history difere) -> não crítico
    assert rows["pedro.lima"]["risk"] != 0


def test_reuse_and_status():
    d = _dump()
    res = analyze(d)
    k = res["kpis"]
    # joao e maria compartilham o mesmo hash -> reuso > 0
    assert k["pct_reuso"] > 0
    # ana.costa ativa com senha vazia
    assert k["n_empty_active"] >= 1
    # old.user desativada
    assert k["n_disabled"] >= 1


def test_cross_cracked():
    d = _dump()
    with open(os.path.join(SAMPLE, "cracked_sample.txt"), encoding="utf-8") as f:
        cracked = parse_cracked(f.read())
    assert "8846f7eaee8fb117ad06bdd830b7586c" in cracked
    res = cross(d, cracked)
    k = res["kpis"]
    # administrator e adm-rafael privilegiados e quebrados
    assert k["n_cracked_privileged"] >= 2
    assert k["pct_cracked"] > 0


if __name__ == "__main__":
    test_parse_counts()
    test_history_critical()
    test_reuse_and_status()
    test_cross_cracked()
    print("OK — todos os testes passaram")

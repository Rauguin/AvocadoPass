"""Geração do arquivo de hashes para quebra e dos comandos hashcat.

Estratégia: NTLM modo 1000, em 3 modos —
lista de palavras, regras de permutação e força bruta incremental ≤8.
A exportação usa --show, que produz exatamente 'hash:senha' (formato que o
parser de quebrados espera).
"""
from __future__ import annotations

from .parsers import EMPTY_NTLM, ParsedDump

HASH_FILE = "ntlm_para_quebrar.txt"
POT_FILE = "job.pot"
RESULT_FILE = "resultado_hashcat.txt"


def write_hashes_to_crack(dump: ParsedDump, path: str) -> int:
    """Escreve os NT hashes únicos das contas de usuário (sem máquina/vazio).

    Retorna a quantidade de hashes únicos gravados.
    """
    seen: set[str] = set()
    for acc in dump.accounts.values():
        if acc.is_machine or not acc.nt_current:
            continue
        if acc.nt_current == EMPTY_NTLM:
            continue
        seen.add(acc.nt_current)
    with open(path, "w", encoding="utf-8") as f:
        for h in sorted(seen):
            f.write(h + "\n")
    return len(seen)


def build_commands(wordlist: str = "/usr/share/wordlists/rockyou.txt",
                   rule: str = "oneruletorulethemall.rule",
                   hash_file: str = HASH_FILE,
                   pot: str = POT_FILE,
                   result: str = RESULT_FILE) -> list[dict]:
    """Lista de comandos hashcat (rótulo + comando) prontos para copiar."""
    return [
        {
            "label": "1º — Lista de palavras (rockyou)",
            "cmd": f"hashcat -m 1000 -a 0 {hash_file} {wordlist} -O --potfile-path={pot}",
        },
        {
            "label": "2º — Regras de permutação",
            "cmd": f"hashcat -m 1000 -a 0 {hash_file} {wordlist} "
                   f"-r {rule} -O --potfile-path={pot}",
        },
        {
            "label": "3º — Força bruta incremental (≤8)",
            "cmd": f"hashcat -m 1000 -a 3 {hash_file} -i --increment-max=8 "
                   f"?a?a?a?a?a?a?a?a -O --potfile-path={pot}",
        },
        {
            "label": "Exportar resultado p/ upload (gera hash:senha)",
            "cmd": f"hashcat -m 1000 {hash_file} --potfile-path={pot} "
                   f"--show > {result}",
        },
    ]

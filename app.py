#!/usr/bin/env python3
"""Password Assessment Web — servidor local e guiado.

Roda só em 127.0.0.1, sem dependências externas/CDN. Conduz o operador:
  /new -> /collect(dump) -> /ldap(gate+retry) -> /mapping(xlsx) ->
  /analysis -> /crack -> /report

Privacidade: nenhum dado sai do SO; credenciais LDAP só em memória.
"""
from __future__ import annotations

import os
import secrets

from flask import (Flask, abort, flash, redirect, render_template, request,
                   send_file, url_for)

from core import analysis as analysis_mod
from core import crack as crack_mod
from core import employees as emp_mod
from core import hashcat_cmd, reports, store
from core.ldap_sync import normalize_targets, sync_dcs
from core.parsers import parse_cracked, parse_secretsdump

app = Flask(__name__)
app.config["SECRET_KEY"] = secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 512 * 1024 * 1024   # 512 MB (dumps grandes)


@app.after_request
def _harden(resp):
    # bloqueia origens externas (offline) e reduz vazamento de metadados
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; img-src 'self' data:; connect-src 'self'; "
        "form-action 'self'; base-uri 'self'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


def _dump(job_id):
    text = store.read_text(job_id, "dump.txt")
    if text is None:
        abort(404, "Dump não encontrado para este job.")
    return parse_secretsdump(text)


def _ldap_users(job_id):
    return store.load_json(job_id, "ldap.json") or {}


def _employees(job_id):
    return store.load_json(job_id, "employees.json") or {}


# =========================================================================
# Home / criação de job
# =========================================================================
@app.route("/")
def index():
    return render_template("index.html", jobs=store.list_jobs())


@app.route("/new", methods=["POST"])
def new_job():
    client = request.form.get("client", "").strip() or "Cliente"
    job_id = store.create_job(client)
    return redirect(url_for("collect", job_id=job_id))


# =========================================================================
# Etapa 2 — Coleta (guiada) + upload do secretsdump
# =========================================================================
@app.route("/job/<job_id>/collect", methods=["GET", "POST"])
def collect(job_id):
    meta = store.get_meta(job_id)
    if request.method == "POST":
        text = ""
        f = request.files.get("dumpfile")
        if f and f.filename:
            text = f.read().decode("utf-8", errors="replace")
        else:
            text = request.form.get("dumptext", "")
        if not text.strip():
            flash("Envie o arquivo do secretsdump ou cole o conteúdo.", "error")
            return redirect(url_for("collect", job_id=job_id))
        store.save_text(job_id, "dump.txt", text)
        dump = parse_secretsdump(text)
        store.advance_state(job_id, "collected")
        store.update_meta(job_id, dump_summary={
            "accounts": dump.n_accounts, "ntlm": dump.n_ntlm_lines,
            "history": dump.n_history_lines, "kerb": dump.n_kerb_lines,
            "machine": dump.n_machine, "empty": dump.n_empty_pw,
            "bad": dump.n_unrecognized,
        })
        return redirect(url_for("ldap", job_id=job_id))

    summary = meta.get("dump_summary")
    return render_template("collect.html", meta=meta, summary=summary)


# =========================================================================
# Etapa 3 — LDAP multi-DC: gate de confirmação + retry
# =========================================================================
@app.route("/job/<job_id>/ldap", methods=["GET", "POST"])
def ldap(job_id):
    meta = store.get_meta(job_id)

    if request.method == "POST":
        action = request.form.get("action")

        if action == "skip":
            store.update_meta(job_id, ldap_status="skipped")
            store.advance_state(job_id, "ldap")
            return redirect(url_for("mapping", job_id=job_id))

        # valida IPs e prepara o gate
        raw = request.form.get("dc_ips", "")
        valid, invalid = normalize_targets(raw)
        domain = request.form.get("domain", "").strip()
        base_dn = request.form.get("base_dn", "").strip()
        bind_user = request.form.get("bind_user", "").strip()
        bind_pass = request.form.get("bind_pass", "")

        if action == "validate":
            # mostra o gate "Vou conectar... posso continuar?"
            store.update_meta(job_id, ldap_status="waiting")
            return render_template("ldap_confirm.html", meta=meta, valid=valid,
                                   invalid=invalid, domain=domain, base_dn=base_dn,
                                   bind_user=bind_user, bind_pass=bind_pass)

        if action == "wait":
            # operador escolheu aguardar: não conecta, fica no estado waiting
            store.update_meta(job_id, ldap_status="waiting")
            flash("Aguardando autorização. Nenhuma conexão foi feita.", "info")
            return redirect(url_for("ldap", job_id=job_id))

        if action == "authorize":
            if not valid:
                flash("Nenhum IP de DC válido informado.", "error")
                return redirect(url_for("ldap", job_id=job_id))
            if not bind_user or (not domain and not base_dn):
                flash("Informe usuário de bind e domínio (ou Base DN).", "error")
                return redirect(url_for("ldap", job_id=job_id))
            result = sync_dcs(valid, domain, base_dn or None, bind_user, bind_pass,
                              retries=3, timeout=10)
            # persiste só os dados (sem credenciais)
            store.save_json(job_id, "ldap.json", result.users)
            if result.policy:
                store.save_json(job_id, "policy.json", result.policy)
            store.update_meta(
                job_id, ldap_status="done",
                ldap_per_dc=[d.__dict__ for d in result.per_dc],
                ldap_total=result.total_read,
                has_policy=bool(result.policy),
            )
            store.advance_state(job_id, "ldap")
            return render_template("ldap_status.html", meta=store.get_meta(job_id),
                                   per_dc=result.per_dc, total=result.total_read,
                                   n_users=len(result.users), policy=result.policy)

    return render_template("ldap.html", meta=meta)


# =========================================================================
# Etapa 4 — Colaboradores (Excel) + mapeamento de colunas
# =========================================================================
@app.route("/job/<job_id>/mapping", methods=["GET", "POST"])
def mapping(job_id):
    meta = store.get_meta(job_id)

    if request.method == "POST":
        action = request.form.get("action")
        if action == "skip":
            store.advance_state(job_id, "mapping")
            return redirect(url_for("analysis", job_id=job_id))

        if action == "upload":
            f = request.files.get("xlsx")
            if not f or not f.filename:
                flash("Selecione o arquivo .xlsx de colaboradores.", "error")
                return redirect(url_for("mapping", job_id=job_id))
            path = store.path_for(job_id, "colaboradores.xlsx")
            f.save(path)
            try:
                sheets = emp_mod.list_sheets(path)
                sheet = sheets[0]
                _, headers = emp_mod.read_headers(path, sheet)
            except Exception as exc:  # noqa: BLE001
                flash("Não foi possível ler o Excel. Se ele tiver proteção por "
                      "DRM/rótulo de confidencialidade ou senha, remova a proteção "
                      f"e salve uma cópia .xlsx antes de enviar. Detalhe: {exc}",
                      "error")
                return redirect(url_for("mapping", job_id=job_id))
            guess = emp_mod.guess_mapping(headers)
            return render_template("mapping.html", meta=meta, headers=headers,
                                   guess=guess, sheets=sheets, sheet=sheet,
                                   uploaded=True)

        if action == "confirm":
            path = store.path_for(job_id, "colaboradores.xlsx")
            sheet = request.form.get("sheet") or None

            def gi(name):
                v = request.form.get(name, "-1")
                try:
                    return int(v)
                except ValueError:
                    return -1
            m = {"login": gi("login"), "nome": gi("nome"),
                 "email": gi("email"), "area": gi("area")}
            try:
                emps = emp_mod.load_employees(path, m, sheet)
            except Exception as exc:  # noqa: BLE001
                flash(str(exc), "error")
                return redirect(url_for("mapping", job_id=job_id))
            store.save_json(job_id, "employees.json", emps)
            store.update_meta(job_id, n_employees=len(emps))
            store.advance_state(job_id, "mapping")
            flash(f"{len(emps)} colaboradores cruzados.", "info")
            return redirect(url_for("analysis", job_id=job_id))

    return render_template("mapping.html", meta=meta, uploaded=False)


# =========================================================================
# Etapa 5 — Análise + comandos hashcat
# =========================================================================
@app.route("/job/<job_id>/analysis")
def analysis(job_id):
    meta = store.get_meta(job_id)
    dump = _dump(job_id)
    result = analysis_mod.analyze(dump, _ldap_users(job_id), _employees(job_id))
    store.save_json(job_id, "analysis.json", result)

    n = hashcat_cmd.write_hashes_to_crack(dump, store.path_for(job_id, hashcat_cmd.HASH_FILE))
    wl = request.args.get("wordlist", "/usr/share/wordlists/rockyou.txt")
    rule = request.args.get("rule", "oneruletorulethemall.rule")
    cmds = hashcat_cmd.build_commands(wordlist=wl, rule=rule)
    store.advance_state(job_id, "analysis")

    rows = sorted(result["rows"], key=lambda r: (r["risk"], -(r["seq"] or 0)))
    return render_template("analysis.html", meta=meta, kpis=result["kpis"],
                           rows=rows[:500], n_rows=len(result["rows"]),
                           n_hashes=n, cmds=cmds, wordlist=wl, rule=rule)


@app.route("/job/<job_id>/download/hashes")
def download_hashes(job_id):
    p = store.path_for(job_id, hashcat_cmd.HASH_FILE)
    if not os.path.isfile(p):
        abort(404)
    return send_file(p, as_attachment=True, download_name=hashcat_cmd.HASH_FILE)


# =========================================================================
# Etapa 6 — Senhas quebradas
# =========================================================================
@app.route("/job/<job_id>/crack", methods=["GET", "POST"])
def crack(job_id):
    meta = store.get_meta(job_id)
    if request.method == "POST":
        text = ""
        f = request.files.get("crackfile")
        if f and f.filename:
            text = f.read().decode("utf-8", errors="replace")
        else:
            text = request.form.get("cracktext", "")
        if not text.strip():
            flash("Envie o resultado do hashcat (hash:senha).", "error")
            return redirect(url_for("crack", job_id=job_id))
        cracked = parse_cracked(text)
        store.save_json(job_id, "cracked.json", cracked)
        store.advance_state(job_id, "crack")

    cracked = store.load_json(job_id, "cracked.json")
    ck = None
    rows = []
    if cracked:
        dump = _dump(job_id)
        res = crack_mod.cross(dump, cracked, _ldap_users(job_id), _employees(job_id))
        store.save_json(job_id, "crack_result.json", res)
        ck = res["kpis"]
        rows = res["rows"]
    return render_template("crack.html", meta=meta, ck=ck, rows=rows[:500],
                           n_rows=len(rows))


# =========================================================================
# Etapa 7 — Relatórios
# =========================================================================
@app.route("/job/<job_id>/report")
def report(job_id):
    meta = store.get_meta(job_id)
    analysis_res = store.load_json(job_id, "analysis.json")
    if not analysis_res:
        dump = _dump(job_id)
        analysis_res = analysis_mod.analyze(dump, _ldap_users(job_id), _employees(job_id))
        store.save_json(job_id, "analysis.json", analysis_res)
    crack_res = store.load_json(job_id, "crack_result.json")
    crack_kpis = crack_res["kpis"] if crack_res else None
    policy = store.load_json(job_id, "policy.json")

    os.makedirs(store.path_for(job_id, "reports"), exist_ok=True)
    client = meta.get("client", "Cliente")
    docx_p = store.path_for(job_id, "reports/relatorio.docx")
    xlsx_p = store.path_for(job_id, "reports/dashboard.xlsx")
    csv_p = store.path_for(job_id, "reports/consolidado.csv")
    reports.generate_docx(docx_p, client=client, kpis=analysis_res["kpis"],
                          crack_kpis=crack_kpis, policy=policy)
    reports.generate_xlsx(xlsx_p, analysis_res["rows"])
    reports.generate_csv(csv_p, analysis_res["rows"])
    store.advance_state(job_id, "report")
    return render_template("report.html", meta=meta, has_crack=bool(crack_res))


@app.route("/job/<job_id>/download/report/<kind>")
def download_report(job_id, kind):
    names = {"docx": ("reports/relatorio.docx", "relatorio.docx"),
             "xlsx": ("reports/dashboard.xlsx", "dashboard.xlsx"),
             "csv": ("reports/consolidado.csv", "consolidado.csv")}
    if kind not in names:
        abort(404)
    rel, dl = names[kind]
    p = store.path_for(job_id, rel)
    if not os.path.isfile(p):
        abort(404)
    return send_file(p, as_attachment=True, download_name=dl)


# =========================================================================
# Expurgo
# =========================================================================
@app.route("/job/<job_id>/purge", methods=["POST"])
def purge(job_id):
    store.purge(job_id)
    flash("Dados do projeto expurgados do disco.", "info")
    return redirect(url_for("index"))


if __name__ == "__main__":
    host = os.environ.get("PA_HOST", "127.0.0.1")
    port = int(os.environ.get("PA_PORT", "5000"))
    app.run(host=host, port=port, debug=False)

<p align="center">
  <img src="static/caramelo.jpeg" alt="Caramelo Storm" width="160">
</p>

<h1 align="center">AvocadoPass</h1>

<p align="center">
  <strong>Relatório rápido de Password Assessment de Active Directory.</strong><br>
  Sobe o secretsdump, enriquece via LDAP, cruza com os colaboradores e gera
  relatório (DOCX/Excel/CSV) em minutos — tudo local.
</p>

<p align="center">
  <em>Feito por <strong>Avocado</strong> · equipe <strong>Caramelo Storm</strong></em><br>
  <a href="https://www.linkedin.com/in/rafael-raugi/">💼 LinkedIn</a> ·
  <a href="https://www.youtube.com/@avocado-shell">📺 YouTube @avocado-shell</a>
</p>

---

Servidor web **local e guiado** que consolida todo o fluxo de password assessment
de Active Directory num único lugar: você sobe o **secretsdump**, o servidor
coleta o **último login nos DCs via LDAP** (com sua autorização), cruza com a
planilha de **colaboradores**, calcula as métricas tratadas e gera os
**relatórios** (DOCX, Excel e CSV). O objetivo é simples: **sair de um dump bruto
para um relatório apresentável o mais rápido possível.**

> 🔒 **Privacidade:** tudo roda em `127.0.0.1`, sem CDN, telemetria ou qualquer
> envio externo. Os únicos acessos de rede são o **LDAP aos DCs do cliente**, e
> sempre passam por um **gate de confirmação** (“Vou conectar… posso continuar?”).
> Os dados ficam em `storage/<job_id>/` e podem ser **expurgados** com um clique.
> Use em máquina/rede isolada — os arquivos contêm dados pessoais.

## O que ele faz

1. **Coleta** — instrui o comando `impacket-secretsdump` e recebe o upload do dump.
2. **LDAP (opcional, automático)** — você informa **quantos IPs de DC quiser**; o
   servidor valida/deduplica, pede autorização e então consulta cada DC
   (**retry ≥ 3×** em timeout), consolidando o **melhor último login** entre os nós.
3. **Colaboradores (opcional)** — upload do `.xlsx` e **mapeamento das colunas na
   tela** (login, nome, e-mail, área).
4. **Análise** — % reuso de senha, % ativos × desativados, quantos repetiram senha
   pelo histórico, contas privilegiadas/dormentes/senha vazia, Kerberos por tipo,
   e tabela por usuário com risco. Mostra os **comandos hashcat** prontos e o
   arquivo de hashes para download.
5. **Quebra** — upload do resultado do hashcat (`hash:senha`); calcula %
   descoberto, quebrados ativos/privilegiados, top senhas e distribuição de tamanho.
6. **Relatório** — gera **DOCX**, **Excel** (dashboard) e **CSV**, já assinados
   pela equipe Caramelo Storm.

## Como rodar

### Nativo (Linux/Kali)
```bash
cd pwassess-web
./run.sh
# abra http://127.0.0.1:5000
```

### Nativo (Windows)
```powershell
cd pwassess-web
./run.ps1
```

### Docker
```bash
cd pwassess-web
docker compose up --build
# abra http://127.0.0.1:5000
```
> Para o LDAP alcançar os DCs a partir do container, ele precisa de rota até a
> rede deles. Se os DCs só forem visíveis pelo host, rode com a rede do host:
> `docker compose run --rm --network host pwassess` (ou ajuste o compose).

> ⚠️ **Atenção ao expor o servidor:** por padrão o bind é `127.0.0.1` e **não há
> autenticação** — o app pressupõe uso local e single-user. Se você setar
> `PA_HOST=0.0.0.0`, qualquer um na rede acessa os dumps e relatórios. Só faça
> isso em rede isolada e, de preferência, atrás de um proxy com autenticação.

## Comandos hashcat sugeridos (NTLM modo 1000)

```
hashcat -m 1000 -a 0 ntlm_para_quebrar.txt rockyou.txt -O --potfile-path=job.pot
hashcat -m 1000 -a 0 ntlm_para_quebrar.txt rockyou.txt -r oneruletorulethemall.rule -O --potfile-path=job.pot
hashcat -m 1000 -a 3 ntlm_para_quebrar.txt -i --increment-max=8 ?a?a?a?a?a?a?a?a -O --potfile-path=job.pot
hashcat -m 1000 ntlm_para_quebrar.txt --potfile-path=job.pot --show > resultado_hashcat.txt
```
O último comando gera exatamente o formato `hash:senha` esperado no upload da etapa 5.

## Testar com a amostra

```bash
cd pwassess-web
python sample/make_sample_xlsx.py          # gera colaboradores_sample.xlsx
python -m pytest tests/ -q                 # ou: python tests/test_core.py
```
Na interface, use `sample/dump_sample.txt`, depois `sample/cracked_sample.txt` e
o `sample/colaboradores_sample.xlsx`. No LDAP, teste o gate **Aguardar** e um IP
inalcançável (deve tentar 3× e reportar timeout). Os dados de amostra são
**totalmente fictícios** (domínio `CARAMELOSTORM.LOCAL`, hashes NTLM públicos).

## Coleta do secretsdump (referência)
```bash
impacket-secretsdump -just-dc-ntlm -user-status -history DOMINIO/usuario@IP_DO_DC | tee dump.txt
```
- `-user-status` traz `(status=Enabled/Disabled)` (ativo/inativo direto do dump);
- `-history` traz as entradas `_historyN` (necessárias para a análise de reuso).

## Estrutura
```
app.py            servidor Flask + máquina de estados do assistente
core/             parsers, ldap_sync, analysis, crack, employees, hashcat_cmd, reports, store
templates/        telas do assistente (Jinja2)
static/           CSS/JS próprios + logo (offline)
sample/           dados fictícios para teste
storage/          jobs (gitignored, expurgável)
```

## Privacidade & segurança (detalhes)
- Bind padrão `127.0.0.1`; CSP bloqueia origens externas.
- Credenciais de bind LDAP usadas **só em memória**, nunca gravadas nem logadas.
- `.gitignore` cobre dumps, hashes, resultados, planilhas e `storage/`.
- Botão **Expurgar dados** apaga toda a pasta do projeto do disco.
- Não versione dados reais de cliente: o repositório só contém amostras fictícias.

## Licença

[MIT](LICENSE) — uso autorizado apenas em assessments com autorização por escrito.

---

<p align="center">
  <sub>⚡ <strong>Caramelo Storm</strong> ·
  <a href="https://www.linkedin.com/in/rafael-raugi/">LinkedIn</a> ·
  <a href="https://www.youtube.com/@avocado-shell">YouTube @avocado-shell</a></sub>
</p>

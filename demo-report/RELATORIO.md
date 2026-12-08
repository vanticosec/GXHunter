# Relatorio de pentest em aplicacao GeneXus

**Alvo:** `http://127.0.0.1:8074`  
**Ferramenta:** GXHunter v0.1.0 (GeneXus Object & Endpoint Hunter)  
**Data:** 08/12/2026 04:52:02 a 08/12/2026 04:52:19 (16.6s)  
**Modo:** ativo · sem credenciais  
**Requisicoes:** 4839 (0 erros, 1.2 MiB transferidos, 292.3 req/s)  

> Escopo autorizado. Este relatorio documenta apenas observacoes tecnicas obtidas por requisicoes HTTP ao alvo informado.

## 1. Sumario executivo

A varredura identificou **47 achados relevantes** (mais 3 informativos) em `127.0.0.1:8074`. Pontuacao de risco agregada: **100/100**.

| Severidade | Qtd |
|---|---|
| 🔴 Critica | 19 |
| 🟠 Alta | 17 |
| 🟡 Media | 8 |
| 🔵 Baixa | 3 |
| ⚪ Informativa | 3 |

**Plataforma confirmada:** GeneXus, gerador **.NET (.aspx)**, confianca 1.0. Versao do runtime: **18.0.9.132220** (via /servlet/com.genexus.webpanels.gxver (servlet gxver)). GAM (GeneXus Access Manager) presente.

### Principais achados

1. 🔴 **Business Component REST aceita escrita sem autorizacao** em `http://127.0.0.1:8074/rest/CLIENTE`
2. 🔴 **Arquivo de configuracao do runtime acessivel pela web** em `http://127.0.0.1:8074/web.config`
3. 🔴 **Credencial exposta em mensagem de erro de http://127.0.0.1:8074/HCLIENTE.aspx: string de conexao SQL Server** em `http://127.0.0.1:8074/HCLIENTE.aspx`
4. 🔴 **Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WAUDITORIALOG.aspx: string de conexao SQL Server** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx`
5. 🔴 **Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WPARAMSISTEMA.aspx: string de conexao SQL Server** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx`
6. 🔴 **Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WRELATORIOADM.aspx: string de conexao SQL Server** em `http://127.0.0.1:8074/WRELATORIOADM.aspx`
7. 🔴 **Credencial exposta em arquivo /conexao.txt: string de conexao SQL Server** em `http://127.0.0.1:8074/conexao.txt`
8. 🔴 **Credencial exposta em arquivo /web.config: string de conexao SQL Server** em `http://127.0.0.1:8074/web.config`

### Superficie mapeada

- **14** objetos GeneXus confirmados (de 20 candidatos observados)
- **7** objetos respondem sem autenticacao · 7 protegidos
- **46** endpoints catalogados · **9** parametros · **2** formularios
- **1** amostras de GXState coletadas
- Fuzzing: 1308 candidatos de objeto x 2 templates de URL = 2616 requisicoes planejadas

## 2. Metodologia e calibracao

Antes da enumeracao foi medida a resposta do alvo para recurso que nao existe, para separar objeto real de pagina de erro amigavel. Status observados nesse caso: `200, 404`; tamanhos de referencia: [22, 173]; pagina de login identificada em `/login.aspx`.

### Modulos executados

| Modulo | Status | Tempo | Requisicoes | Achados |
|---|---|---|---|---|
| fingerprint | Fingerprint da plataforma GeneXus | ok | 0.02s | 13 | 2 |
| framework | Caminhos do framework e arquivos de configuracao | ok | 3.04s | 130 | 6 |
| assets | Artefatos do cliente e arquivos de descoberta | ok | 1.28s | 42 | 7 |
| objects | Enumeracao de objetos GeneXus (fuzzing) | ok | 6.71s | 3830 | 1 |
| access | Controle de acesso por objeto | ok | 0.02s | 21 | 8 |
| gxstate | Analise do GXState (estado do cliente) | ok | 0.01s | 4 | 2 |
| gam | GeneXus Access Manager (autenticacao) | ok | 0.03s | 33 | 4 |
| services | APIs REST e web services | ok | 2.94s | 163 | 2 |
| misconfig | Misconfiguration, transporte e cabecalhos | ok | 1.93s | 132 | 12 |
| injection | Injecao (SQLi, XSS), IDOR e open redirect | ok | 0.55s | 451 | 6 |

## 3. Fingerprint da plataforma

| Item | Valor |
|---|---|
| GeneXus | sim |
| Confianca | 1.0 |
| Gerador | .NET (.aspx) |
| Versao do runtime | 18.0.9.132220 |
| Fonte da versao | /servlet/com.genexus.webpanels.gxver (servlet gxver) |
| Pacote Java | `-` |
| GAM | detectado |
| Header `server` | `GX/18.0 ` |
| Header `x-powered-by` | `GeneXus` |

### Marcadores encontrados

| Marcador | Onde | Significado |
|---|---|---|
| `X-Powered-By: GeneXus` | header x-powered-by | header do runtime |
| `Server: GX*` | header server | header do servidor GeneXus |
| `cookie de sessao GX*` | header set-cookie | cookie do runtime GeneXus |
| `campo oculto GXState` | corpo HTML/JS | estado serializado do web panel, campo que so o GeneXus usa |
| `campo oculto GXCmpContext` | corpo HTML/JS | contexto de web component GeneXus |
| `/gxres/gxgral.js` | corpo HTML/JS | runtime JS do framework |
| `/gxres/gxmsglist.js` | corpo HTML/JS | lista de mensagens do runtime |
| `/gxres/` | corpo HTML/JS | diretorio de recursos do framework |
| `comentario GeneXus no HTML` | corpo HTML/JS | comentario do gerador |
| `string "GeneXus" no corpo` | corpo HTML/JS | mencao a plataforma |
| `ids gxpN_CAMPO` | corpo HTML/JS | convencao de id de campo do GeneXus |
| `parametros GXM_gxpN_` | corpo HTML/JS | atributo de tabela no form (alvo primario de injecao) |
| `variaveis vNOME` | corpo HTML/JS | convencao de variavel GeneXus (&Var) |
| `artefatos gx* no JS` | corpo HTML/JS | artefatos do framework |

## 4. Achados detalhados

### 4.1 🔴 Business Component REST aceita escrita sem autorizacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/rest/CLIENTE` |
| **CWE** | CWE-284 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Modulo** | services |
| **ID** | `2111fe366beb` |

**Observado neste alvo**

A rota /rest/CLIENTE, que ja responde leitura sem token, nao rejeitou metodos de escrita sem autenticacao: POST -> HTTP 400, DELETE -> HTTP 404 (identificador inexistente). As respostas (4xx de validacao, nao 401/403/405) indicam que o metodo esta habilitado e a requisicao chegou a camada de validacao de dados, nao a de autenticacao. A gravacao efetiva deve ser confirmada com corpo valido em ambiente autorizado. O metodo DELETE tambem e alcancavel sem autenticacao: testado contra o identificador inexistente 999000111222 (cuja leitura retorna 404), respondeu HTTP 404 em vez de 401, 403 ou 405. Ou seja, chegou a logica de remocao e so nao achou o registro. Nenhum dado foi removido neste teste.

**Descricao da classe**

O endpoint REST do Business Component aceitou metodo de escrita (POST/PUT/PATCH/DELETE) sem autenticacao ou sem permissao adequada. Business Components expostos herdam o CRUD completo quando nao ha restricao explicita por operacao.

**Impacto.** Criacao, alteracao e exclusao de registros de negocio por terceiro nao autenticado.

<details><summary>Dados tecnicos</summary>

```json
{
  "rota": "/rest/CLIENTE",
  "metodos": {
    "POST": 400
  },
  "delete": {
    "status": 404,
    "bytes": 71,
    "probe_id": "999000111222",
    "get_status": 404,
    "url": "/rest/CLIENTE/999000111222",
    "reachable": true,
    "nota": "metodo alcancou a logica de remocao com identificador inexistente"
  },
  "allow_header": "GET, POST, HEAD, OPTIONS"
}
```

</details>

<details><summary>Evidencia</summary>

**`POST http://127.0.0.1:8074/rest/CLIENTE`** → HTTP 400 · 72 bytes · 0.7ms

```http
{"__gxhunter_probe": 
```

```html
{"error": [{"code": "VALIDATION", "message": "Campo Nome obrigatorio"}]}
```

</details>

**Recomendacao.** Restringir os metodos expostos ao minimo necessario e exigir autorizacao especifica por operacao de escrita.

---

### 4.2 🔴 Arquivo de configuracao do runtime acessivel pela web

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/web.config` |
| **CWE** | CWE-538 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | framework |
| **ID** | `f04044dcf9ca` |

**Observado neste alvo**

O arquivo /web.config (web.config (.NET), string de conexao e chaves) e servido pelo servidor web com HTTP 200 e 485 bytes de conteudo de configuracao.

**Descricao da classe**

Arquivo de configuracao do runtime GeneXus e servido pelo servidor web (web.config, appsettings.json, client.exe.config, gxcfg.xml sob /WEB-INF/classes, gx.log). Esses arquivos concentram string de conexao, credenciais de integracao e chaves de cifra da aplicacao.

**Impacto.** Credenciais de banco e chaves de cifra em claro: acesso direto aos dados, muitas vezes contornando toda a aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "arquivo": "/web.config",
  "tipo": "text/xml",
  "bytes": 485
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/web.config`** → HTTP 200 · 485 bytes · 3.5ms

```html
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="GXDB" connectionString="Data Source=sql01.interno;Initial Catalog=APPPROD;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;" providerName="System.Data.SqlClient"/>
  </connectionStrings>
  <appSettings>
    <add key="GX_CRYPTO_KEY" value="CHAVE-FALSA-LAB"/>
    <add key="JavascriptDebugMode" value="1"/>
  </appSettings>
  <system.web><customErrors mode="Off"/></system.web>
</configuration>
```

</details>

**Recomendacao.** Bloquear o download desses arquivos no servidor web, mover segredos para cofre/variavel de ambiente, cifrar valores com GxEncryptCMD e trocar as chaves padrao de cifra (usar chave distinta por aplicacao).

---

### 4.3 🔴 Credencial exposta em mensagem de erro de http://127.0.0.1:8074/HCLIENTE.aspx: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/HCLIENTE.aspx` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `f79b4b114f67` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em mensagem de erro de http://127.0.0.1:8074/HCLIENTE.aspx. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "mensagem de erro de http://127.0.0.1:8074/HCLIENTE.aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/HCLIENTE.aspx?ClienteId=abc`

```
o FROM CLIENTE WHERE ClienteId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

**trecho mascarado** em `http://127.0.0.1:8074/HCLIENTE.aspx?ClienteId=abc`

```
teId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.4 🔴 Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WAUDITORIALOG.aspx: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WAUDITORIALOG.aspx` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `3f1c24df46a0` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em mensagem de erro de http://127.0.0.1:8074/WAUDITORIALOG.aspx. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "mensagem de erro de http://127.0.0.1:8074/WAUDITORIALOG.aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx?ClienteId=abc`

```
o FROM CLIENTE WHERE ClienteId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

**trecho mascarado** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx?ClienteId=abc`

```
teId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.5 🔴 Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WPARAMSISTEMA.aspx: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WPARAMSISTEMA.aspx` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `c93b89249867` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em mensagem de erro de http://127.0.0.1:8074/WPARAMSISTEMA.aspx. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "mensagem de erro de http://127.0.0.1:8074/WPARAMSISTEMA.aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx?ClienteId=abc`

```
o FROM CLIENTE WHERE ClienteId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

**trecho mascarado** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx?ClienteId=abc`

```
teId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.6 🔴 Credencial exposta em mensagem de erro de http://127.0.0.1:8074/WRELATORIOADM.aspx: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `03fe2d066eec` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em mensagem de erro de http://127.0.0.1:8074/WRELATORIOADM.aspx. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "mensagem de erro de http://127.0.0.1:8074/WRELATORIOADM.aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/WRELATORIOADM.aspx?ClienteId=abc`

```
o FROM CLIENTE WHERE ClienteId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

**trecho mascarado** em `http://127.0.0.1:8074/WRELATORIOADM.aspx?ClienteId=abc`

```
teId = 'abc'    ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SE************;    at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.7 🔴 Credencial exposta em arquivo /conexao.txt: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/conexao.txt` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `575fcd3a7f82` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em arquivo /conexao.txt. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "arquivo /conexao.txt"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/conexao.txt`

```
Server=sql01.interno;Database=APPPROD;User Id=gxapp;Password=SE************; 
```

**trecho mascarado** em `http://127.0.0.1:8074/conexao.txt`

```
Server=sql01.interno;Database=APPPROD;User Id=gxapp;Password=SE************; 
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.8 🔴 Credencial exposta em arquivo /web.config: string de conexao SQL Server

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/web.config` |
| **CWE** | CWE-522 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | framework |
| **ID** | `c5e3fdf93536` |

**Observado neste alvo**

Padrao de string de conexao SQL Server encontrado em arquivo /web.config. O valor foi mascarado neste relatorio; o original esta acessivel na resposta HTTP.

**Descricao da classe**

Credencial de banco de dados aparece em resposta HTTP (arquivo de configuracao servido, stack trace ou pagina de erro).

**Impacto.** Acesso direto ao banco de dados com as permissoes da aplicacao.

<details><summary>Dados tecnicos</summary>

```json
{
  "padrao": "usuario/senha de banco",
  "onde": "arquivo /web.config"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/web.config`

```
 <connectionStrings>     <add name="GXDB" connectionString="Data Source=sql01.interno;Initial Catalog=APPPROD;User Id=gxapp;Password=SE************;" providerName="System.Data.SqlClient"/>   </connectionStri
```

**trecho mascarado** em `http://127.0.0.1:8074/web.config`

```
onString="Data Source=sql01.interno;Initial Catalog=APPPROD;User Id=gxapp;Password=SE************;" providerName="System.Data.SqlClient"/>   </connectionStri
```

</details>

**Recomendacao.** Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, restringir as permissoes do usuario de banco ao minimo necessario.

---

### 4.9 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/GAMExampleUserList.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `f2cf18281eb2` |

**Observado neste alvo**

O objeto GAMExampleUserList (gam) retorna HTTP 200 com 1507 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "GAMExampleUserList",
  "tipo": "gam",
  "tags_de_risco": [
    "administrativo"
  ],
  "status": 200,
  "bytes": 1507,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/GAMExampleUserList.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/GAMExampleUserList.aspx`** → HTTP 200 · 1507 bytes · 9.7ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Backoffice de usuarios do GAM</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Backoffice de usuarios do GAM</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.a
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.10 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/HCLIENTE.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `f7a5bfe57fae` |

**Observado neste alvo**

O objeto HCLIENTE (transacao) retorna HTTP 200 com 1489 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto dado-sensivel.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "HCLIENTE",
  "tipo": "transacao",
  "tags_de_risco": [
    "dado-sensivel"
  ],
  "status": 200,
  "bytes": 1489,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/HCLIENTE.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/HCLIENTE.aspx`** → HTTP 200 · 1489 bytes · 1.5ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Transacao de cliente</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Transacao de cliente</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pe
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.11 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/PRExportData.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `ae4f690d387c` |

**Observado neste alvo**

O objeto PRExportData (procedure) retorna HTTP 200 com 1487 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo e servico.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "PRExportData",
  "tipo": "procedure",
  "tags_de_risco": [
    "administrativo",
    "servico"
  ],
  "status": 200,
  "bytes": 1487,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/PRExportData.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/PRExportData.aspx`** → HTTP 200 · 1487 bytes · 1.9ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Exportacao de dados</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Exportacao de dados</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pedi
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.12 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WAUDITORIALOG.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `eceddbb61566` |

**Observado neste alvo**

O objeto WAUDITORIALOG (webpanel) retorna HTTP 200 com 1525 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "WAUDITORIALOG",
  "tipo": "webpanel",
  "tags_de_risco": [
    "administrativo"
  ],
  "status": 200,
  "bytes": 1525,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/WAUDITORIALOG.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WAUDITORIALOG.aspx`** → HTTP 200 · 1525 bytes · 1.3ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Auditoria (citado so em chamada do JS)</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Auditoria (citado so em chamada do JS)</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.13 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WPARAMSISTEMA.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `90b45e11163a` |

**Observado neste alvo**

O objeto WPARAMSISTEMA (webpanel) retorna HTTP 200 com 1543 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "WPARAMSISTEMA",
  "tipo": "webpanel",
  "tags_de_risco": [
    "administrativo"
  ],
  "status": 200,
  "bytes": 1543,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/WPARAMSISTEMA.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WPARAMSISTEMA.aspx`** → HTTP 200 · 1543 bytes · 1.5ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Parametros do sistema (citado so no robots.txt)</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Parametros do sistema (citado so no robots.txt)</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cl
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.14 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `301ca3e511a1` |

**Observado neste alvo**

O objeto WRELATORIOADM (webpanel) retorna HTTP 200 com 1517 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "WRELATORIOADM",
  "tipo": "webpanel",
  "tags_de_risco": [
    "administrativo"
  ],
  "status": 200,
  "bytes": 1517,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/WRELATORIOADM.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WRELATORIOADM.aspx`** → HTTP 200 · 1517 bytes · 6.4ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Relatorio administrativo de vendas</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Relatorio administrativo de vendas</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.15 🔴 Objeto GeneXus acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WUSERS.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 (no access control / Authorization procedure) |
| **Modulo** | access |
| **ID** | `2d472e41f3c2` |

**Observado neste alvo**

O objeto WUSERS (webpanel) retorna HTTP 200 com 1489 bytes de conteudo da aplicacao para requisicao sem nenhum cookie de sessao. O corpo contem marcadores de tela GeneXus (GXState/grid/campos), ou seja, e a tela real e nao uma pagina publica. Nome indica objeto administrativo.

**Descricao da classe**

Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde com conteudo da aplicacao para requisicao sem cookie de sessao valido. No GeneXus o controle de acesso e por objeto: se a propriedade Integrated Security Level nao estiver definida ou a Authorization Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link para ele em nenhum menu.

**Impacto.** Acesso direto a dados e funcionalidades sem credencial. Em objetos administrativos ou de relatorio significa leitura de base de clientes, usuarios ou faturamento por qualquer pessoa na internet.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "WUSERS",
  "tipo": "webpanel",
  "tags_de_risco": [
    "administrativo"
  ],
  "status": 200,
  "bytes": 1489,
  "caminhos_abertos": [
    "http://127.0.0.1:8074/WUSERS.aspx"
  ],
  "template": "aspx"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WUSERS.aspx`** → HTTP 200 · 1489 bytes · 0.7ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Listagem de usuarios</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Listagem de usuarios</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>Industria Alfa Ltda</td><td>11.222.333/0001-44</td></tr><tr><td>2</td><td>Comercio Beta SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<p>Consulta de registros.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pe
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated (ou Authorization) em TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar ausencia de link como zero protecao.

---

### 4.16 🔴 Objeto GeneXus aceita submissao (POST) sem sessao valida

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/WAPROVACAO.aspx` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 |
| **Modulo** | access |
| **ID** | `11e9fbdbc996` |

**Observado neste alvo**

O objeto WAPROVACAO redireciona o GET para login (redireciona para login (/LOGIN.aspx)), mas processou um POST de evento sem cookie de sessao e devolveu HTTP 200 com 1332 bytes de conteudo da aplicacao. Indica que a verificacao de autenticacao esta no carregamento da tela e nao nos eventos do objeto.

**Descricao da classe**

O carregamento da pagina (GET) e bloqueado ou redirecionado para login, mas o objeto processa o POST do formulario sem sessao valida. E um padrao comum no GeneXus quando a protecao foi aplicada ao render e nao ao event handler do objeto.

**Impacto.** Execucao de acoes de escrita (inserir, alterar, excluir, aprovar) sem autenticar.

<details><summary>Dados tecnicos</summary>

```json
{
  "objeto": "WAPROVACAO",
  "get_verdict": "protected",
  "post_status": 200,
  "post_bytes": 1332
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WAPROVACAO.aspx`** → HTTP 302 · 0 bytes · 1.0ms

```html

```

**`POST http://127.0.0.1:8074/WAPROVACAO.aspx`** → HTTP 200 · 1332 bytes · 2.9ms

```http
GXState=&_EventName=ENTER&gxfireevent=ENTER&gxajaxEvt=&GX_FOCUS=
```

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Aprovacao de solicitacao</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Aprovacao de solicitacao</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
<table class='Grid' id='GridContainer'><thead><tr><th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody><tr><td>1</td><td>SOL-001</td><td>Pendente</td></tr></tbody></table><div>Total de registros: 1</div>
<p>Solicitacao aprovada.</p>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pedido 7</a> |
   <a href="/WRELATORIOADM.aspx">Relatorio ADM</a></p>
</form></body></html>
```

</details>

**Recomendacao.** Aplicar a verificacao de autenticacao e autorizacao no inicio dos eventos do objeto, nao apenas no carregamento da tela.

---

### 4.17 🔴 API REST GeneXus exposta sem autenticacao

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/rest/CLIENTE` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #102 |
| **Modulo** | services |
| **ID** | `c50d4283143e` |

**Observado neste alvo**

A rota /rest/CLIENTE retorna HTTP 200 com JSON (283 bytes, 2 registro(s), campos: ClienteId, Nome, CNPJ, Email, LimiteCredito) para requisicao SEM token de autenticacao. O corpo contem campos de dado pessoal/financeiro.

**Descricao da classe**

Endpoint sob /rest/ (Procedure ou Business Component exposto como REST) responde dados sem token. E o descompasso mais comum em aplicacoes GeneXus: a tela exige login, mas o mesmo dado sai pela API porque o objeto REST nao recebeu Integrated Security Level.

**Impacto.** Extracao em massa de dados protegidos pela interface, de forma automatizavel.

<details><summary>Dados tecnicos</summary>

```json
{
  "rota": "/rest/CLIENTE",
  "registros": 2,
  "campos": [
    "ClienteId",
    "Nome",
    "CNPJ",
    "Email",
    "LimiteCredito"
  ],
  "pii": true,
  "tags_de_risco": [
    "dado-sensivel"
  ]
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/rest/CLIENTE`** → HTTP 200 · 283 bytes · 18.5ms

```html
{"Cliente": [{"ClienteId": 1, "Nome": "Industria Alfa Ltda", "CNPJ": "11.222.333/0001-44", "Email": "contato@alfa.example", "LimiteCredito": 250000.0}, {"ClienteId": 2, "Nome": "Comercio Beta SA", "CNPJ": "55.666.777/0001-88", "Email": "fin@beta.example", "LimiteCredito": 80000.0}]}
```

</details>

**Recomendacao.** Definir Integrated Security Level = Authenticated nos objetos REST e validar permissao por operacao; nao presumir que a protecao da tela cobre a API.

---

### 4.18 🔴 SQL Injection em parametro de objeto GeneXus

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/GAMExampleUserList.aspx` |
| **Parametro** | `GXM_gxp0_SortField` |
| **CWE** | CWE-89 |
| **OWASP Top 10 2021** | A03:2021 - Injection |
| **Regra GeneXus Security Scanner** | #103 (SQL command usage) |
| **Modulo** | injection |
| **ID** | `573b6a90244c` |

**Observado neste alvo**

O parametro GXM_gxp0_SortField (sort) em GET http://127.0.0.1:8074/GAMExampleUserList.aspx retornou erro de sintaxe SQL do banco ao receber o payload "'", enquanto a requisicao de referencia nao produziu erro. Mensagem: System.Data.SqlClient

**Descricao da classe**

Parametro de filtro, ordenacao ou chave de um objeto GeneXus influencia a consulta SQL. O codigo gerado pelo GeneXus a partir de comandos For Each e parametrizado, portanto a origem tipica e o comando SQL explicito (New Data Selector com SQL embutido, Execute statement, 'SQL command' em Procedure) ou a concatenacao de campo de ordenacao, que nao e parametrizavel.

**Impacto.** Leitura e alteracao arbitraria do banco; frequentemente execucao de comandos no SGBD.

<details><summary>Dados tecnicos</summary>

```json
{
  "payload": "'",
  "parametro": "GXM_gxp0_SortField",
  "tipo_de_parametro": "sort",
  "metodo": "GET",
  "erro": "System.Data.SqlClient"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/GAMExampleUserList.aspx?GXM_gxp0_SortField=Nome`** → HTTP 200 · 1507 bytes · 0.9ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Backoffice de usuarios do GAM</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT
```

**resposta com payload** em `http://127.0.0.1:8074/GAMExampleUserList.aspx?GXM_gxp0_SortField=Nome%27`

```
<html><body><pre>System.Data.SqlClient.SqlException: Incorrect syntax near 'Nome''.
   at GeneXus.Data.GxSqlCursor.Execute()</pre></body></html>
```

</details>

**Recomendacao.** Eliminar SQL concatenado em favor de For Each/Data Selector parametrizado; para campo de ordenacao, validar contra allowlist de colunas. Revisar os achados da regra #103 do Security Scanner.

---

### 4.19 🔴 SQL Injection em parametro de objeto GeneXus

| | |
|---|---|
| **Severidade** | Critica |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **Parametro** | `GXM_gxp0_SortField` |
| **CWE** | CWE-89 |
| **OWASP Top 10 2021** | A03:2021 - Injection |
| **Regra GeneXus Security Scanner** | #103 (SQL command usage) |
| **Modulo** | injection |
| **ID** | `4ecec62a872a` |

**Observado neste alvo**

O parametro GXM_gxp0_SortField (sort) em GET /WRELATORIOADM.aspx retornou erro de sintaxe SQL do banco ao receber o payload "'", enquanto a requisicao de referencia nao produziu erro. Mensagem: System.Data.SqlClient

**Descricao da classe**

Parametro de filtro, ordenacao ou chave de um objeto GeneXus influencia a consulta SQL. O codigo gerado pelo GeneXus a partir de comandos For Each e parametrizado, portanto a origem tipica e o comando SQL explicito (New Data Selector com SQL embutido, Execute statement, 'SQL command' em Procedure) ou a concatenacao de campo de ordenacao, que nao e parametrizavel.

**Impacto.** Leitura e alteracao arbitraria do banco; frequentemente execucao de comandos no SGBD.

<details><summary>Dados tecnicos</summary>

```json
{
  "payload": "'",
  "parametro": "GXM_gxp0_SortField",
  "tipo_de_parametro": "sort",
  "metodo": "GET",
  "erro": "System.Data.SqlClient"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WRELATORIOADM.aspx?GXM_gxp0_SortField=Nome`** → HTTP 200 · 1517 bytes · 0.7ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Relatorio administrativo de vendas</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQ
```

**resposta com payload** em `http://127.0.0.1:8074/WRELATORIOADM.aspx?GXM_gxp0_SortField=Nome%27`

```
<html><body><pre>System.Data.SqlClient.SqlException: Incorrect syntax near 'Nome''.
   at GeneXus.Data.GxSqlCursor.Execute()</pre></body></html>
```

</details>

**Recomendacao.** Eliminar SQL concatenado em favor de For Each/Data Selector parametrizado; para campo de ordenacao, validar contra allowlist de colunas. Revisar os achados da regra #103 do Security Scanner.

---

### 4.20 🟠 Endpoint GAM/OAuth responde sem autenticacao

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/oauth/gam/userinfo` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A07:2021 - Identification and Authentication Failures |
| **Modulo** | gam |
| **ID** | `460f8535a84c` |

**Observado neste alvo**

O endpoint /oauth/gam/userinfo (GAM userinfo, dados do usuario autenticado) retornou HTTP 200 com campos de usuario/papel para requisicao SEM token de autenticacao (174 bytes).

**Descricao da classe**

Endpoint do GeneXus Access Manager (familia /oauth/gam/* e /oauth/*) retorna dados ou aceita operacao sem token valido. Esses servlets ficam mapeados no web.xml do aplicativo e por isso respondem mesmo quando a aplicacao parece inteiramente protegida por login.

**Impacto.** Vazamento de dados de usuario ou de papeis, e superficie para abuso do fluxo OAuth.

<details><summary>Dados tecnicos</summary>

```json
{
  "endpoint": "/oauth/gam/userinfo",
  "rotulo": "GAM userinfo, dados do usuario autenticado"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/oauth/gam/userinfo`** → HTTP 200 · 174 bytes · 0.8ms

```html
{"sub": "42", "user_name": "jsilva", "given_name": "Joao", "family_name": "Silva", "email": "jsilva@alvo.example", "roles": ["Operador", "Consulta"], "repository": "APPPROD"}
```

</details>

**Recomendacao.** Restringir os endpoints GAM nao utilizados no servidor de aplicacao/WAF e exigir token valido com escopo correto nos utilizados.

---

### 4.21 🟠 Endpoint GAM/OAuth responde sem autenticacao

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/oauth/userinfo` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A07:2021 - Identification and Authentication Failures |
| **Modulo** | gam |
| **ID** | `d5bfd05761e8` |

**Observado neste alvo**

O endpoint /oauth/userinfo (OAuth userinfo) retornou HTTP 200 com campos de usuario/papel para requisicao SEM token de autenticacao (174 bytes).

**Descricao da classe**

Endpoint do GeneXus Access Manager (familia /oauth/gam/* e /oauth/*) retorna dados ou aceita operacao sem token valido. Esses servlets ficam mapeados no web.xml do aplicativo e por isso respondem mesmo quando a aplicacao parece inteiramente protegida por login.

**Impacto.** Vazamento de dados de usuario ou de papeis, e superficie para abuso do fluxo OAuth.

<details><summary>Dados tecnicos</summary>

```json
{
  "endpoint": "/oauth/userinfo",
  "rotulo": "OAuth userinfo"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/oauth/userinfo`** → HTTP 200 · 174 bytes · 6.6ms

```html
{"sub": "42", "user_name": "jsilva", "given_name": "Joao", "family_name": "Silva", "email": "jsilva@alvo.example", "roles": ["Operador", "Consulta"], "repository": "APPPROD"}
```

</details>

**Recomendacao.** Restringir os endpoints GAM nao utilizados no servidor de aplicacao/WAF e exigir token valido com escopo correto nos utilizados.

---

### 4.22 🟠 Ausencia de limite de tentativas de autenticacao

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/LOGIN.aspx` |
| **CWE** | CWE-307 |
| **OWASP Top 10 2021** | A07:2021 - Identification and Authentication Failures |
| **Modulo** | gam |
| **ID** | `8d2e67975924` |

**Observado neste alvo**

Foram submetidas 12 tentativas de autenticacao invalidas consecutivas para o usuario 'admin' sem qualquer bloqueio, CAPTCHA, cabecalho Retry-After, HTTP 429 ou atraso progressivo (tempo medio das 3 primeiras: 0.6ms; das 3 ultimas: 0.9ms). Viabiliza forca bruta e password spraying.

**Descricao da classe**

O endpoint de autenticacao aceitou multiplas tentativas invalidas em sequencia sem bloqueio, atraso progressivo, CAPTCHA ou mudanca de resposta, viabilizando forca bruta e password spraying.

**Impacto.** Comprometimento de contas com senha fraca ou reutilizada.

<details><summary>Dados tecnicos</summary>

```json
{
  "tentativas": 12,
  "usuario_testado": "admin",
  "tempos_ms": [
    0.6,
    0.6,
    0.6,
    0.6,
    0.6,
    0.6,
    0.6,
    3.0,
    0.6,
    1.4,
    0.6,
    0.6
  ],
  "amostras": [
    {
      "i": 6,
      "status": 200,
      "bytes": 484,
      "ms": 0.6,
      "locked": false,
      "retry_after": null
    },
    {
      "i": 7,
      "status": 200,
      "bytes": 484,
      "ms": 3.0,
      "locked": false,
      "retry_after": null
    },
    {
      "i": 8,
      "status": 200,
      "bytes": 484,
      "ms": 0.6,
      "locked": false,
      "retry_after": null
    },
    {
      "i": 9,
      "status": 200,
      "bytes": 484,
      "ms": 1.4,
      "locked": false,
      "retry_after": null
    },
    {
      "i": 10,
      "status": 200,
      "bytes": 484,
      "ms": 0.6,
      "locked": false,
      "retry_after": null
    },
    {
      "i": 11,
      "status": 200,
      "bytes": 484,
      "ms": 0.6,
      "locked": false,
      "retry_after": null
    }
  ]
}
```

</details>

<details><summary>Evidencia</summary>

**resumo**

```
[{"i": 6, "status": 200, "bytes": 484, "ms": 0.6, "locked": false, "retry_after": null}, {"i": 7, "status": 200, "bytes": 484, "ms": 3.0, "locked": false, "retry_after": null}, {"i": 8, "status": 200, "bytes": 484, "ms": 0.6, "locked": false, "retry_after": null}, {"i": 9, "status": 200, "bytes": 484, "ms": 1.4, "locked": false, "retry_after": null}, {"i": 10, "status": 200, "bytes": 484, "ms": 0.6, "locked": false, "retry_after": null}, {"i": 11, "status": 200, "bytes": 484, "ms": 0.6, "locked": false, "retry_after": null}]
```

</details>

**Recomendacao.** Habilitar as politicas de bloqueio do GAM (tentativas maximas e tempo de bloqueio), somar rate limit por IP/conta no WAF e exigir MFA em perfis privilegiados.

---

### 4.23 🟠 Cookie de sessao sem atributos de seguranca

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/` |
| **Parametro** | `GXSESSION` |
| **CWE** | CWE-614 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Regra GeneXus Security Scanner** | #116 (SetCookie) / #138 (SameSite) |
| **Modulo** | misconfig |
| **ID** | `0a4c003965ba` |

**Observado neste alvo**

O cookie de sessao 'GXSESSION' e emitido sem: Secure, HttpOnly, SameSite. Corresponde as regras #116 (SetCookie) e #138 (SameSite) do Security Scanner do GeneXus.

**Descricao da classe**

O cookie de sessao e emitido sem um ou mais atributos de protecao (Secure, HttpOnly, SameSite), expondo-o a interceptacao em canal nao cifrado, a leitura por script e a envio em requisicao cross-site.

**Impacto.** Roubo ou reuso de sessao via XSS, rede ou CSRF.

<details><summary>Dados tecnicos</summary>

```json
{
  "cookie": "GXSESSION",
  "ausentes": [
    "Secure",
    "HttpOnly",
    "SameSite"
  ],
  "set_cookie": "GXSESSION=anon; Path=/"
}
```

</details>

<details><summary>Evidencia</summary>

**Set-Cookie** em `http://127.0.0.1:8074/`

```
GXSESSION=anon; Path=/
```

</details>

**Recomendacao.** Emitir cookie de sessao com Secure, HttpOnly e SameSite=Lax/Strict (regra #138 do Security Scanner sinaliza SameSite=None).

---

### 4.24 🟠 GXState expoe estado sensivel no cliente

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/` |
| **CWE** | CWE-200 |
| **OWASP Top 10 2021** | A04:2021 - Insecure Design |
| **Modulo** | gxstate |
| **ID** | `e2c930d0d4fd` |

**Observado neste alvo**

O campo GXState foi decodificado (base64+json) e expoe 6 chaves com semantica sensivel, entre elas: IsAdmin (flag de privilegio administrativo); UserId (identificador do usuario); RoleId (papel/perfil do usuario); EmpresaId (escopo de tenant/organizacao); vPRECOLIMITE (valor financeiro (regra de negocio)); TRN_MODE (modo de operacao da transacao (INS/UPD/DLT)). Amostras colhidas em: /.

**Descricao da classe**

O campo oculto GXState, que o GeneXus usa para carregar o estado do web panel entre requisicoes, contem chaves de decisao de negocio ou de privilegio (identificador de usuario, flags de perfil, papeis, identificadores internos). Mesmo quando a integridade e verificada no servidor, o conteudo e legivel pelo usuario e revela a modelagem interna.

**Impacto.** Vazamento da modelagem interna e de atributos de privilegio do usuario.

<details><summary>Dados tecnicos</summary>

```json
{
  "chaves_sensiveis": [
    {
      "caminho": "IsAdmin",
      "motivo": "flag de privilegio administrativo",
      "valor": "N",
      "tipo": "str"
    },
    {
      "caminho": "UserId",
      "motivo": "identificador do usuario",
      "valor": "42",
      "tipo": "int"
    },
    {
      "caminho": "RoleId",
      "motivo": "papel/perfil do usuario",
      "valor": "3",
      "tipo": "int"
    },
    {
      "caminho": "EmpresaId",
      "motivo": "escopo de tenant/organizacao",
      "valor": "1",
      "tipo": "int"
    },
    {
      "caminho": "vPRECOLIMITE",
      "motivo": "valor financeiro (regra de negocio)",
      "valor": "1500.0",
      "tipo": "float"
    },
    {
      "caminho": "TRN_MODE",
      "motivo": "modo de operacao da transacao (INS/UPD/DLT)",
      "valor": "DSP",
      "tipo": "str"
    }
  ],
  "codificacao": "base64+json",
  "total_chaves": 9,
  "paginas": [
    "/"
  ]
}
```

</details>

<details><summary>Evidencia</summary>

**GXState decodificado (trecho)** em `http://127.0.0.1:8074/`

```
{
  "UserId": 42,
  "IsAdmin": "N",
  "UserName": "jsilva",
  "RoleId": 3,
  "EmpresaId": 1,
  "Grid": {
    "SortField": "Nome",
    "PageSize": 20
  },
  "vPRECOLIMITE": 1500.0,
  "TRN_MODE": "DSP"
}
```

</details>

**Recomendacao.** Nao transportar decisao de privilegio no estado do cliente. Manter perfil e papeis apenas na sessao do servidor/GAM e reconsultar a cada evento.

---

### 4.25 🟠 GXState manipulavel: integridade nao verificada pelo servidor

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/` |
| **CWE** | CWE-565 |
| **OWASP Top 10 2021** | A08:2021 - Software and Data Integrity Failures |
| **Modulo** | gxstate |
| **ID** | `beaa1578d139` |

**Observado neste alvo**

Todas as 3 mutacoes do GXState foram aceitas pelo servidor sem erro de integridade (status e tamanho de resposta equivalentes a submissao original). Indica que o estado nao e assinado nem validado no servidor. IMPORTANTE: isto demonstra ausencia de validacao de integridade; a elevacao de privilegio efetiva depende de qual variavel a logica do objeto consome e deve ser confirmada manualmente alterando um campo de negocio especifico.

**Descricao da classe**

O servidor aceitou um GXState modificado pelo cliente sem rejeitar a requisicao, indicando que o estado nao e assinado nem validado. Como o GXState carrega o estado do objeto, alterar seus campos permite ao atacante reescrever variaveis do servidor entre requisicoes.

**Impacto.** Elevacao de privilegio, bypass de regra de negocio e alteracao de valores que a aplicacao considera confiaveis (precos, limites, flags de perfil).

<details><summary>Dados tecnicos</summary>

```json
{
  "mutacoes": [
    "byte-flip",
    "truncado",
    "valor:UserId"
  ],
  "baseline_status": 200,
  "baseline_bytes": 1240,
  "url_submissao": "/"
}
```

</details>

<details><summary>Evidencia</summary>

**`POST http://127.0.0.1:8074/`** → HTTP 200 · 1240 bytes · 0.7ms

```http
GXState=eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9&_EventName=ENTER
```

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Portal, menu principal</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlU
```

**`POST http://127.0.0.1:8074/`** → HTTP 200 · 1240 bytes · 0.6ms

```http
GXState=eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWAiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9&_EventName=ENTER
```

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Portal, menu principal</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Portal, menu principal</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input 
```

**`POST http://127.0.0.1:8074/`** → HTTP 200 · 1240 bytes · 0.6ms

```http
GXState=eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6&_EventName=ENTER
```

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Portal, menu principal</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Portal, menu principal</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input 
```

**`POST http://127.0.0.1:8074/`** → HTTP 200 · 1240 bytes · 3.3ms

```http
GXState=eyJVc2VySWQiOjEsIklzQWRtaW4iOiJOIiwiVXNlck5hbWUiOiJqc2lsdmEiLCJSb2xlSWQiOjMsIkVtcHJlc2FJZCI6MSwiR3JpZCI6eyJTb3J0RmllbGQiOiJOb21lIiwiUGFnZVNpemUiOjIwfSwidlBSRUNPTElNSVRFIjoxNTAwLjAsIlRSTl9NT0RFIjoiRFNQIn0%3D&_EventName=ENTER
```

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Portal, menu principal</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Portal, menu principal</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input 
```

</details>

**Recomendacao.** Atualizar o GeneXus para versao que assina o estado; nao derivar decisao de autorizacao de dados vindos do GXState; revalidar no servidor todo valor sensivel a cada evento.

---

### 4.26 🟠 Referencia direta insegura a objeto (IDOR) em parametro GeneXus

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/HCLIENTE.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-639 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #100 (Encrypt URL parameters) |
| **Modulo** | injection |
| **ID** | `4cf35befb4a2` |

**Observado neste alvo**

Alterar ClienteId de 1 para 2 retornou HTTP 200 com a mesma estrutura de pagina mas conteudo diferente (similaridade 0.98), indicando que outro registro foi entregue sem verificacao de propriedade. Confirmar com duas contas distintas para descartar que ambos os registros pertencem ao mesmo titular.

**Descricao da classe**

Trocar o identificador em um parametro do objeto retorna registro de outro titular sem verificacao de propriedade. No GeneXus a propriedade Encrypt URL parameters mitiga a adivinhacao do valor, mas nao substitui a checagem de autorizacao por registro no codigo do objeto.

**Impacto.** Leitura ou alteracao de dados de outros clientes/usuarios (quebra horizontal).

<details><summary>Dados tecnicos</summary>

```json
{
  "parametro": "ClienteId",
  "valor_original": 1,
  "valor_testado": 2,
  "similaridade": 0.977,
  "bytes_original": 1444,
  "bytes_testado": 1437
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/HCLIENTE.aspx?ClienteId=1`** → HTTP 200 · 1444 bytes · 0.6ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Transacao de cliente</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Transacao de cliente</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_
```

**`GET http://127.0.0.1:8074/HCLIENTE.aspx?ClienteId=2`** → HTTP 200 · 1437 bytes · 0.6ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Transacao de cliente</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Transacao de cliente</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_
```

</details>

**Recomendacao.** Validar no servidor que o registro pertence ao usuario da sessao. Ativar Encrypt URL parameters como defesa adicional, nunca como unica.

---

### 4.27 🟠 Referencia direta insegura a objeto (IDOR) em parametro GeneXus

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-639 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #100 (Encrypt URL parameters) |
| **Modulo** | injection |
| **ID** | `601d6bd4acbc` |

**Observado neste alvo**

Alterar ClienteId de 1 para 2 retornou HTTP 200 com a mesma estrutura de pagina mas conteudo diferente (similaridade 0.98), indicando que outro registro foi entregue sem verificacao de propriedade. Confirmar com duas contas distintas para descartar que ambos os registros pertencem ao mesmo titular.

**Descricao da classe**

Trocar o identificador em um parametro do objeto retorna registro de outro titular sem verificacao de propriedade. No GeneXus a propriedade Encrypt URL parameters mitiga a adivinhacao do valor, mas nao substitui a checagem de autorizacao por registro no codigo do objeto.

**Impacto.** Leitura ou alteracao de dados de outros clientes/usuarios (quebra horizontal).

<details><summary>Dados tecnicos</summary>

```json
{
  "parametro": "ClienteId",
  "valor_original": 1,
  "valor_testado": 2,
  "similaridade": 0.977,
  "bytes_original": 1472,
  "bytes_testado": 1465
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/WRELATORIOADM.aspx?ClienteId=1`** → HTTP 200 · 1472 bytes · 0.7ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Relatorio administrativo de vendas</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Relatorio administrativo de vendas</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input
```

**`GET http://127.0.0.1:8074/WRELATORIOADM.aspx?ClienteId=2`** → HTTP 200 · 1465 bytes · 0.6ms

```html
<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>Relatorio administrativo de vendas</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>
<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
<input type="hidden" name="GXState" id="GXState" value="eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiIsIlVzZXJOYW1lIjoianNpbHZhIiwiUm9sZUlkIjozLCJFbXByZXNhSWQiOjEsIkdyaWQiOnsiU29ydEZpZWxkIjoiTm9tZSIsIlBhZ2VTaXplIjoyMH0sInZQUkVDT0xJTUlURSI6MTUwMC4wLCJUUk5fTU9ERSI6IkRTUCJ9"><input type="hidden" name="GXCmpContext" value="">
<h1>Relatorio administrativo de vendas</h1>
<div>Bem-vindo, jsilva &middot; <a href="/WPLOGOUT.aspx">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input
```

</details>

**Recomendacao.** Validar no servidor que o registro pertence ao usuario da sessao. Ativar Encrypt URL parameters como defesa adicional, nunca como unica.

---

### 4.28 🟠 Aplicacao acessivel por HTTP sem redirecionamento para HTTPS

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074` |
| **CWE** | CWE-319 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Regra GeneXus Security Scanner** | #105 (Protocol specification nao Secure) |
| **Modulo** | misconfig |
| **ID** | `3507edb06290` |

**Observado neste alvo**

O alvo foi testado em HTTP. Credenciais, cookie de sessao e GXState trafegam em claro.

**Descricao da classe**

A aplicacao responde em HTTP sem forcar HTTPS, permitindo trafego de credenciais e cookies em claro. No GeneXus corresponde a propriedade Protocol specification/Http protocol fora de 'Secure'.

**Impacto.** Interceptacao de credenciais e sequestro de sessao na rede.

**Recomendacao.** Forcar redirecionamento 301 para HTTPS, habilitar HSTS e definir Protocol specification = Secure (regras #105/#137).

---

### 4.29 🟠 Credencial ou chave embutida no JavaScript

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/gxres/gxcfg.js` |
| **CWE** | CWE-615 |
| **OWASP Top 10 2021** | A02:2021 - Cryptographic Failures |
| **Modulo** | assets |
| **ID** | `082b218f4255` |

**Observado neste alvo**

O artefato /gxres/gxcfg.js contem segredo de cliente OAuth embutido no codigo entregue ao navegador. O valor esta mascarado neste relatorio; o original esta no arquivo, legivel por qualquer visitante.

**Descricao da classe**

O JavaScript entregue ao navegador contem valor com aparencia de credencial: chave de API, token, segredo de cliente OAuth ou senha. Tudo que vai para o cliente e publico, independente de ofuscacao.

**Impacto.** Qualquer visitante le a credencial e a usa fora da aplicacao, com as permissoes que ela carrega.

<details><summary>Dados tecnicos</summary>

```json
{
  "tipo": "segredo de cliente OAuth",
  "valor_mascarado": "SEG**************",
  "artefato": "/gxres/gxcfg.js"
}
```

</details>

<details><summary>Evidencia</summary>

**trecho mascarado** em `http://127.0.0.1:8074/gxres/gxcfg.js`

```
                  var gx = gx || {}; gx.cfg = {     appBase: "/",     client_secret: "SEG**************",     reportServer: "http://relatorios-hml.internal:9090/gxreport",   
```

</details>

**Recomendacao.** Remover o valor do codigo cliente e rotacionar a credencial exposta. Chamada que precisa de segredo passa pelo servidor.

---

### 4.30 🟠 Stack trace do runtime GeneXus exposto ao usuario

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/HCLIENTE.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-209 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | misconfig |
| **ID** | `4864c2e4d48d` |

**Observado neste alvo**

Entrada invalida em http://127.0.0.1:8074/HCLIENTE.aspx produz pagina de erro detalhada com 5 tipo(s) de vazamento: stack trace Java do runtime GeneXus; stack trace .NET do runtime GeneXus; pagina de erro detalhada ASP.NET; caminho absoluto do servidor; consulta SQL na mensagem de erro. Disparado por: ClienteId=abc, ClienteId=', ClienteId=%00, PedidoId=abc, PedidoId='. A mensagem chega ao usuario final em vez de ficar apenas no log do servidor.

**Descricao da classe**

Entrada invalida produz pagina de erro com stack trace do runtime (pacotes com.genexus.*, GeneXus.*, nome do pacote da aplicacao, caminho do servidor, consulta SQL ou versao das bibliotecas).

**Impacto.** Revela estrutura interna, nome de tabelas/colunas, caminhos do servidor e versoes. Tudo isso serve de insumo para explorar injecao e para procurar vulnerabilidade conhecida nas dependencias.

<details><summary>Dados tecnicos</summary>

```json
{
  "tipos_de_vazamento": {
    "stack trace Java do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "stack trace .NET do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "pagina de erro detalhada ASP.NET": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "caminho absoluto do servidor": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "consulta SQL na mensagem de erro": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    }
  },
  "payloads_que_disparam": [
    "ClienteId=abc",
    "ClienteId='",
    "ClienteId=%00",
    "PedidoId=abc",
    "PedidoId='",
    "PedidoId=%00"
  ],
  "status": 500
}
```

</details>

<details><summary>Evidencia</summary>

**erro: stack trace Java do runtime GeneXus** em `http://127.0.0.1:8074/HCLIENTE.aspx`

```
ect format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

**erro: stack trace .NET do runtime GeneXus** em `http://127.0.0.1:8074/HCLIENTE.aspx`

```
body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></ht
```

**erro: pagina de erro detalhada ASP.NET** em `http://127.0.0.1:8074/HCLIENTE.aspx`

```
<html><body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-
```

**erro: caminho absoluto do servidor** em `http://127.0.0.1:8074/HCLIENTE.aspx`

```
ienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

</details>

**Recomendacao.** Desativar erro detalhado em producao (customErrors/ASPNETCORE_ENVIRONMENT, error-page no web.xml), registrar o erro apenas no log do servidor e retornar mensagem generica.

---

### 4.31 🟠 Stack trace do runtime GeneXus exposto ao usuario

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WAUDITORIALOG.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-209 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | misconfig |
| **ID** | `86eb79cb1aca` |

**Observado neste alvo**

Entrada invalida em http://127.0.0.1:8074/WAUDITORIALOG.aspx produz pagina de erro detalhada com 5 tipo(s) de vazamento: stack trace Java do runtime GeneXus; stack trace .NET do runtime GeneXus; pagina de erro detalhada ASP.NET; caminho absoluto do servidor; consulta SQL na mensagem de erro. Disparado por: ClienteId=abc, ClienteId=', ClienteId=%00, PedidoId=abc, PedidoId='. A mensagem chega ao usuario final em vez de ficar apenas no log do servidor.

**Descricao da classe**

Entrada invalida produz pagina de erro com stack trace do runtime (pacotes com.genexus.*, GeneXus.*, nome do pacote da aplicacao, caminho do servidor, consulta SQL ou versao das bibliotecas).

**Impacto.** Revela estrutura interna, nome de tabelas/colunas, caminhos do servidor e versoes. Tudo isso serve de insumo para explorar injecao e para procurar vulnerabilidade conhecida nas dependencias.

<details><summary>Dados tecnicos</summary>

```json
{
  "tipos_de_vazamento": {
    "stack trace Java do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "stack trace .NET do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "pagina de erro detalhada ASP.NET": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "caminho absoluto do servidor": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "consulta SQL na mensagem de erro": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    }
  },
  "payloads_que_disparam": [
    "ClienteId=abc",
    "ClienteId='",
    "ClienteId=%00",
    "PedidoId=abc",
    "PedidoId='",
    "PedidoId=%00"
  ],
  "status": 500
}
```

</details>

<details><summary>Evidencia</summary>

**erro: stack trace Java do runtime GeneXus** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx`

```
ect format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

**erro: stack trace .NET do runtime GeneXus** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx`

```
body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></ht
```

**erro: pagina de erro detalhada ASP.NET** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx`

```
<html><body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-
```

**erro: caminho absoluto do servidor** em `http://127.0.0.1:8074/WAUDITORIALOG.aspx`

```
ienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

</details>

**Recomendacao.** Desativar erro detalhado em producao (customErrors/ASPNETCORE_ENVIRONMENT, error-page no web.xml), registrar o erro apenas no log do servidor e retornar mensagem generica.

---

### 4.32 🟠 Stack trace do runtime GeneXus exposto ao usuario

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WPARAMSISTEMA.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-209 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | misconfig |
| **ID** | `c105e094ae63` |

**Observado neste alvo**

Entrada invalida em http://127.0.0.1:8074/WPARAMSISTEMA.aspx produz pagina de erro detalhada com 5 tipo(s) de vazamento: stack trace Java do runtime GeneXus; stack trace .NET do runtime GeneXus; pagina de erro detalhada ASP.NET; caminho absoluto do servidor; consulta SQL na mensagem de erro. Disparado por: ClienteId=abc, ClienteId=', ClienteId=%00, PedidoId=abc, PedidoId='. A mensagem chega ao usuario final em vez de ficar apenas no log do servidor.

**Descricao da classe**

Entrada invalida produz pagina de erro com stack trace do runtime (pacotes com.genexus.*, GeneXus.*, nome do pacote da aplicacao, caminho do servidor, consulta SQL ou versao das bibliotecas).

**Impacto.** Revela estrutura interna, nome de tabelas/colunas, caminhos do servidor e versoes. Tudo isso serve de insumo para explorar injecao e para procurar vulnerabilidade conhecida nas dependencias.

<details><summary>Dados tecnicos</summary>

```json
{
  "tipos_de_vazamento": {
    "stack trace Java do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "stack trace .NET do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "pagina de erro detalhada ASP.NET": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "caminho absoluto do servidor": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "consulta SQL na mensagem de erro": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    }
  },
  "payloads_que_disparam": [
    "ClienteId=abc",
    "ClienteId='",
    "ClienteId=%00",
    "PedidoId=abc",
    "PedidoId='",
    "PedidoId=%00"
  ],
  "status": 500
}
```

</details>

<details><summary>Evidencia</summary>

**erro: stack trace Java do runtime GeneXus** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx`

```
ect format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

**erro: stack trace .NET do runtime GeneXus** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx`

```
body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></ht
```

**erro: pagina de erro detalhada ASP.NET** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx`

```
<html><body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-
```

**erro: caminho absoluto do servidor** em `http://127.0.0.1:8074/WPARAMSISTEMA.aspx`

```
ienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

</details>

**Recomendacao.** Desativar erro detalhado em producao (customErrors/ASPNETCORE_ENVIRONMENT, error-page no web.xml), registrar o erro apenas no log do servidor e retornar mensagem generica.

---

### 4.33 🟠 Stack trace do runtime GeneXus exposto ao usuario

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **Parametro** | `ClienteId` |
| **CWE** | CWE-209 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | misconfig |
| **ID** | `f5d5d7022da3` |

**Observado neste alvo**

Entrada invalida em http://127.0.0.1:8074/WRELATORIOADM.aspx produz pagina de erro detalhada com 5 tipo(s) de vazamento: stack trace Java do runtime GeneXus; stack trace .NET do runtime GeneXus; pagina de erro detalhada ASP.NET; caminho absoluto do servidor; consulta SQL na mensagem de erro. Disparado por: ClienteId=abc, ClienteId=', ClienteId=%00, PedidoId=abc, PedidoId='. A mensagem chega ao usuario final em vez de ficar apenas no log do servidor.

**Descricao da classe**

Entrada invalida produz pagina de erro com stack trace do runtime (pacotes com.genexus.*, GeneXus.*, nome do pacote da aplicacao, caminho do servidor, consulta SQL ou versao das bibliotecas).

**Impacto.** Revela estrutura interna, nome de tabelas/colunas, caminhos do servidor e versoes. Tudo isso serve de insumo para explorar injecao e para procurar vulnerabilidade conhecida nas dependencias.

<details><summary>Dados tecnicos</summary>

```json
{
  "tipos_de_vazamento": {
    "stack trace Java do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "stack trace .NET do runtime GeneXus": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "pagina de erro detalhada ASP.NET": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "caminho absoluto do servidor": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    },
    "consulta SQL na mensagem de erro": {
      "parametro": "ClienteId",
      "payload": "abc",
      "descricao": "texto onde se espera numero",
      "status": 500
    }
  },
  "payloads_que_disparam": [
    "ClienteId=abc",
    "ClienteId='",
    "ClienteId=%00",
    "PedidoId=abc",
    "PedidoId='",
    "PedidoId=%00"
  ],
  "status": 500
}
```

</details>

<details><summary>Evidencia</summary>

**erro: stack trace Java do runtime GeneXus** em `http://127.0.0.1:8074/WRELATORIOADM.aspx`

```
ect format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

**erro: stack trace .NET do runtime GeneXus** em `http://127.0.0.1:8074/WRELATORIOADM.aspx`

```
body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></ht
```

**erro: pagina de erro detalhada ASP.NET** em `http://127.0.0.1:8074/WRELATORIOADM.aspx`

```
<html><body><h1>Server Error in '/' Application.</h1><pre>System.FormatException: Input string was not in a correct format.
   at GeneXus.Utils.GXUtil.Val(String s)
   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)
   at com.genexus.webpanels.GXWebPanel.webExecute()
   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-
```

**erro: caminho absoluto do servidor** em `http://127.0.0.1:8074/WRELATORIOADM.aspx`

```
ienteId = 'abc'
   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;
   at C:\inetpub\wwwroot\appprod\HCLIENTE.aspx.cs:line 214</pre></body></html>
```

</details>

**Recomendacao.** Desativar erro detalhado em producao (customErrors/ASPNETCORE_ENVIRONMENT, error-page no web.xml), registrar o erro apenas no log do servidor e retornar mensagem generica.

---

### 4.34 🟠 Servico de upload do GeneXus acessivel (/gxobject)

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/gxobject` |
| **CWE** | CWE-434 |
| **OWASP Top 10 2021** | A04:2021 - Insecure Design |
| **Modulo** | framework |
| **ID** | `90c4cdc5aeec` |

**Observado neste alvo**

servico de upload em /gxobject responde HTTP 200 com conteudo para requisicao sem sessao valida.

**Descricao da classe**

O servlet GXObjectUploadServices, mapeado em /gxobject, responde a requisicao sem sessao valida. E o canal padrao de upload do GeneXus; quando aberto, permite testar extensoes aceitas e o local de gravacao dos arquivos.

**Impacto.** Upload de arquivo nao autorizado; dependendo do diretorio de destino e das extensoes aceitas, execucao remota de codigo.

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/gxobject`** → HTTP 200 · 58 bytes · 1.0ms

```html
{"service": "GXObjectUploadServices", "maxSize": 10485760}
```

</details>

**Recomendacao.** Exigir sessao autenticada no servico de upload, validar tipo real do arquivo por allowlist, gravar fora da raiz web e sem permissao de execucao; revisar as propriedades Temp media directory e Blob local storage directory.

---

### 4.35 🟠 Cross-Site Scripting refletido em objeto GeneXus

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/GAMExampleUserList.aspx` |
| **Parametro** | `GXM_gxp0_FiltroNome` |
| **CWE** | CWE-79 |
| **OWASP Top 10 2021** | A03:2021 - Injection |
| **Regra GeneXus Security Scanner** | #101 (Format property HTML/Raw HTML) / #117 / #125 |
| **Modulo** | injection |
| **ID** | `55b20edf03a4` |

**Observado neste alvo**

O parametro GXM_gxp0_FiltroNome reflete o payload '<gxh5ty9rskn>' SEM escape de HTML na resposta (tag HTML bruta refletida (contexto de elemento)). O canario 5ty9rskn aparece em contexto executavel. Em GeneXus a causa usual e a propriedade Format do campo definida como HTML/Raw HTML, ou uso de Form.HeaderRawHTML / WriteRawText.

**Descricao da classe**

Entrada do usuario retorna ao HTML sem escape em contexto executavel. No GeneXus a causa usual e a propriedade Format do atributo/variavel definida como HTML ou Raw HTML, ou uso de Form.HeaderRawHTML e WriteRawText, que desligam o escape automatico do framework.

**Impacto.** Execucao de script no navegador da vitima: roubo de sessao e acoes em seu nome.

<details><summary>Dados tecnicos</summary>

```json
{
  "payload": "<gxh5ty9rskn>",
  "canario": "5ty9rskn",
  "contexto": "tag HTML bruta refletida (contexto de elemento)",
  "parametro": "GXM_gxp0_FiltroNome"
}
```

</details>

<details><summary>Evidencia</summary>

**reflexao sem escape** em `http://127.0.0.1:8074/GAMExampleUserList.aspx?GXM_gxp0_FiltroNome=%3Cgxh5ty9rskn%3E`

```
 SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<div class='GridTitle'>Resultados para: <gxh5ty9rskn></div>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pedido 7</a> |
   <a href="/WRELATORIOADM.aspx">Relatorio ADM</a></p>
</form></body></html>
```

</details>

**Recomendacao.** Manter Format = Text nos campos que exibem dados do usuario; eliminar HeaderRawHTML/WriteRawText (regras #101, #117, #125); aplicar CSP.

---

### 4.36 🟠 Cross-Site Scripting refletido em objeto GeneXus

| | |
|---|---|
| **Severidade** | Alta |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/WRELATORIOADM.aspx` |
| **Parametro** | `GXM_gxp0_FiltroNome` |
| **CWE** | CWE-79 |
| **OWASP Top 10 2021** | A03:2021 - Injection |
| **Regra GeneXus Security Scanner** | #101 (Format property HTML/Raw HTML) / #117 / #125 |
| **Modulo** | injection |
| **ID** | `a97bffe27eb3` |

**Observado neste alvo**

O parametro GXM_gxp0_FiltroNome reflete o payload '<gxhklvw40sx>' SEM escape de HTML na resposta (tag HTML bruta refletida (contexto de elemento)). O canario klvw40sx aparece em contexto executavel. Em GeneXus a causa usual e a propriedade Format do campo definida como HTML/Raw HTML, ou uso de Form.HeaderRawHTML / WriteRawText.

**Descricao da classe**

Entrada do usuario retorna ao HTML sem escape em contexto executavel. No GeneXus a causa usual e a propriedade Format do atributo/variavel definida como HTML ou Raw HTML, ou uso de Form.HeaderRawHTML e WriteRawText, que desligam o escape automatico do framework.

**Impacto.** Execucao de script no navegador da vitima: roubo de sessao e acoes em seu nome.

<details><summary>Dados tecnicos</summary>

```json
{
  "payload": "<gxhklvw40sx>",
  "canario": "klvw40sx",
  "contexto": "tag HTML bruta refletida (contexto de elemento)",
  "parametro": "GXM_gxp0_FiltroNome"
}
```

</details>

<details><summary>Evidencia</summary>

**reflexao sem escape** em `http://127.0.0.1:8074/WRELATORIOADM.aspx?GXM_gxp0_FiltroNome=%3Cgxhklvw40sx%3E`

```
 SA</td><td>55.666.777/0001-88</td></tr><tr><td>3</td><td>Servicos Gama ME</td><td>99.888.777/0001-11</td></tr></tbody></table><div>Total de registros: 3</div>
<div class='GridTitle'>Resultados para: <gxhklvw40sx></div>
<p><a href="/HCLIENTE.aspx?ClienteId=1">Cliente 1</a> |
   <a href="/HPEDIDO.aspx?PedidoId=7">Pedido 7</a> |
   <a href="/WRELATORIOADM.aspx">Relatorio ADM</a></p>
</form></body></html>
```

</details>

**Recomendacao.** Manter Format = Text nos campos que exibem dados do usuario; eliminar HeaderRawHTML/WriteRawText (regras #101, #117, #125); aplicar CSP.

---

### 4.37 🟡 Enumeracao de usuarios por resposta diferente no login do GAM

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/LOGIN.aspx` |
| **CWE** | CWE-204 |
| **OWASP Top 10 2021** | A07:2021 - Identification and Authentication Failures |
| **Modulo** | gam |
| **ID** | `8eff2874d71f` |

**Observado neste alvo**

O endpoint de autenticacao responde de forma distinguivel para conta existente e inexistente. Sinais observados: mensagens distintas: 'senha incorreta' para a conta provavel e 'usuario nao encontrado' para a inexistente. Confirmacao definitiva requer uma conta valida conhecida para comparacao.

**Descricao da classe**

O login responde de forma distinguivel para usuario inexistente e para senha incorreta (mensagem, codigo de erro do GAM ou tempo de resposta), permitindo confirmar quais contas existem.

**Impacto.** Lista de contas validas para spray de senha e phishing direcionado.

<details><summary>Dados tecnicos</summary>

```json
{
  "sinais": [
    "mensagens distintas: 'senha incorreta' para a conta provavel e 'usuario nao encontrado' para a inexistente"
  ],
  "casos": [
    {
      "caso": "usuario_provavel_senha_errada",
      "usuario": "admin",
      "status": 200,
      "bytes": 484,
      "ms": 0.8,
      "no_user_msg": false,
      "bad_pass_msg": true,
      "locked_msg": false,
      "gam_error": null
    },
    {
      "caso": "usuario_inexistente",
      "usuario": "gxh_nao_existe_705533",
      "status": 200,
      "bytes": 480,
      "ms": 0.6,
      "no_user_msg": true,
      "bad_pass_msg": false,
      "locked_msg": false,
      "gam_error": null
    },
    {
      "caso": "usuario_inexistente_2",
      "usuario": "335507_etsixe_oan_hxg",
      "status": 200,
      "bytes": 480,
      "ms": 0.7,
      "no_user_msg": true,
      "bad_pass_msg": false,
      "locked_msg": false,
      "gam_error": null
    }
  ]
}
```

</details>

<details><summary>Evidencia</summary>

**`POST http://127.0.0.1:8074/LOGIN.aspx`** → HTTP 200 · 484 bytes · 0.8ms

```http
GXState=&vUSERNAME=admin&vUSERPASSWORD=Gxh%21Senha%23Errada123
```

```html
<!DOCTYPE html><html><head><title>Login</title>
<script src="/gxres/gxgral.js"></script></head><body>
<form method="post" action="/LOGIN.aspx">
<input type="hidden" name="GXState" value="">
<h1>Autenticacao</h1><div class='Error'>Senha incorreta. Verifique e tente novamente.</div>
<label>Usuario <input type="text" name="vUSERNAME"></label>
<label>Senha <input type="password" name="vUSERPASSWORD"></label>
<button type="submit" name="BTNENTRAR">Entrar</button>
</form></body></html>
```

**`POST http://127.0.0.1:8074/LOGIN.aspx`** → HTTP 200 · 480 bytes · 0.6ms

```http
GXState=&vUSERNAME=gxh_nao_existe_705533&vUSERPASSWORD=Gxh%21Senha%23Errada123
```

```html
<!DOCTYPE html><html><head><title>Login</title>
<script src="/gxres/gxgral.js"></script></head><body>
<form method="post" action="/LOGIN.aspx">
<input type="hidden" name="GXState" value="">
<h1>Autenticacao</h1><div class='Error'>Usuario nao encontrado neste repositorio.</div>
<label>Usuario <input type="text" name="vUSERNAME"></label>
<label>Senha <input type="password" name="vUSERPASSWORD"></label>
<button type="submit" name="BTNENTRAR">Entrar</button>
</form></body></html>
```

**`POST http://127.0.0.1:8074/LOGIN.aspx`** → HTTP 200 · 480 bytes · 0.7ms

```http
GXState=&vUSERNAME=335507_etsixe_oan_hxg&vUSERPASSWORD=Outra%21Senha%23456
```

```html
<!DOCTYPE html><html><head><title>Login</title>
<script src="/gxres/gxgral.js"></script></head><body>
<form method="post" action="/LOGIN.aspx">
<input type="hidden" name="GXState" value="">
<h1>Autenticacao</h1><div class='Error'>Usuario nao encontrado neste repositorio.</div>
<label>Usuario <input type="text" name="vUSERNAME"></label>
<label>Senha <input type="password" name="vUSERPASSWORD"></label>
<button type="submit" name="BTNENTRAR">Entrar</button>
</form></body></html>
```

</details>

**Recomendacao.** Padronizar mensagem e tempo de resposta para credencial invalida, independentemente de a conta existir.

---

### 4.38 🟡 Politica CORS permissiva

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/crossdomain.xml` |
| **CWE** | CWE-942 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | assets |
| **ID** | `79b1b0bd2357` |

**Observado neste alvo**

O arquivo /crossdomain.xml libera acesso de qualquer dominio (domain="*"). Cliente legado que respeite essa politica pode ler resposta autenticada a partir de site de terceiro.

**Descricao da classe**

A aplicacao reflete a origem do atacante em Access-Control-Allow-Origin ou usa curinga junto com Access-Control-Allow-Credentials, permitindo que um site externo leia respostas autenticadas.

**Impacto.** Leitura de dados autenticados da vitima por site de terceiro.

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/crossdomain.xml`** → HTTP 200 · 95 bytes · 13.7ms

```html
<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>
```

</details>

**Recomendacao.** Usar allowlist estrita de origens; nunca refletir a origem recebida nem combinar curinga com credenciais.

---

### 4.39 🟡 Javascript Debug Mode ativo em producao

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074/gxres/gxgral.js` |
| **CWE** | CWE-489 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Regra GeneXus Security Scanner** | #106 (Javascript debug mode enabled) |
| **Modulo** | framework |
| **ID** | `ec5648b970db` |

**Observado neste alvo**

O artefato /gxres/gxgral.js esta nao minificado e contem marcadores de diagnostico, indicando Javascript Debug Mode = Yes no Environment.

**Descricao da classe**

A aplicacao foi gerada com Javascript Debug Mode = Yes: os artefatos JS vao nao minificados e com informacao de diagnostico, expondo a logica cliente e nomes internos de objetos e variaveis.

**Impacto.** Expoe logica, nomes de objetos e endpoints internos, facilitando enumeracao.

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/gxres/gxgral.js`** → HTTP 200 · 694 bytes · 10.3ms

```html
/* GeneXus runtime gxgral.js */
var gx = gx || {};
gx.version = "18.0.9.132220";
gx.debug = true;          // JavascriptDebugMode = Yes
gx.ajax = {
    callAjax: function (obj, parms) {
        console.log("gx.ajax.callAjax", obj, parms);   // TODO remover em producao
        return gx.ajax.executeCmpEvent(obj, parms);
    },
    executeCmpEvent: function (name, p) {
        console.debug("executeCmpEvent", name);
        return gx.ajax.post(GXROUTE(name), p);
    }
};
gx.objects = ["WRELATORIOADM", "WUSERS", "HCLIENTE", "WWCLIENTE", "PRExportData"];
gx.fn = { gxfireevent: function (e) { console.log(e); } };
function GXROUTE(n){return "/"+n+".aspx";}
//# sourceMappingURL=gxgral.js.map

```

</details>

**Recomendacao.** Definir Javascript Debug Mode = No no Environment de producao e regerar.

---

### 4.40 🟡 Listagem de diretorio habilitada

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/gxres/` |
| **CWE** | CWE-548 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | framework |
| **ID** | `3b84142bee3c` |

**Observado neste alvo**

O diretorio /gxres/ (diretorio de recursos do framework) retorna indice de arquivos.

**Descricao da classe**

Diretorio do servidor retorna o indice de arquivos, expondo artefatos do framework, uploads, backups e arquivos deixados no deploy.

**Impacto.** Descoberta de arquivos sensiveis sem necessidade de adivinhar nomes.

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/gxres/`** → HTTP 200 · 194 bytes · 7.7ms

```html
<html><head><title>Index of /gxres/</title></head><body><h1>Index of /gxres/</h1><ul><li><a href='gxgral.js'>gxgral.js</a></li><li><a href='gxmsglist.js'>gxmsglist.js</a></li></ul></body></html>
```

</details>

**Recomendacao.** Desabilitar directory listing/Options -Indexes no servidor web.

---

### 4.41 🟡 Arquivo de descoberta revela caminhos restritos

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/robots.txt` |
| **CWE** | CWE-200 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | assets |
| **ID** | `5c05d381e9ee` |

**Observado neste alvo**

O robots.txt declara 5 entradas de caminho. 5 delas apontam area de aparencia administrativa ou restrita: /WRELATORIOADM.aspx, /WPARAMSISTEMA.aspx, /GXFlow/, /admin/, /backup/. Cada uma virou candidato no teste de controle de acesso.

**Descricao da classe**

Arquivo publico de descoberta (robots.txt, sitemap, crossdomain.xml, security.txt) lista caminhos da aplicacao. O caso que importa e o robots.txt com entradas Disallow apontando area administrativa: a intencao era esconder do buscador, e o efeito foi publicar a lista de onde olhar primeiro.

**Impacto.** Entrega os caminhos que o responsavel considerou sensiveis, prontos para teste de controle de acesso.

<details><summary>Dados tecnicos</summary>

```json
{
  "disallow": [
    "/WRELATORIOADM.aspx",
    "/WPARAMSISTEMA.aspx",
    "/GXFlow/",
    "/admin/",
    "/backup/"
  ],
  "de_aparencia_sensivel": [
    "/WRELATORIOADM.aspx",
    "/WPARAMSISTEMA.aspx",
    "/GXFlow/",
    "/admin/",
    "/backup/"
  ]
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/robots.txt`** → HTTP 200 · 177 bytes · 2.9ms

```html
User-agent: *
Disallow: /WRELATORIOADM.aspx
Disallow: /WPARAMSISTEMA.aspx
Disallow: /GXFlow/
Disallow: /admin/
Disallow: /backup/
Allow: /
Sitemap: http://127.0.0.1/sitemap.xml

```

</details>

**Recomendacao.** Nao listar caminho sensivel em robots.txt. Area restrita se protege com autenticacao, e o buscador nao chega nela de todo modo.

---

### 4.42 🟡 Servlet GXMultiCall acessivel sem autenticacao

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/gxmulticall` |
| **CWE** | CWE-306 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Modulo** | framework |
| **ID** | `89a08b914e72` |

**Observado neste alvo**

GXMultiCall em /gxmulticall responde HTTP 200 com conteudo para requisicao sem sessao valida.

**Descricao da classe**

O servlet /gxmulticall, que permite agrupar chamadas a objetos em uma unica requisicao, responde sem sessao valida. Pode ser usado como canal indireto para invocar objetos e para amplificar enumeracao e forca bruta.

**Impacto.** Invocacao indireta de objetos e amplificacao de requisicoes.

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/gxmulticall`** → HTTP 200 · 24 bytes · 1.7ms

```html
{"gxmulticall": "ready"}
```

</details>

**Recomendacao.** Restringir o servlet quando nao utilizado; exigir sessao valida.

---

### 4.43 🟡 Cabecalhos de seguranca HTTP ausentes

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/` |
| **CWE** | CWE-693 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | misconfig |
| **ID** | `396c6791295d` |

**Observado neste alvo**

A resposta de / nao define 5 cabecalhos de defesa em profundidade: Content-Security-Policy (mitiga XSS restringindo origens de script); Strict-Transport-Security (forca HTTPS no navegador e impede downgrade); X-Content-Type-Options (impede MIME sniffing (nosniff)); X-Frame-Options (impede clickjacking (ou frame-ancestors na CSP)); Referrer-Policy (evita vazar URL interna no cabecalho Referer).

**Descricao da classe**

Respostas sem cabecalhos de defesa em profundidade (Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy).

**Impacto.** Amplia o impacto de XSS, clickjacking, sniffing de MIME e vazamento de referer.

<details><summary>Dados tecnicos</summary>

```json
{
  "ausentes": [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy"
  ],
  "presentes": [],
  "valores": {}
}
```

</details>

<details><summary>Evidencia</summary>

**cabecalhos da resposta** em `http://127.0.0.1:8074/`

```
content-length: 1240
content-type: text/html; charset=utf-8
date: Tue, 08 Dec 2026 04:52:16 GMT
server: GX/18.0 
set-cookie: GXSESSION=anon; Path=/
x-powered-by: GeneXus
```

</details>

**Recomendacao.** Definir os cabecalhos no servidor web, proxy reverso ou WAF.

---

### 4.44 🟡 Source map publicado em producao

| | |
|---|---|
| **Severidade** | Media |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/gxres/gxgral.js.map` |
| **CWE** | CWE-540 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | assets |
| **ID** | `7fdac9d10e52` |

**Observado neste alvo**

O source map /gxres/gxgral.js.map, referenciado por /gxres/gxgral.js, esta acessivel e lista 4 arquivos de origem. 4 nomes de arquivo viraram candidato de objeto.

**Descricao da classe**

Um arquivo .map esta acessivel ao lado do JavaScript da aplicacao. O source map carrega a lista de arquivos originais e, com frequencia, o codigo fonte inteiro antes da minificacao. Isso entrega a estrutura interna do projeto, nomes de objeto que nao aparecem em nenhuma tela e a logica que roda no cliente.

**Impacto.** Revela a organizacao interna do projeto e nomes de objeto nao referenciados na interface, que servem de alvo direto para teste de controle de acesso.

<details><summary>Dados tecnicos</summary>

```json
{
  "arquivos_de_origem": [
    "webpack:///./src/objects/WAUDITORIALOG.ts",
    "webpack:///./src/objects/WPARAMSISTEMA.ts",
    "webpack:///./src/objects/HCLIENTE.ts",
    "webpack:///./src/runtime/gxcore.ts"
  ],
  "tem_codigo_fonte": false,
  "nomes_aproveitados": [
    "HCLIENTE",
    "WAUDITORIALOG",
    "WPARAMSISTEMA",
    "gxcore"
  ],
  "referenciado_por": "/gxres/gxgral.js"
}
```

</details>

<details><summary>Evidencia</summary>

**lista de origens** em `http://127.0.0.1:8074/gxres/gxgral.js.map`

```
webpack:///./src/objects/WAUDITORIALOG.ts
webpack:///./src/objects/WPARAMSISTEMA.ts
webpack:///./src/objects/HCLIENTE.ts
webpack:///./src/runtime/gxcore.ts
```

</details>

**Recomendacao.** Nao publicar arquivo .map no ambiente de producao, ou bloquear a extensao no servidor web e no CDN.

---

### 4.45 🔵 Nome de host ou endereco interno exposto no cliente

| | |
|---|---|
| **Severidade** | Baixa |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074` |
| **CWE** | CWE-200 |
| **OWASP Top 10 2021** | A05:2021 - Security Misconfiguration |
| **Modulo** | assets |
| **ID** | `e257e3417ac1` |

**Observado neste alvo**

Artefatos publicos citam 2 nomes de host ou enderecos de rede interna: http://127.0.0.1 (em /robots.txt), http://relatorios-hml.internal:9090 (em /gxres/gxcfg.js).

**Descricao da classe**

Artefato entregue ao navegador cita nome de servidor interno, endereco IP privado ou URL de ambiente de homologacao.

**Impacto.** Ajuda a mapear a rede interna e revela ambientes paralelos que costumam ter controle mais fraco que producao.

<details><summary>Dados tecnicos</summary>

```json
{
  "referencias": {
    "http://127.0.0.1": "/robots.txt",
    "http://relatorios-hml.internal:9090": "/gxres/gxcfg.js"
  }
}
```

</details>

**Recomendacao.** Remover referencia a ambiente interno do artefato publicado e usar configuracao por ambiente na geracao.

---

### 4.46 🔵 Parametros de URL nao cifrados (Encrypt URL parameters desativado)

| | |
|---|---|
| **Severidade** | Baixa |
| **Confianca** | Firme |
| **Alvo** | `http://127.0.0.1:8074` |
| **CWE** | CWE-472 |
| **OWASP Top 10 2021** | A01:2021 - Broken Access Control |
| **Regra GeneXus Security Scanner** | #100 / #136 |
| **Modulo** | misconfig |
| **ID** | `d9cda22d0744` |

**Observado neste alvo**

3 parametros identificadores aparecem com valor numerico em claro (ex.: vUSERID=42, ClienteId=1, PedidoId=7), indicando Encrypt URL parameters = None no objeto ou no Environment (regras #100/#136).

**Descricao da classe**

Identificadores e chaves aparecem em claro na URL dos objetos GeneXus, indicando que a propriedade Encrypt URL parameters esta em 'None' no objeto ou no Environment. Facilita enumeracao e manipulacao de parametros.

**Impacto.** Facilita IDOR, enumeracao de registros e manipulacao de chaves.

<details><summary>Dados tecnicos</summary>

```json
{
  "parametros": [
    {
      "parametro": "vUSERID",
      "valor": "42",
      "onde": [
        "/",
        "WRELATORIOADM (/WRELATORIOADM.aspx)",
        "HCLIENTE (/HCLIENTE.aspx)"
      ]
    },
    {
      "parametro": "ClienteId",
      "valor": "1",
      "onde": [
        "WRELATORIOADM (querystring)",
        "HCLIENTE (querystring)",
        "WAUDITORIALOG (querystring)"
      ]
    },
    {
      "parametro": "PedidoId",
      "valor": "7",
      "onde": [
        "WRELATORIOADM (querystring)",
        "HCLIENTE (querystring)",
        "WAUDITORIALOG (querystring)"
      ]
    }
  ]
}
```

</details>

**Recomendacao.** Definir Encrypt URL parameters = Session key (ou Site key) no Environment.

---

### 4.47 🔵 Versao do GeneXus/runtime exposta publicamente

| | |
|---|---|
| **Severidade** | Baixa |
| **Confianca** | Confirmada |
| **Alvo** | `http://127.0.0.1:8074/servlet/com.genexus.webpanels.gxver` |
| **CWE** | CWE-200 |
| **OWASP Top 10 2021** | A06:2021 - Vulnerable and Outdated Components |
| **Modulo** | fingerprint |
| **ID** | `cd6185634c08` |

**Observado neste alvo**

O endpoint /servlet/com.genexus.webpanels.gxver (servlet gxver) expoe a versao do runtime GeneXus: 18.0.9.132220. Permite consultar vulnerabilidades conhecidas das dependencias embarcadas sem tocar na aplicacao.

**Descricao da classe**

Endpoints e artefatos do runtime GeneXus revelam a versao exata do gerador e das bibliotecas (por exemplo o servlet com.genexus.webpanels.gxver, arquivos JS do framework ou stack traces). Com a versao exata, o atacante consulta vulnerabilidades conhecidas das dependencias embarcadas (WSS4J, Jackson, bibliotecas GAM) sem precisar testar nada na aplicacao.

**Impacto.** Permite mapear CVEs de dependencias do runtime sem interacao com o alvo.

<details><summary>Dados tecnicos</summary>

```json
{
  "versao": "18.0.9.132220",
  "fonte": "servlet gxver",
  "path": "/servlet/com.genexus.webpanels.gxver"
}
```

</details>

<details><summary>Evidencia</summary>

**`GET http://127.0.0.1:8074/servlet/com.genexus.webpanels.gxver`** → HTTP 200 · 30 bytes · 0.6ms

```html
GeneXus 18.0.9.132220 Runtime

```

</details>

**Recomendacao.** Bloquear no servidor/WAF o acesso externo ao servlet gxver e a arquivos de diagnostico; manter o GeneXus e as bibliotecas atualizados.

**Referencias**

- https://nvd.nist.gov/vuln/search
- https://github.com/advisories?query=genexus

---

### Achados informativos

- **Objetos GeneXus enumeraveis por convencao de nome** em `http://127.0.0.1:8074`: 14 objetos GeneXus confirmados por enumeracao baseada na convencao de nomes, dos quais 12 tem nome de risco (administrativo ou dado sensivel). O alvo diferencia objeto existente de inexistente por status HTTP.
- **Plataforma GeneXus identificavel sem autenticacao** em `http://127.0.0.1:8074`: Plataforma GeneXus identificada com confianca 1.00 (gerador NET (.aspx)). Marcadores: X-Powered-By: GeneXus, Server: GX*, cookie de sessao GX*, campo oculto GXState, campo oculto GXCmpContext.
- **Rotas internas reveladas no JavaScript da aplicacao** em `http://127.0.0.1:8074`: Os artefatos entregues ao navegador citam 7 rotas e 3 nomes de objeto. No GeneXus isso acontece porque o runtime monta a chamada do objeto no cliente, entao o nome fica no JS mesmo quando a tela nao tem link no menu. Esses nomes entraram no teste de controle de acesso.

## 5. Objetos GeneXus mapeados

14 objetos confirmados. Acesso: `open` = responde sem sessao; `protected` = exige autenticacao; `redirect` = redireciona.

| Objeto | Tipo | Acesso | HTTP | Bytes | Risco | URL | Origem |
|---|---|---|---|---|---|---|---|
| `GAMExampleUserList` | gam | **open** | 200 | 1507 | administrativo | `http://127.0.0.1:8074/GAMExampleUserList.aspx` | conhecido: GAM, LISTA DE USUARIOS (backo |
| `HCLIENTE` | transacao | **open** | 200 | 1489 | dado-sensivel | `http://127.0.0.1:8074/HCLIENTE.aspx` | source map /gxres/gxgral.js.map |
| `PRExportData` | procedure | **open** | 200 | 1487 | administrativo, servico | `http://127.0.0.1:8074/PRExportData.aspx` | conhecido: procedure de exportacao de da |
| `WAUDITORIALOG` | webpanel | **open** | 200 | 1525 | administrativo | `http://127.0.0.1:8074/WAUDITORIALOG.aspx` | source map /gxres/gxgral.js.map |
| `WPARAMSISTEMA` | webpanel | **open** | 200 | 1543 | administrativo | `http://127.0.0.1:8074/WPARAMSISTEMA.aspx` | source map /gxres/gxgral.js.map |
| `WRELATORIOADM` | webpanel | **open** | 200 | 1517 | administrativo | `http://127.0.0.1:8074/WRELATORIOADM.aspx` | html/js (passivo) |
| `WUSERS` | webpanel | **open** | 200 | 1489 | administrativo | `http://127.0.0.1:8074/WUSERS.aspx` | gerado por convencao |
| `HPEDIDO` | transacao | **protected** | 302 | - | - | `http://127.0.0.1:8074/HPEDIDO.aspx` | html/js (passivo) |
| `LOGIN` | unknown | **protected** | 200 | 414 | administrativo | `http://127.0.0.1:8074/LOGIN.aspx` | html/js (passivo) |
| `WAPROVACAO` | webpanel | **protected** | 302 | - | - | `http://127.0.0.1:8074/WAPROVACAO.aspx` | gerado por convencao |
| `WCONFIG` | webpanel | **protected** | 302 | - | administrativo | `http://127.0.0.1:8074/WCONFIG.aspx` | gerado por convencao |
| `WPLOGOUT` | webpanel | **protected** | 302 | - | administrativo | `http://127.0.0.1:8074/WPLOGOUT.aspx` | html/js (passivo) |
| `WPLogin` | webpanel | **protected** | 200 | 414 | administrativo | `http://127.0.0.1:8074/WPLogin.aspx` | conhecido: login (convencao de web panel |
| `WWCLIENTE` | webpanel | **protected** | 302 | - | dado-sensivel | `http://127.0.0.1:8074/WWCLIENTE.aspx` | html/js (passivo) |

## 6. Endpoints e artefatos catalogados

| Caminho | Tipo | HTTP | Bytes | Content-Type | Observacao |
|---|---|---|---|---|---|
| `/web.config` | arquivo | 200 | 485 | text/xml | web.config (.NET), string de conexao e chaves |
| `/gxres/gxcfg.js` | artefato | 200 | 559 | application/javascript | artefato do cliente |
| `/gxres/gxgral.js` | artefato | 200 | 694 | application/javascript | artefato do cliente |
| `/gxres/gxmsglist.js` | artefato | 200 | 38 | application/javascript | artefato do cliente |
| `/conexao.txt` | descoberta | 200 | 89 | text/plain | conexao.txt |
| `/crossdomain.xml` | descoberta | 200 | 95 | text/xml | crossdomain.xml (politica Flash) |
| `/robots.txt` | descoberta | 200 | 177 | text/plain | robots.txt |
| `/sitemap.xml` | descoberta | 200 | 221 | application/xml | sitemap.xml |
| `/` | entrypoint | 200 | 1240 | text/html |  |
| `/Default.aspx` | entrypoint | 200 | 173 | text/html |  |
| `/default.aspx` | entrypoint | 200 | 173 | text/html |  |
| `/home.aspx` | entrypoint | 200 | 173 | text/html |  |
| `/index.aspx` | entrypoint | 200 | 173 | text/html |  |
| `/index.html` | entrypoint | 200 | 173 | text/html |  |
| `/login.aspx` | entrypoint | 200 | 414 | text/html | pagina de login identificada |
| `/menu.aspx` | entrypoint | 200 | 173 | text/html |  |
| `/gxmulticall` | framework | 200 | 24 | application/json | GXMultiCall, chamadas agrupadas a objetos |
| `/gxobject` | framework | 200 | 58 | application/json | GXObjectUploadServices, servico de upload |
| `/gxres/` | framework | 200 | 194 | text/html | diretorio de recursos do framework |
| `/servlet/com.genexus.webpanels.gxver` | framework | 200 | 30 | text/plain | gxver, versao do runtime GeneXus |
| `/oauth/access_token` | gam | 400 | 72 | application/json | OAuth access_token |
| `/oauth/gam/access_token` | gam | 400 | 72 | application/json | GAM access_token |
| `/oauth/gam/signin` | gam | 302 | - | - | GAM signin |
| `/oauth/gam/userinfo` | gam | 200 | 174 | application/json | GAM userinfo, dados do usuario autenticado |
| `/oauth/userinfo` | gam | 200 | 174 | application/json | OAuth userinfo |
| `/GAMExampleUserList.aspx` | objeto | 200 | 1507 | text/html | open |
| `/HCLIENTE.aspx` | objeto | 200 | 1489 | text/html | citado em /sitemap.xml (sitemap.xml) |
| `/HPEDIDO.aspx` | objeto | 302 | - | - | protected |
| `/LOGIN.aspx` | objeto | 200 | 414 | text/html | protected |
| `/PRExportData.aspx` | objeto | 200 | 1487 | text/html | open |
| `/WAPROVACAO.aspx` | objeto | 302 | - | - | protected |
| `/WAUDITORIALOG.aspx` | objeto | 200 | 1525 | text/html | citada em artefato do cliente |
| `/WCONFIG.aspx` | objeto | 302 | - | - | protected |
| `/WPARAMSISTEMA.aspx` | objeto | 200 | 1543 | text/html | citada em artefato do cliente |
| `/WPLOGOUT.aspx` | objeto | 302 | - | - | protected |
| `/WPLogin.aspx` | objeto | 200 | 414 | text/html | protected |
| `/WRELATORIOADM.aspx` | objeto | 200 | 1517 | text/html | citado em /robots.txt (robots.txt) |
| `/WUSERS.aspx` | objeto | 200 | 1489 | text/html | open |
| `/WWCLIENTE.aspx` | objeto | 302 | - | - | citado em /sitemap.xml (sitemap.xml) |
| `/api/WPLOGOUT` | rest | 302 | - | - | protected |
| `/rest/CLIENTE` | rest | 200 | 283 | application/json | open |
| `/servlet/` | rota-js | 200 | 173 | text/html | citada em artefato do cliente |
| `/gxres/gxgral.js.map` | sourcemap | 200 | 242 | - | source map de /gxres/gxgral.js |

## 7. GXState coletado

### 7.1 `/`

- Codificacao: `base64+json`
- Tamanho bruto: 204 bytes · 9 chaves

| Caminho | Motivo | Valor |
|---|---|---|
| `UserId` | identificador do usuario | `42` |
| `IsAdmin` | flag de privilegio administrativo | `N` |
| `RoleId` | papel/perfil do usuario | `3` |
| `EmpresaId` | escopo de tenant/organizacao | `1` |
| `vPRECOLIMITE` | valor financeiro (regra de negocio) | `1500.0` |
| `TRN_MODE` | modo de operacao da transacao (INS/UPD/DLT) | `DSP` |

<details><summary>Conteudo decodificado</summary>

```json
{
  "UserId": 42,
  "IsAdmin": "N",
  "UserName": "jsilva",
  "RoleId": 3,
  "EmpresaId": 1,
  "Grid": {
    "SortField": "Nome",
    "PageSize": 20
  },
  "vPRECOLIMITE": 1500.0,
  "TRN_MODE": "DSP"
}
```

</details>

## 8. Parametros observados

| Parametro | Classificacao | Significado | Onde |
|---|---|---|---|
| `GXM_gxp0_FiltroNome` | filter | Filtro de grid (ponto classico de injecao) | /; WRELATORIOADM (/WRELATORIOADM.aspx) |
| `GXCmpContext` | gxcontext | Contexto de web component | /; WRELATORIOADM (/WRELATORIOADM.aspx) |
| `GXState` | gxstate | Estado serializado do web panel | /; /login.aspx |
| `ClienteId` | identifier | Identificador de registro (candidato a IDOR) | WRELATORIOADM (querystring); HCLIENTE (querystring) |
| `PedidoId` | identifier | Identificador de registro (candidato a IDOR) | WRELATORIOADM (querystring); HCLIENTE (querystring) |
| `vUSERID` | identifier | Identificador de registro (candidato a IDOR) | /; WRELATORIOADM (/WRELATORIOADM.aspx) |
| `GXM_gxp0_SortField` | sort | Campo de ordenacao de grid (ponto cego de ORDER BY) | /; WRELATORIOADM (/WRELATORIOADM.aspx) |
| `vUSERNAME` | variable | Variavel local do objeto (&Var) | /login.aspx; LOGIN (/LOGIN.aspx) |
| `vUSERPASSWORD` | variable | Variavel local do objeto (&Var) | /login.aspx; LOGIN (/LOGIN.aspx) |

## 9. Observacoes de coleta

- **gam_error**: /oauth/gam/access_token: invalid_request
- **gam_error**: /oauth/access_token: invalid_request
- **gam_enum**: resultado do teste de enumeracao em /LOGIN.aspx
- **ui_vs_api**: descompasso: a tela WWCLIENTE exige autenticacao (status 302) mas /rest/CLIENTE responde sem token
- **headers**: cabecalhos que revelam tecnologia/versao
- **methods**: OPTIONS / responde Allow: GET, POST, HEAD, OPTIONS

## 10. Apendice: estatisticas HTTP

| Status | Respostas |
|---|---|
| 200 | 4580 |
| 302 | 69 |
| 400 | 7 |
| 404 | 66 |
| 405 | 1 |
| 500 | 114 |
| 501 | 2 |

Total: 4839 requisicoes, 0 erros de transporte, 1.2 MiB recebidos.

---

*Gerado por GXHunter v0.1.0 em 08/12/2026 04:52:19. Achados marcados como 'Indicio' requerem validacao manual.*

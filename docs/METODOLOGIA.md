# Metodologia de pentest em aplicações GeneXus

Documento de apoio ao [GXHunter](../README.md). Descreve o que testar, por que, e como ler o
resultado numa aplicação gerada com GeneXus. Serve tanto para quem faz o teste à mão quanto para
entender o que a ferramenta automatiza.

Vale para teste autorizado. Cada técnica aqui pressupõe contrato de pentest, programa de bug bounty
com escopo válido, ou ambiente próprio.

## 0. Por que GeneXus muda o teste

GeneXus é uma plataforma que gera código. O desenvolvedor modela objetos, que são transações, web
panels, procedures e business components, e a plataforma gera a aplicação para Java, .NET, .NET Core
ou Angular. Três consequências disso mudam o teste inteiro.

A proteção é de cada objeto. Não existe "proteger a pasta admin". Cada objeto tem a propriedade
`Integrated Security Level`, e o acesso é verificado pela Authorization Procedure do GAM. Objeto que
não recebeu essa propriedade fica público, mesmo que não haja link para ele em menu nenhum. O erro
clássico é tratar "não tem link" como proteção.

As convenções são públicas. Prefixo por tipo de objeto, nome de parâmetro (`GXState`,
`GXM_gxpN_ATRIBUTO`, `vVARIAVEL`), formato de rota por gerador. Enumerar deixa de ser tentativa
cega: o inventário de objetos é dedutível a partir do domínio de negócio.

O código gerado é seguro, e o código escrito à mão é o alvo. `For Each` e Data Selector geram SQL
parametrizado. Então SQLi raramente está no filtro comum. Está onde o framework não parametriza, que
é o `ORDER BY`, ou onde alguém escreveu SQL direto.

## 1. Fingerprint

O gerador define o formato das URLs, e portanto tudo que vem depois.

### Marcadores no HTML e no JS

| marcador | o que significa |
|---|---|
| `<input type="hidden" name="GXState">` | estado serializado do web panel, campo que só o GeneXus usa |
| `GXCmpContext` | contexto de web component |
| `/gxres/gxgral.js`, `/gxres/gxmsglist.js` | runtime JavaScript do framework |
| `<!-- GeneXus ... -->` | comentário do gerador |
| `id="gxp0_CAMPO"` | convenção de id de campo |
| `name="GXM_gxp0_ATRIBUTO"` | atributo de tabela no formulário |
| `name="vNOMEVARIAVEL"` | variável local do objeto, o `&Var` do código |
| `gx.ajax`, `gxfireevent`, `GX_AJAX_KEY` | camada AJAX |
| `com.genexus.*` ou `GeneXus.Application.*` | classes do runtime Java ou .NET |

### Cabeçalhos e cookies

`X-Powered-By: GeneXus`, `Server: GX*`, cookies com prefixo `GX_SESSION` ou `GAM`. Junto com
`JSESSIONID` para Java, `ASP.NET_SessionId` para .NET ou `.AspNetCore*`, isso já diz o gerador.

### Formato das rotas

| gerador | URL do objeto |
|---|---|
| Java, servlet | `/servlet/<pacote>.<objeto em minúsculas>` |
| .NET | `/<OBJETO>.aspx`, com `__VIEWSTATE` e IIS |
| .NET Core | `/<Objeto>` |
| Angular ou SPA | `/rest/<Objeto>` |

Um detalhe que muda o resultado do fuzzing: o gerador Java escreve a classe do objeto em minúsculas.
O objeto `AGAMExtAuthInput` vira `artech.security.api.agamextauthinput`. Testar só o nome original
perde todos os objetos num alvo Java.

### Versão do runtime

O servlet `/servlet/com.genexus.webpanels.gxver` reporta a versão. O `gxgral.js` e os stack traces
também. Com a versão exata, dá para procurar vulnerabilidade conhecida nas dependências embarcadas,
como WSS4J, Jackson e as bibliotecas do GAM, sem tocar na aplicação. Por isso esse endpoint deveria
estar bloqueado na borda.

## 2. Calibração

Faça isso antes de enumerar qualquer coisa. Muita aplicação GeneXus responde `200` com uma página
amigável do tipo "objeto não disponível" em vez de `404`. Se você não mediu esse comportamento,
sua wordlist vai "achar" 100% dos candidatos.

Peça de dez a quinze caminhos aleatórios em cada formato que interessa (`/xyz`, `/xyz.aspx`,
`/servlet/xyz`, `/rest/xyz`) e guarde status, tamanho e corpo normalizado. Depois classifique cada
resposta da enumeração por similaridade de corpo contra essa linha de base.

Não decida por tamanho. Um `/oauth/gam/userinfo` com 174 bytes de JSON de usuário cai na tolerância
de tamanho de um soft-404 de 173 bytes, e você descarta justamente o achado que interessa.

Na mesma etapa, ache a página de login real. Candidatos: `/LOGIN.aspx`, `/WPLogin.aspx`,
`/GAMExampleLogin.aspx`, `/gam/gxportal.aspx`. O redirecionamento para ela é o sinal de "protegido"
que você vai usar no resto do teste.

## 3. A superfície que o framework publica

Esses caminhos vêm do `web.xml` que o GeneXus gera. Não são adivinhação.

| caminho | o que é | risco quando aberto |
|---|---|---|
| `/gxobject` | `GXObjectUploadServices`, canal padrão de upload | upload não autorizado, e execução remota conforme o diretório e as extensões aceitas |
| `/gxmulticall` | agrupa chamadas a objetos numa requisição | invocação indireta de objetos, amplificação da enumeração |
| `/gx_valid_service` | serviço de validação | superfície adicional |
| `/servlet/com.genexus.webpanels.gxver` | versão do runtime | procura de CVE nas dependências |
| `/servlet/com.genexus.webpanels.GXResourceProvider` | entrega de recursos | leitura de artefatos |
| `/oauth/gam/{signin,callback,signout,access_token,userinfo}` | OAuth do GAM | ver seção 7 |
| `/oauth/gam/v2.0/{access_token,userinfo}` | OAuth do GAM, versão 2 | ver seção 7 |
| `/rest/*` | APIs REST, via Jersey | ver seção 9 |

Diretórios e produtos: `/gxres/`, `/gxwebresources/`, `/GAM/`, `/GXFlow/`, `/GXPortal/`,
`/GXQuery/`, `/PrivateTempStorage/`.

### Arquivos de configuração

É o achado de maior impacto médio nesse tipo de aplicação.

| arquivo | o que tem dentro |
|---|---|
| `/web.config` | string de conexão e chaves de cifra, no .NET |
| `/appsettings.json` | o mesmo, no .NET Core |
| `/client.exe.config` | conexão para ambiente win e reorganização |
| `/WEB-INF/web.xml` | o inventário completo de servlets |
| `/WEB-INF/classes/gxcfg.xml`, `/gxcfg.cfg` | configuração do runtime |
| `/gx.log`, `/gxtrace.txt` | log e trace do runtime |

Credencial de banco em claro costuma dar acesso direto aos dados, contornando a aplicação inteira.
Quando achar uma, rotacione na hora. Só remover a exposição não resolve.

Vale sondar também arquivos `.txt` soltos na raiz, que são restos de deploy: `conexao.txt`,
`senhas.txt`, `usuarios.txt`, `config.txt`, `install.txt`, `backup.txt`, `teste.txt`, `version.txt`.

## 4. Enumeração de objetos

### Prefixos

| prefixo | tipo | exemplo |
|---|---|---|
| `H` | transação, o CRUD sobre a tabela base | `HCLIENTE` |
| `W`, `WP` | web panel, tela de consulta | `WUSERS`, `WPLogin` |
| `WW` | work with, a listagem padrão | `WWCLIENTE` |
| `P`, `PR` | procedure exposta, relatório ou processo | `PRExportData` |
| `A` | procedure publicada como serviço | `AGetCliente` |
| `BC` | business component, CRUD programático e REST | `BCCliente` |
| `SD` | panel para smart device | `SDCliente` |

### De onde vêm os candidatos

A melhor fonte é o próprio alvo. Nome que saiu do HTML, do JavaScript ou de um source map é
inventário real, não chute. O JavaScript gerado cita objetos nas chamadas AJAX, e isso aparece
mesmo para tela que não tem link em menu nenhum.

Depois vêm os nomes conhecidos, com prioridade para as telas de exemplo do GAM que o GeneXus gera:
`GAMExampleUserList`, `GAMExampleRoleList`, `GAMExampleApplicationList`,
`GAMExampleChangePassword`, `GAMExampleAuditList`, `GAMExampleSessionList`. É um backoffice de
usuários, papéis e auditoria, e fica publicado em produção com frequência incômoda.

Por último, a dedução pelo domínio: prefixo cruzado com entidade de negócio. Se o alvo é um ERP,
`CLIENTE`, `FORNECEDOR`, `PRODUTO`, `FATURA`, `PEDIDO`, `ESTOQUE`. Se é RH, `FUNCIONARIO`, `FOLHA`,
`SALARIO`, `FERIAS`.

### Expansão por irmãos

É o passo que mais rende. Para cada objeto confirmado, derive os irmãos:

```
HCLIENTE confirmado  ->  WCLIENTE, WWCLIENTE, PRCLIENTE, BCCLIENTE,
                         HCLIENTEAdm, HCLIENTEList, HCLIENTEExport
```

Objeto com nome contendo `ADM`, `ADMIN`, `CONFIG`, `PARAM`, `USER`, `ROLE`, `AUDIT`, `LOG`,
`BACKUP`, `EXPORT`, `RELATORIO`, `TEST`, `DEBUG` ou `TEMP` sobe para o topo da fila.

### Arquivos públicos de descoberta

O `robots.txt` costuma ser o atalho mais barato do teste. Quem escreveu as entradas `Disallow`
estava tentando esconder área administrativa do buscador, e publicou a lista de onde olhar primeiro.
Vale ler também `sitemap.xml`, `crossdomain.xml`, `clientaccesspolicy.xml`, `manifest.json` e
`asset-manifest.json`.

Source map publicado entrega mais ainda: a lista em `sources` mostra a estrutura interna do projeto,
e quando o campo `sourcesContent` vem preenchido, o código fonte antes da minificação vem junto.

## 5. Controle de acesso

Para cada objeto, sem exceção.

Primeiro, `GET` sem cookie de sessão. Redirecionar para o login significa protegido. `401` ou `403`,
protegido. `200` com conteúdo da aplicação é crítico. `500` quer dizer que o objeto existe e falhou,
e costuma vazar erro detalhado, então investigue.

Depois, `POST` sem cookie de sessão. Esse passo é esquecido e rende muito. É comum a verificação
estar no carregamento da tela e não nos eventos do objeto: o `GET` redireciona para o login, mas o
`POST` do evento é processado. Mande um evento inofensivo, como `_EventName=ENTER`, e compare.

Por último, se você tem uma sessão válida, compare as duas respostas. Tamanho equivalente confirma
que não existe controle nenhum, e não proteção parcial.

Confirme que o `200` é a tela de verdade. Procure `GXState`, `gxp0_`, `GridContainer`, cabeçalho de
grid, "Total de registros". Um `200` que é a própria página de login não é achado.

Relate por objeto, não por URL. Um objeto alcançável por `/servlet/pkg.obj` e por `/servlet/obj` é
um achado com dois caminhos na evidência.

## 6. GXState

### O conteúdo

O `GXState` carrega o estado do web panel entre requisições. Decodifique: pode ser JSON direto,
URL-encoded, base64 com JSON dentro, ou base64 com gzip e JSON dentro.

```bash
python3 -m gxhunter gxstate 'eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiJ9'
```

Procure chave de decisão: `UserId`, `IsAdmin`, `RoleId`, `Perfil`, `EmpresaId`, `TenantId`,
`TRN_MODE`, e valor financeiro como `vPRECOLIMITE`, `Desconto` ou `Limite`. Qualquer uma delas no
cliente já é problema de desenho, mesmo com a integridade verificada, porque revela a modelagem
interna e indica que o servidor pode estar confiando em estado que o usuário controla.

### A integridade

Mande o formulário com o `GXState` alterado e veja a resposta. Três mutações bastam: trocar um byte
no meio do valor, que qualquer validação de integridade tem de rejeitar; truncar o valor; e alterar
o significado, como `IsAdmin: "N"` para `"S"`, reserializando na codificação original.

Se o servidor aceita as três sem erro de estado, não há assinatura nem validação.

Leia o resultado com honestidade. "Aceitou" mostra que não existe validação de integridade. Não
prova que o valor alterado foi honrado pela regra de negócio, porque isso depende de qual variável a
lógica do objeto consome, e precisa de confirmação manual com um campo específico. Versões recentes
do GeneXus com GAM costumam ignorar o `GXState` na decisão de autorização, então não presuma o
contrário sem evidência.

No .NET, veja também o `__VIEWSTATE`. `enableViewStateMac` desabilitado é a falha equivalente.

## 7. GAM

### Endpoints sem token

Peça sem cabeçalho `Authorization` e veja o que volta:

```
/oauth/gam/userinfo        /oauth/gam/v2.0/userinfo     /oauth/userinfo
/oauth/gam/access_token    /oauth/gam/v2.0/access_token /oauth/access_token
/gam/rest/oauth/roles      /rest/gam/users              /.well-known/openid-configuration
```

Resposta com `user_name`, `email`, `sub`, `roles` ou `repository` sem token é vazamento. O
`openid-configuration` entrega o mapa dos endpoints e os algoritmos aceitos, e se `none` aparece em
`id_token_signing_alg_values_supported`, há falsificação de token na mesa.

### Enumeração de usuário

Compare a resposta para conta provável com a resposta para conta inexistente. O que vaza a
existência: a mensagem, que muda entre "senha incorreta" e "usuário não encontrado"; o código de
erro do GAM; o status HTTP; o tamanho de resposta consistente; e o tempo de resposta.

Para afirmar com certeza você precisa de uma conta válida conhecida. Sem ela, relate como indício
firme, descrevendo qual sinal apareceu.

### Limite de tentativas

Mande de dez a quinze tentativas inválidas em sequência. Procure bloqueio, `HTTP 429`,
`Retry-After`, CAPTCHA, ou atraso progressivo, comparando a média das três primeiras com as três
últimas. A ausência de todos viabiliza password spraying, que é o ataque real, não a força bruta
contra uma conta só.

O GAM tem política de bloqueio nativa, com número máximo de tentativas e tempo de bloqueio. Quando o
teste passa limpo, a recomendação é habilitar isso, somar limite por IP e por conta na borda, e
exigir segundo fator nos perfis privilegiados.

### Tokens JWT

Veja o `alg`, procurando `none` ou HS com chave fraca. Veja se existe `exp`. E veja se há claim de
privilégio como `role`, `isAdmin` ou `scope` que o servidor possa estar consumindo sem revalidar.

## 8. Injeção

### Onde o SQLi está de verdade

Em ordem de probabilidade numa aplicação GeneXus.

Campo de ordenação de grid. `ORDER BY` não aceita bind de parâmetro, então é concatenado. É o ponto
cego estrutural do framework.

```
GXM_gxp0_SortField=FaturaData,(SELECT 1)--
GXM_gxp0_SortField=Nome,(SELECT 1 FROM (SELECT SLEEP(5))x)--
```

Procedure com SQL escrito à mão: comando `SQL command`, `Execute statement`, Data Selector com SQL
embutido. É o que a regra `#103` do Security Scanner aponta no código.

Filtro dinâmico montado por concatenação em código customizado.

Os vetores, em ordem de força da evidência. Erro de banco: manda `'` e procura mensagem do SGBD que
não aparecia na resposta de referência. Booleano: compara `' AND 1=1--` com `' AND 1=2--`, esperando
que o verdadeiro bata com a referência e o falso divirja, e repete o par para descartar conteúdo
dinâmico. Tempo: `' AND SLEEP(5)--` no MySQL, `'; WAITFOR DELAY '0:0:5'--` no SQL Server,
`' AND pg_sleep(5)--` no PostgreSQL, sempre estabelecendo a mediana de três amostras antes e
confirmando com metade do atraso. Se o tempo não acompanhar proporcionalmente, foi lentidão
fortuita.

### XSS

Pontos que rendem: campo de filtro cujo termo buscado volta no título do grid, painel de boas-vindas
com o nome do usuário, mensagens customizadas. Use canário único e veja se voltou sem escape.

```
<gxh7a3f91c>        "'><gxh7a3f91c>        ';gxh7a3f91c//
```

Em GeneXus a causa de sempre é a propriedade `Format` do campo definida como `HTML` ou `Raw HTML`,
que a regra `#101` aponta, ou uso de `Form.HeaderRawHTML` e `XmlWriter.WriteRawText`, regras `#117`
e `#125`, que desligam o escape automático.

### IDOR

Troque o identificador: `ClienteId=1` para `2`. Resposta `200` com a mesma estrutura de página e
conteúdo diferente indica entrega de registro de outro titular. Confirme com duas contas distintas,
porque sem isso você não sabe se os dois registros são do mesmo titular.

Identificador numérico em claro na URL indica `Encrypt URL parameters = None`, regras `#100` e
`#136`. Isso facilita o IDOR, mas não é a vulnerabilidade. Ativar a cifra sem checar propriedade no
servidor só esconde o problema.

## 9. REST e SOAP

O descompasso mais comum em GeneXus: a tela exige login, a API não. `/HCLIENTE.aspx` redireciona
para o login e `/rest/Cliente` devolve a base inteira, porque o objeto REST é outro objeto e
ninguém marcou o `Integrated Security Level` dele.

```
GET    /rest/Cliente          listagem completa
GET    /rest/Cliente/42       registro específico
POST   /rest/Cliente          criação
PUT    /rest/Cliente/42       alteração
DELETE /rest/Cliente/42       remoção
```

Para rota aberta, teste os métodos de escrita com corpo inválido de propósito. O objetivo é separar
"método rejeitado", que responde `401`, `403` ou `405`, de "método habilitado que chegou na validação
de dados", que responde `400` ou `422`, sem criar registro. Um `2xx` indica operação aceita.

Para o `DELETE`, não mande no recurso real. Escolha um identificador improvável, confirme por `GET`
que ele não existe, e só então mande o `DELETE` nele. A distinção que interessa é entre `401`, `403`
e `405`, que mostram o método barrado antes da lógica, e `404` ou `400`, que mostram o método
chegando na lógica de remoção. Nos dois casos nenhum registro é tocado.

Business Component exposto herda o CRUD completo quando não há restrição por operação.

Para descobrir o contrato: `/rest/openapi.json`, `/rest/swagger.json`, `/swagger/index.html`, e para
SOAP `/<Objeto>.asmx?WSDL` e `/servlet/<pacote>.a<objeto>?wsdl`. O WSDL entrega a lista de
operações, inclusive administrativas que não aparecem na interface. O
`/GXFlow/gxflowws.asmx?wsdl` é o motor de workflow, com operações de aprovação e reatribuição de
tarefa.

## 10. Configuração

| item | o que verificar | propriedade do GeneXus |
|---|---|---|
| transporte | responde em HTTP sem redirecionar? tem HSTS? | `Protocol specification`, `#105` e `#137` |
| cookie de sessão | tem `Secure`, `HttpOnly`, `SameSite`? | `SetCookie` `#116`, `SameSite` `#138` |
| cabeçalhos | CSP, HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` | borda ou WAF |
| CORS | reflete a `Origin` recebida? curinga com `Allow-Credentials`? | borda |
| métodos | `PUT`, `DELETE` e `TRACE` habilitados | servidor |
| erro detalhado | entrada inválida produz stack trace? | `customErrors`, `error-page` |
| debug | JavaScript não minificado com diagnóstico | `Javascript Debug Mode`, `#106` |
| listagem | diretório devolve índice de arquivos | servidor |

Para `PUT` e `DELETE`, leia o cabeçalho `Allow` em vez de enviar o método. Provar que `PUT` está
habilitado exige gravar arquivo no servidor, e isso é efeito colateral no ambiente do cliente, não
evidência. Quando aparecem no `Allow`, relate como indício e confirme à mão dentro do escopo.

### Provocar erro de propósito

```
?ClienteId=abc            texto onde se espera número
?ClienteId=-1             valor negativo
?ClienteId=999999999999   fora de faixa
?ClienteId='              apóstrofo
```

Procure na resposta: pacotes `com.genexus.*` ou `GeneXus.*`, nome do pacote da aplicação, caminho
absoluto do servidor, consulta SQL, versão de biblioteca e, no pior caso, a string de conexão.

Agrupe por recurso. Cinco payloads vezes cinco padrões de vazamento é um problema no mesmo objeto,
não vinte e cinco achados.

## 11. Checklist

```
[ ] 1.  Fingerprint: confirmar GeneXus, identificar gerador, versão e pacote
[ ] 2.  Calibrar: assinatura do soft-404 e localização do login
[ ] 3.  Framework: servlets do runtime, diretórios, arquivos de configuração, segredos
[ ] 4.  Artefatos: JavaScript, source map, robots.txt, sitemap, .txt soltos
[ ] 5.  Enumerar objetos: passivo, literais do GAM, dedução, expansão por irmãos
[ ] 6.  Controle de acesso: GET e POST sem sessão em cada objeto, comparar com sessão válida
[ ] 7.  GXState: decodificar, classificar chaves, testar integridade
[ ] 8.  GAM: endpoints sem token, enumeração de usuário, limite de tentativas, JWT
[ ] 9.  Serviços: /rest/*, Business Components, métodos de escrita, WSDL, OpenAPI
[ ] 10. Injeção: ordenação de grid, filtros, identificadores; SQLi, XSS, IDOR
[ ] 11. Configuração: transporte, cookies, cabeçalhos, CORS, métodos, erros
[ ] 12. Produtos: GXflow, GXportal, GXquery
[ ] 13. Correlacionar achados com as regras do Security Scanner, para o time de desenvolvimento
```

## 12. Recomendações que resolvem

Em ordem de redução de risco por esforço.

Definir `Integrated Security Level` em todo objeto, incluindo os sem link no menu, os de relatório e
os objetos REST. Rodar o Security Scanner e tratar a regra `#102` como bloqueante no build.

Aplicar a verificação nos eventos do objeto, e não só no carregamento da tela.

Tirar as telas de exemplo do GAM do ambiente de produção.

Bloquear na borda os arquivos de configuração, o servlet `gxver`, os arquivos `.map` e os produtos
que não estão em uso, como `/GXFlow/`, `/GXPortal/` e `/gxmulticall`.

Desligar erro detalhado em produção. Registrar no log do servidor e devolver mensagem genérica.

Não transportar decisão de privilégio no `GXState`. Perfil e papéis ficam na sessão do servidor ou
do GAM, e são reconsultados a cada evento.

Usar allowlist de colunas no campo de ordenação de grid, e eliminar SQL concatenado.

Deixar `Format = Text` nos campos que exibem dado do usuário, e eliminar `HeaderRawHTML` e
`WriteRawText`.

Validar propriedade do registro no servidor. `Encrypt URL parameters` é defesa adicional, nunca a
única.

Habilitar a política de bloqueio do GAM, somar limite de tentativas na borda, e exigir segundo fator
nos perfis privilegiados.

Trocar as chaves de cifra padrão e usar chave diferente por aplicação. Mover segredo para cofre ou
variável de ambiente, e usar `GxEncryptCMD` no que precisar ficar em arquivo.

Dar ao usuário de banco da aplicação só as permissões que ele usa.

## Referências

- Vantico, Pentest em aplicações GeneXus: <https://vantico.com.br/pentest-em-aplicacoes-genexus/>
- GeneXus, Managing OWASP Top 10 2021 in GeneXus Applications: <https://docs.genexus.com/en/wiki?50180>
- GeneXus, Security Scanner, regras `#100` a `#139`: <https://docs.genexus.com/en/wiki?46412>
- GeneXus, HowTo Develop Secure REST Web Services: <https://wiki.genexus.com/commwiki/servlet/wiki?15918>
- GeneXus, GAM Authentication Types e GAMRemoteREST OAuth 2.0: <https://docs.genexus.com/en/wiki?44833>
- OWASP Top 10 2021: <https://owasp.org/Top10/>
- CWE: <https://cwe.mitre.org/>

## Sobre o cenário de vulnerabilidades públicas

Não existe, hoje, base pública relevante de CVE no `GXState`, no GAM ou no runtime do GeneXus. O que
existe são vulnerabilidades nas dependências embarcadas, como o Apache WSS4J herdado por
`com.genexus:gamutils`, e no Genexus Protection Server, que é a CVE-2024-58288 de unquoted service
path, e é produto separado, não a aplicação web.

Na prática isso quer dizer que as falhas em aplicação GeneXus são de configuração e de uso da
plataforma, e não exploit público do framework. Descobrir a versão do runtime serve para procurar
CVE nas dependências, e o resto do teste é sobre como a aplicação foi construída.

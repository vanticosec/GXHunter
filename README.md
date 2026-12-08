# GXHunter

GeneXus Object & Endpoint Hunter. Ferramenta de pentest para aplicações geradas com GeneXus.

Faz reconhecimento da plataforma, fuzzing de objetos usando a convenção de nomes do GeneXus,
teste de controle de acesso objeto por objeto, leitura do `GXState`, análise do GAM, varredura de
APIs REST e SOAP, verificação de configuração e testes de injeção. Gera um dashboard web, um
relatório em Markdown e um JSON com tudo que foi coletado.

> Use só em sistema que você tem autorização por escrito para testar: contrato de pentest,
> programa de bug bounty com escopo válido, ou ambiente seu. A ferramenta envia requisições ativas.

## O que ela não faz

Nenhum teste grava ou remove dado no alvo. Não existe modo destrutivo.

A razão é sobre o que serve de evidência. Numa rota REST aberta, o `POST` respondendo `400` em vez
de `401` já mostra que a requisição passou da camada de autenticação. Apagar um registro do cliente
para "confirmar" não acrescenta prova nenhuma, e cria um incidente.

Na prática, três regras. Os métodos de escrita em rota REST vão com corpo JSON malformado, que o
parser rejeita antes de chegar na lógica de negócio, então não existe caminho para criar registro
nem com Business Component de campos todos opcionais. O `DELETE` vai só contra um identificador que
a leitura confirmou não existir. E na verificação de métodos do servidor, `PUT` e `DELETE` não são
enviados: provar que `PUT` está habilitado exigiria gravar um arquivo, então a ferramenta lê o
cabeçalho `Allow`, relata como indício e manda confirmar à mão.

Toda requisição que não é leitura fica registrada no log do dashboard, sem amostragem, para quem
audita o teste poder conferir uma por uma.

## Por que não usar um scanner genérico

Scanner comum erra em aplicação GeneXus por três motivos.

O controle de acesso é de cada objeto, não do diretório. No GeneXus a proteção vem da propriedade
`Integrated Security Level` do objeto, mais a Authorization Procedure. Não existe "proteger a pasta
admin". Então uma tela sem link em menu nenhum costuma estar sem proteção alguma, e é justo a tela
administrativa que ninguém marcou. Scanner que só segue link nunca chega nela.

Os nomes dos objetos são previsíveis. O GeneXus usa prefixo por tipo: `H` para transação, `W` e
`WW` para web panel, `P` e `PR` para procedure, `BC` para business component. Se existe `HCLIENTE`,
a aplicação quase certamente tem `WWCLIENTE`, `HFORNECEDOR` e `PRRELCLIENTE`. Enumerar deixa de ser
tentativa cega e passa a ser dedução.

SQLi em GeneXus não fica onde o scanner procura. O código que o GeneXus gera a partir de `For Each`
e de Data Selector é parametrizado. A injeção vive no campo de ordenação de grid, porque `ORDER BY`
não aceita bind de parâmetro e acaba concatenado, e em Procedure com SQL escrito à mão. O GXHunter
testa esses pontos primeiro.

Fora isso, o GXHunter conhece a superfície que o próprio framework publica: os servlets que o
GeneXus escreve no `web.xml` (`/gxmulticall`, `/gxobject`, `/gx_valid_service`,
`/servlet/com.genexus.webpanels.gxver`), os endpoints OAuth do GAM, e as telas de exemplo do GAM
(`GAMExampleUserList` e companhia), que são um backoffice de usuários e papéis pronto e seguem
publicadas em produção com frequência incômoda.

## Instalação

Não tem. O GXHunter usa só a biblioteca padrão do Python e roda em qualquer 3.9 ou superior sem
`pip install`. Isso importa quando o teste acontece num jump host ou numa VM do cliente, onde o
Python do sistema está travado por PEP 668.

```bash
git clone <repo> && cd genexus
python3 -m gxhunter --help
```

Se quiser o comando no PATH:

```bash
pip install -e .
# ou, sem instalar nada:
ln -s "$PWD/bin/gxhunter" ~/.local/bin/gxhunter
```

## Uso

```bash
# confirma a plataforma e o gerador, sem enviar payload
python3 -m gxhunter fingerprint https://app.alvo.com.br

# varredura passiva: enumera, classifica acesso, não ataca
python3 -m gxhunter hunt https://app.alvo.com.br -m passive

# varredura com testes ativos: SQLi, XSS, IDOR, tamper de GXState, rate limit
python3 -m gxhunter hunt https://app.alvo.com.br --active

# com sessão autenticada, pelo Burp, devagar, só alguns módulos
python3 -m gxhunter hunt https://app.alvo.com.br --active \
    -b 'JSESSIONID=abc123; GAM_Session=xyz' \
    --proxy http://127.0.0.1:8080 --rps 5 -c 4 \
    -m objects,access,services,gxstate
```

A saída vai para `gxhunter-<host>-<data>/`:

| arquivo | o que é |
|---|---|
| `index.html` | dashboard que abre com duplo clique, sem servidor e sem nenhuma requisição externa |
| `RELATORIO.md` | relatório técnico, com evidência e recomendação em cada achado |
| `findings.json` | tudo que foi coletado, para pipeline e para comparar varreduras |

### Intensidade

Por padrão a ferramenta só requisita, enumera e classifica acesso. Nenhum payload de ataque sai.

Com `--active` entram SQLi, XSS, IDOR, open redirect, alteração de `GXState`, enumeração de usuário
e teste de limite de tentativas no login. Continua sem gravar nem apagar nada.

### Módulos

```
[1]  fingerprint   plataforma, gerador, versão do runtime, pacote Java, GAM
[2]  framework     caminhos do framework, arquivos de configuração, segredos
[3]  assets        JavaScript, source map, robots.txt e outros arquivos públicos
[4]  objects       fuzzing de objetos pela convenção de nomes
[5]  access        controle de acesso por objeto, no GET e no POST sem sessão
[6]  gxstate       decodificação, chaves sensíveis e integridade do GXState
[7]  gam           endpoints OAuth, enumeração de usuário, rate limit, JWT
[8]  services      APIs REST, Business Components, WSDL, OpenAPI
[9]  misconfig     transporte, cookies, cabeçalhos, CORS, métodos, erros
[10] injection     SQLi por erro, booleano e tempo; XSS; IDOR; open redirect
```

Para escolher: `-m all`, `-m passive`, `-m objects,access`, ou `-m -injection,-gam` para excluir.

### Comandos auxiliares

```bash
python3 -m gxhunter gxstate 'eyJVc2VySWQiOjQyLCJJc0FkbWluIjoiTiJ9'   # decodifica, sem rede
python3 -m gxhunter modules                                          # lista os módulos
python3 -m gxhunter report findings.json                             # regera os relatórios
```

## Como o fuzzing evita falso positivo

Aplicação GeneXus em produção costuma responder `200` com uma página amigável em vez de `404`. Sem
tratar isso, qualquer wordlist "acha" tudo.

Antes de enumerar, o GXHunter calibra: pede uns quinze caminhos aleatórios em vários formatos e
guarda a assinatura do "não existe", com status, tamanho e corpo normalizado. Depois a decisão é por
similaridade de corpo.

O tamanho não decide. Um `/oauth/gam/userinfo` devolvendo 174 bytes de JSON com dados do usuário
cai dentro da tolerância de tamanho de um soft-404 de 173 bytes, e seria descartado em silêncio
justamente no achado que interessa. Esse bug existiu na primeira versão e foi encontrado no
laboratório.

A ferramenta também junta variantes de caixa, porque `/WUSERS.aspx` e `/wusers.aspx` são o mesmo
arquivo em servidor Windows, e agrupa o achado por objeto. Um objeto alcançável por três caminhos é
um achado com três caminhos na evidência, não três achados.

## Leitura do JavaScript

O runtime do GeneXus monta a chamada do objeto no cliente. Por isso o nome do objeto fica escrito no
arquivo JS mesmo quando a tela não tem link em menu nenhum, e ler esses arquivos rende mais que
adivinhar nome.

A leitura não é regex no texto bruto. Em `core/jsparse.py` tem um extrator que percorre o arquivo
caractere por caractere, pula comentário de linha e de bloco, entende aspas simples, duplas e
template string com interpolação, e não confunde literal de expressão regular com string. Isso
evita dois problemas: achado que só existia dentro de um comentário, e caminho montado por
concatenação que nenhum literal isolado contém.

Quando um nome aparece só em comentário, ele entra como candidato mas com a procedência escrita no
relatório, porque pode ser objeto real que saiu do menu, e custa três requisições testar.

Source map publicado também é lido. A lista em `sources` entrega a estrutura interna do projeto e
nomes que não aparecem em lugar nenhum.

E o `robots.txt` costuma ser o atalho mais barato do teste. Quem escreveu as entradas `Disallow`
estava tentando esconder área administrativa do buscador, e acabou publicando a lista de onde olhar
primeiro.

## O log de requisições

O dashboard mostra o que foi pedido e o que respondeu. Com orçamento de 6000 linhas, uma varredura
profunda que passa de 14 mil requisições precisa escolher o que mostrar.

Cortar as últimas é o pior critério. O fuzzing de objetos gasta milhares de requisições no começo, e
as fases que interessam a quem lê o relatório vêm depois. Então a regra é outra: requisição que não
é leitura nunca sai do log, as fases de baixo volume entram inteiras, e só o fuzzing é amostrado de
forma uniforme. O dashboard diz quantas foram omitidas.

## Laboratório

Tem um alvo GeneXus vulnerável simulado para testar a ferramenta sem tocar em sistema de terceiro.
Ele planta 28 falhas conhecidas e deixa 3 objetos corretamente protegidos, para medir detecção e
também falso positivo.

```bash
python3 lab/mock_genexus.py --port 8099                  # gerador .NET
python3 lab/mock_genexus.py --port 8098 --generator java # gerador Java

python3 -m gxhunter hunt http://127.0.0.1:8099 --active --yes
```

Resultado na versão atual: 28 das 28 falhas detectadas nos dois geradores, nenhum falso positivo
nos objetos protegidos. Dois dos objetos encontrados (`WAUDITORIALOG` e `WPARAMSISTEMA`) existem só
no JavaScript e no `robots.txt`, nunca em link de página.

## Relatório de exemplo

Para ver a saída sem rodar nada, o repositório traz uma varredura completa do laboratório, em modo
ativo e sem credenciais, contra o gerador .NET. Todos os dados são fictícios.

| arquivo | o que é |
|---|---|
| [`docs/exemplo-relatorio.md`](docs/exemplo-relatorio.md) | relatório técnico, legível direto no GitHub |
| [`demo-report/index.html`](demo-report/index.html) | dashboard; o GitHub mostra só o código, então clone e abra no navegador |
| [`demo-report/findings.json`](demo-report/findings.json) | dados brutos da mesma varredura |

Resumo do resultado: 19 achados críticos, 17 altos, 8 médios, 3 baixos e 3 informativos, com 14
objetos confirmados, 7 deles acessíveis sem autenticação.

Para gerar a sua própria demo, suba o laboratório em um terminal:

```bash
python3 lab/mock_genexus.py --port 8099
```

E rode a varredura em outro:

```bash
python3 -m gxhunter hunt http://127.0.0.1:8099 --active --yes -o gxhunter-demo
```

Depois abra `gxhunter-demo/index.html`.

## Rastreabilidade

Cada achado leva CWE, categoria do OWASP Top 10 2021 e, quando cabe, o código da regra do Security
Scanner que vem no próprio GeneXus (`Tools > Security > Security Scanner` na IDE). Assim o time de
desenvolvimento liga o achado do pentest à regra que a IDE deles já aponta.

| achado | regra do GeneXus |
|---|---|
| objeto ou REST sem autenticação | `#102` no access control, Authorization procedure |
| SQLi, incluindo no ORDER BY | `#103` SQL command usage |
| XSS refletido | `#101` Format property HTML ou Raw HTML, `#117`, `#125` |
| identificador em claro na URL | `#100` e `#136` Encrypt URL parameters |
| HTTP sem HTTPS | `#105` e `#137` Protocol specification |
| cookie sem flag de segurança | `#116` SetCookie, `#138` SameSite |
| Javascript Debug Mode em produção | `#106` |

A metodologia completa está em [`docs/METODOLOGIA.md`](docs/METODOLOGIA.md).

## Estrutura

```
gxhunter/
├── cli.py              linha de comando
├── engine.py           executa os módulos e consolida o resultado
├── core/
│   ├── http.py         cliente HTTP, concorrência, rate limit, proxy, escopo
│   ├── context.py      estado da varredura, calibração, convenções do GeneXus
│   ├── findings.py     modelo de achado e catálogo com 42 classes
│   ├── jsparse.py      extrator de literais de JavaScript
│   ├── wordlist.py     carga de wordlist e geração de candidatos
│   └── console.py      saída de terminal
├── modules/            os 10 módulos de varredura
├── wordlists/          caminhos do framework, arquivos, entidades, objetos do GAM
└── report/             dashboard HTML e Markdown
lab/mock_genexus.py     alvo vulnerável simulado
docs/METODOLOGIA.md     metodologia de pentest em GeneXus
```

## Escrevendo um módulo

```python
# gxhunter/modules/meu_modulo.py
NAME = "meu_modulo"
TITLE = "O que ele faz"
PHASE = 11            # ordem de execução
ACTIVE_ONLY = False   # True exige --active

def run(ctx):
    r = ctx.http.anon("/algum/caminho")          # requisição sem sessão
    verdict, why = ctx.access_verdict(r)         # classifica contra a calibração
    if verdict == "open":
        ctx.findings.add("gx-object-unauth",     # chave do catálogo
                         module=NAME, target=r.url,
                         summary="o que foi observado neste alvo",
                         evidence=[r.to_evidence()])
```

Registre em `gxhunter/modules/__init__.py`. Classe de vulnerabilidade nova vai no `CATALOG`, em
`core/findings.py`, com CWE, OWASP, impacto e recomendação.

## Limitações

A versão do GeneXus é descoberta por artefato exposto, como o servlet `gxver`, o `gxgral.js` ou um
stack trace. Alvo com esses artefatos bloqueados fica sem versão.

`GXState` cifrado, que as versões recentes usam, não é decodificado. A ferramenta trata isso como
indício positivo de configuração, não como falha.

IDOR sai como indício firme, não como confirmado. A ferramenta vê que outro registro voltou, mas não
sabe se os dois pertencem ao mesmo titular. Confirme com duas contas.

O teste de `GXState` mostra que não há validação de integridade. A elevação de privilégio depende de
qual variável a lógica do objeto consome, e precisa de confirmação manual.

Não faz crawling autenticado profundo nem executa JavaScript. Alvo totalmente SPA é mapeado pela API
REST e pelos bundles, não pela interface.

## Licença

Apache License 2.0. Veja [`LICENSE`](LICENSE) e [`NOTICE`](NOTICE).

## Responsabilidade

Ferramenta para teste de segurança autorizado. Quem opera responde por ter autorização para cada
alvo testado. As regras estão em [`SECURITY.md`](SECURITY.md), junto com o que fazer se você
encontrar uma falha na própria ferramenta.

## O que não está no repositório

Resultado de varredura em alvo real. Ele contém dado do cliente e não deve ser versionado, então
confira o `git status` antes de um commit para não incluir as pastas `gxhunter-*/`. O que está em
`demo-report/` e em `docs/exemplo-relatorio.md` vem só do alvo simulado, como descrito em
[Relatório de exemplo](#relatório-de-exemplo).

"""
GXHunter :: core.findings
Modelo de achado, severidade, dedup e catalogo de vulnerabilidades GeneXus.

O catalogo amarra cada classe de achado a CWE, OWASP Top 10 2021 e, quando
aplicavel, ao codigo da regra do Security Scanner nativo do GeneXus
(Tools > Security > Security Scanner no IDE). Assim o time de desenvolvimento
liga o achado do pentest a regra que a propria IDE dele ja aponta.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
SEV_LABEL = {
    "critical": "Critica",
    "high": "Alta",
    "medium": "Media",
    "low": "Baixa",
    "info": "Informativa",
}
SEV_SCORE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0, "info": 0.0}

CONFIDENCE = {"confirmed": "Confirmada", "firm": "Firme", "tentative": "Indicio"}


@dataclass
class Finding:
    key: str                      # id do catalogo, ex. "gx-object-unauth"
    title: str
    severity: str
    confidence: str = "firm"      # confirmed | firm | tentative
    module: str = ""
    target: str = ""              # URL/endpoint afetado
    param: Optional[str] = None
    summary: str = ""             # o que foi observado neste alvo
    description: str = ""         # explicacao da classe (do catalogo)
    impact: str = ""
    remediation: str = ""
    cwe: str = ""
    owasp: str = ""
    gx_rule: str = ""             # regra do Security Scanner GeneXus
    references: List[str] = field(default_factory=list)
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    detail: Dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    @property
    def fid(self) -> str:
        raw = f"{self.key}|{self.target}|{self.param or ''}"
        return hashlib.sha1(raw.encode()).hexdigest()[:12]

    @property
    def sev_rank(self) -> int:
        return SEV_ORDER.get(self.severity, 99)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["fid"] = self.fid
        d["sev_label"] = SEV_LABEL.get(self.severity, self.severity)
        d["conf_label"] = CONFIDENCE.get(self.confidence, self.confidence)
        return d


# --------------------------------------------------------------------------- #
# Catalogo
# --------------------------------------------------------------------------- #
# Cada entrada: severidade default, CWE, OWASP 2021, regra GX, descricao,
# impacto e recomendacao. O modulo passa apenas o especifico do alvo.

CATALOG: Dict[str, Dict[str, Any]] = {
    # ---- Fingerprint / exposicao de plataforma -----------------------------
    "gx-platform-exposed": dict(
        title="Plataforma GeneXus identificavel sem autenticacao",
        severity="info", cwe="CWE-200", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "A aplicacao expoe marcadores que identificam o GeneXus como plataforma "
            "geradora (campos GXState/GXCmpContext, recursos sob /gxres/, prefixos "
            "gxp0_ e vVARIAVEL, headers de servidor). Isso nao e vulneravel por si, "
            "mas permite ao atacante aplicar diretamente a convencao de nomes e as "
            "rotas padrao do GeneXus, reduzindo muito o custo de enumeracao."),
        impact="Reduz o esforco de reconhecimento e direciona ataques a rotas conhecidas.",
        remediation=(
            "Remover headers desnecessarios (X-Powered-By, Server detalhado) no "
            "servidor/WAF. Nao e possivel nem necessario esconder totalmente a "
            "plataforma: priorize os controles de acesso reais."),
    ),
    "gx-version-disclosure": dict(
        title="Versao do GeneXus/runtime exposta publicamente",
        severity="low", cwe="CWE-200", owasp="A06:2021 - Vulnerable and Outdated Components",
        description=(
            "Endpoints e artefatos do runtime GeneXus revelam a versao exata do "
            "gerador e das bibliotecas (por exemplo o servlet "
            "com.genexus.webpanels.gxver, arquivos JS do framework ou stack traces). "
            "Com a versao exata, o atacante consulta vulnerabilidades conhecidas das "
            "dependencias embarcadas (WSS4J, Jackson, bibliotecas GAM) sem precisar "
            "testar nada na aplicacao."),
        impact="Permite mapear CVEs de dependencias do runtime sem interacao com o alvo.",
        remediation=(
            "Bloquear no servidor/WAF o acesso externo ao servlet gxver e a arquivos "
            "de diagnostico; manter o GeneXus e as bibliotecas atualizados."),
    ),

    # ---- Controle de acesso -------------------------------------------------
    "gx-object-unauth": dict(
        title="Objeto GeneXus acessivel sem autenticacao",
        severity="critical", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        gx_rule="#102 (no access control / Authorization procedure)",
        description=(
            "Um objeto GeneXus (Web Panel, Transacao ou Procedure exposta) responde "
            "com conteudo da aplicacao para requisicao sem cookie de sessao valido. "
            "No GeneXus o controle de acesso e por objeto: se a propriedade "
            "Integrated Security Level nao estiver definida ou a Authorization "
            "Procedure nao cobrir o objeto, ele fica publico mesmo que nao haja link "
            "para ele em nenhum menu."),
        impact=(
            "Acesso direto a dados e funcionalidades sem credencial. Em objetos "
            "administrativos ou de relatorio significa leitura de base de clientes, "
            "usuarios ou faturamento por qualquer pessoa na internet."),
        remediation=(
            "Definir Integrated Security Level = Authenticated (ou Authorization) em "
            "TODO objeto, inclusive os sem link no menu, e cobri-los na Authorization "
            "Procedure do GAM. Validar com o Security Scanner (regra #102) e tratar "
            "ausencia de link como zero protecao."),
    ),
    "gx-object-unauth-post": dict(
        title="Objeto GeneXus aceita submissao (POST) sem sessao valida",
        severity="critical", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        gx_rule="#102",
        description=(
            "O carregamento da pagina (GET) e bloqueado ou redirecionado para login, "
            "mas o objeto processa o POST do formulario sem sessao valida. E um padrao "
            "comum no GeneXus quando a protecao foi aplicada ao render e nao ao "
            "event handler do objeto."),
        impact="Execucao de acoes de escrita (inserir, alterar, excluir, aprovar) sem autenticar.",
        remediation=(
            "Aplicar a verificacao de autenticacao e autorizacao no inicio dos eventos "
            "do objeto, nao apenas no carregamento da tela."),
    ),
    "gx-idor": dict(
        title="Referencia direta insegura a objeto (IDOR) em parametro GeneXus",
        severity="high", cwe="CWE-639", owasp="A01:2021 - Broken Access Control",
        gx_rule="#100 (Encrypt URL parameters)",
        description=(
            "Trocar o identificador em um parametro do objeto retorna registro de "
            "outro titular sem verificacao de propriedade. No GeneXus a propriedade "
            "Encrypt URL parameters mitiga a adivinhacao do valor, mas nao substitui a "
            "checagem de autorizacao por registro no codigo do objeto."),
        impact="Leitura ou alteracao de dados de outros clientes/usuarios (quebra horizontal).",
        remediation=(
            "Validar no servidor que o registro pertence ao usuario da sessao. Ativar "
            "Encrypt URL parameters como defesa adicional, nunca como unica."),
    ),
    "gx-param-not-encrypted": dict(
        title="Parametros de URL nao cifrados (Encrypt URL parameters desativado)",
        severity="low", cwe="CWE-472", owasp="A01:2021 - Broken Access Control",
        gx_rule="#100 / #136",
        description=(
            "Identificadores e chaves aparecem em claro na URL dos objetos GeneXus, "
            "indicando que a propriedade Encrypt URL parameters esta em 'None' no "
            "objeto ou no Environment. Facilita enumeracao e manipulacao de parametros."),
        impact="Facilita IDOR, enumeracao de registros e manipulacao de chaves.",
        remediation="Definir Encrypt URL parameters = Session key (ou Site key) no Environment.",
    ),

    # ---- GXState ------------------------------------------------------------
    "gx-gxstate-sensitive": dict(
        title="GXState expoe estado sensivel no cliente",
        severity="medium", cwe="CWE-200", owasp="A04:2021 - Insecure Design",
        description=(
            "O campo oculto GXState, que o GeneXus usa para carregar o estado do web "
            "panel entre requisicoes, contem chaves de decisao de negocio ou de "
            "privilegio (identificador de usuario, flags de perfil, papeis, "
            "identificadores internos). Mesmo quando a integridade e verificada no "
            "servidor, o conteudo e legivel pelo usuario e revela a modelagem interna."),
        impact="Vazamento da modelagem interna e de atributos de privilegio do usuario.",
        remediation=(
            "Nao transportar decisao de privilegio no estado do cliente. Manter perfil "
            "e papeis apenas na sessao do servidor/GAM e reconsultar a cada evento."),
    ),
    "gx-gxstate-tamper": dict(
        title="GXState manipulavel: integridade nao verificada pelo servidor",
        severity="critical", cwe="CWE-565", owasp="A08:2021 - Software and Data Integrity Failures",
        description=(
            "O servidor aceitou um GXState modificado pelo cliente sem rejeitar a "
            "requisicao, indicando que o estado nao e assinado nem validado. Como o "
            "GXState carrega o estado do objeto, alterar seus campos permite ao "
            "atacante reescrever variaveis do servidor entre requisicoes."),
        impact=(
            "Elevacao de privilegio, bypass de regra de negocio e alteracao de valores "
            "que a aplicacao considera confiaveis (precos, limites, flags de perfil)."),
        remediation=(
            "Atualizar o GeneXus para versao que assina o estado; nao derivar decisao "
            "de autorizacao de dados vindos do GXState; revalidar no servidor todo "
            "valor sensivel a cada evento."),
    ),

    # ---- GAM / autenticacao -------------------------------------------------
    "gam-endpoint-unauth": dict(
        title="Endpoint GAM/OAuth responde sem autenticacao",
        severity="high", cwe="CWE-306", owasp="A07:2021 - Identification and Authentication Failures",
        description=(
            "Endpoint do GeneXus Access Manager (familia /oauth/gam/* e /oauth/*) "
            "retorna dados ou aceita operacao sem token valido. Esses servlets ficam "
            "mapeados no web.xml do aplicativo e por isso respondem mesmo quando a "
            "aplicacao parece inteiramente protegida por login."),
        impact="Vazamento de dados de usuario ou de papeis, e superficie para abuso do fluxo OAuth.",
        remediation=(
            "Restringir os endpoints GAM nao utilizados no servidor de aplicacao/WAF e "
            "exigir token valido com escopo correto nos utilizados."),
    ),
    "gam-user-enumeration": dict(
        title="Enumeracao de usuarios por resposta diferente no login do GAM",
        severity="medium", cwe="CWE-204", owasp="A07:2021 - Identification and Authentication Failures",
        description=(
            "O login responde de forma distinguivel para usuario inexistente e para "
            "senha incorreta (mensagem, codigo de erro do GAM ou tempo de resposta), "
            "permitindo confirmar quais contas existem."),
        impact="Lista de contas validas para spray de senha e phishing direcionado.",
        remediation=(
            "Padronizar mensagem e tempo de resposta para credencial invalida, "
            "independentemente de a conta existir."),
    ),
    "gam-no-rate-limit": dict(
        title="Ausencia de limite de tentativas de autenticacao",
        severity="high", cwe="CWE-307", owasp="A07:2021 - Identification and Authentication Failures",
        description=(
            "O endpoint de autenticacao aceitou multiplas tentativas invalidas em "
            "sequencia sem bloqueio, atraso progressivo, CAPTCHA ou mudanca de "
            "resposta, viabilizando forca bruta e password spraying."),
        impact="Comprometimento de contas com senha fraca ou reutilizada.",
        remediation=(
            "Habilitar as politicas de bloqueio do GAM (tentativas maximas e tempo de "
            "bloqueio), somar rate limit por IP/conta no WAF e exigir MFA em perfis "
            "privilegiados."),
    ),
    "gam-jwt-weak": dict(
        title="Token JWT do GAM com configuracao fraca",
        severity="high", cwe="CWE-347", owasp="A02:2021 - Cryptographic Failures",
        description=(
            "O token emitido pelo GAM apresenta propriedade fraca: algoritmo 'none', "
            "algoritmo simetrico com chave previsivel, ausencia de expiracao ou claims "
            "de privilegio confiaveis no cliente."),
        impact="Falsificacao de token e acesso autenticado como outro usuario.",
        remediation=(
            "Usar algoritmo assimetrico, chave forte e rotacionada, expiracao curta e "
            "validacao estrita de assinatura, issuer e audience no servidor."),
    ),

    # ---- Injecao ------------------------------------------------------------
    "gx-sqli": dict(
        title="SQL Injection em parametro de objeto GeneXus",
        severity="critical", cwe="CWE-89", owasp="A03:2021 - Injection",
        gx_rule="#103 (SQL command usage)",
        description=(
            "Parametro de filtro, ordenacao ou chave de um objeto GeneXus influencia a "
            "consulta SQL. O codigo gerado pelo GeneXus a partir de comandos For Each e "
            "parametrizado, portanto a origem tipica e o comando SQL explicito (New "
            "Data Selector com SQL embutido, Execute statement, 'SQL command' em "
            "Procedure) ou a concatenacao de campo de ordenacao, que nao e "
            "parametrizavel."),
        impact="Leitura e alteracao arbitraria do banco; frequentemente execucao de comandos no SGBD.",
        remediation=(
            "Eliminar SQL concatenado em favor de For Each/Data Selector parametrizado; "
            "para campo de ordenacao, validar contra allowlist de colunas. Revisar os "
            "achados da regra #103 do Security Scanner."),
    ),
    "gx-sqli-orderby": dict(
        title="Injecao em campo de ordenacao de grid (ORDER BY)",
        severity="high", cwe="CWE-89", owasp="A03:2021 - Injection",
        gx_rule="#103",
        description=(
            "O nome da coluna de ordenacao do grid e usado na consulta sem allowlist. "
            "ORDER BY nao aceita bind de parametro, por isso esse ponto escapa a "
            "parametrizacao automatica e e um ponto cego classico em aplicacoes GeneXus."),
        impact="Extracao de dados via subconsulta na clausula ORDER BY e mapeamento do schema.",
        remediation="Mapear o campo recebido para nome de coluna via allowlist no servidor.",
    ),
    "gx-xss-reflected": dict(
        title="Cross-Site Scripting refletido em objeto GeneXus",
        severity="high", cwe="CWE-79", owasp="A03:2021 - Injection",
        gx_rule="#101 (Format property HTML/Raw HTML) / #117 / #125",
        description=(
            "Entrada do usuario retorna ao HTML sem escape em contexto executavel. No "
            "GeneXus a causa usual e a propriedade Format do atributo/variavel definida "
            "como HTML ou Raw HTML, ou uso de Form.HeaderRawHTML e WriteRawText, que "
            "desligam o escape automatico do framework."),
        impact="Execucao de script no navegador da vitima: roubo de sessao e acoes em seu nome.",
        remediation=(
            "Manter Format = Text nos campos que exibem dados do usuario; eliminar "
            "HeaderRawHTML/WriteRawText (regras #101, #117, #125); aplicar CSP."),
    ),

    # ---- Exposicao de informacao / arquivos --------------------------------
    "gx-config-exposed": dict(
        title="Arquivo de configuracao do runtime acessivel pela web",
        severity="critical", cwe="CWE-538", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Arquivo de configuracao do runtime GeneXus e servido pelo servidor web "
            "(web.config, appsettings.json, client.exe.config, gxcfg.xml sob "
            "/WEB-INF/classes, gx.log). Esses arquivos concentram string de conexao, "
            "credenciais de integracao e chaves de cifra da aplicacao."),
        impact=(
            "Credenciais de banco e chaves de cifra em claro: acesso direto aos dados, "
            "muitas vezes contornando toda a aplicacao."),
        remediation=(
            "Bloquear o download desses arquivos no servidor web, mover segredos para "
            "cofre/variavel de ambiente, cifrar valores com GxEncryptCMD e trocar as "
            "chaves padrao de cifra (usar chave distinta por aplicacao)."),
    ),
    "gx-connstring-leak": dict(
        title="String de conexao com credenciais exposta",
        severity="critical", cwe="CWE-522", owasp="A02:2021 - Cryptographic Failures",
        description=(
            "Credencial de banco de dados aparece em resposta HTTP (arquivo de "
            "configuracao servido, stack trace ou pagina de erro)."),
        impact="Acesso direto ao banco de dados com as permissoes da aplicacao.",
        remediation=(
            "Remover a exposicao, ROTACIONAR imediatamente a credencial vazada, "
            "restringir as permissoes do usuario de banco ao minimo necessario."),
    ),
    "gx-stacktrace": dict(
        title="Stack trace do runtime GeneXus exposto ao usuario",
        severity="medium", cwe="CWE-209", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Entrada invalida produz pagina de erro com stack trace do runtime "
            "(pacotes com.genexus.*, GeneXus.*, nome do pacote da aplicacao, caminho "
            "do servidor, consulta SQL ou versao das bibliotecas)."),
        impact=(
            "Revela estrutura interna, nome de tabelas/colunas, caminhos do servidor e "
            "versoes. Tudo isso serve de insumo para explorar injecao e para procurar vulnerabilidade conhecida nas dependencias."),
        remediation=(
            "Desativar erro detalhado em producao (customErrors/ASPNETCORE_ENVIRONMENT, "
            "error-page no web.xml), registrar o erro apenas no log do servidor e "
            "retornar mensagem generica."),
    ),
    "gx-debug-mode": dict(
        title="Javascript Debug Mode ativo em producao",
        severity="medium", cwe="CWE-489", owasp="A05:2021 - Security Misconfiguration",
        gx_rule="#106 (Javascript debug mode enabled)",
        description=(
            "A aplicacao foi gerada com Javascript Debug Mode = Yes: os artefatos JS "
            "vao nao minificados e com informacao de diagnostico, expondo a logica "
            "cliente e nomes internos de objetos e variaveis."),
        impact="Expoe logica, nomes de objetos e endpoints internos, facilitando enumeracao.",
        remediation="Definir Javascript Debug Mode = No no Environment de producao e regerar.",
    ),
    "gx-dir-listing": dict(
        title="Listagem de diretorio habilitada",
        severity="medium", cwe="CWE-548", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Diretorio do servidor retorna o indice de arquivos, expondo artefatos do "
            "framework, uploads, backups e arquivos deixados no deploy."),
        impact="Descoberta de arquivos sensiveis sem necessidade de adivinhar nomes.",
        remediation="Desabilitar directory listing/Options -Indexes no servidor web.",
    ),

    # ---- Servicos / API ----------------------------------------------------
    "gx-rest-unauth": dict(
        title="API REST GeneXus exposta sem autenticacao",
        severity="critical", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        gx_rule="#102",
        description=(
            "Endpoint sob /rest/ (Procedure ou Business Component exposto como REST) "
            "responde dados sem token. E o descompasso mais comum em aplicacoes "
            "GeneXus: a tela exige login, mas o mesmo dado sai pela API porque o "
            "objeto REST nao recebeu Integrated Security Level."),
        impact="Extracao em massa de dados protegidos pela interface, de forma automatizavel.",
        remediation=(
            "Definir Integrated Security Level = Authenticated nos objetos REST e "
            "validar permissao por operacao; nao presumir que a protecao da tela cobre a API."),
    ),
    "gx-bc-write-unauth": dict(
        title="Business Component REST aceita escrita sem autorizacao",
        severity="critical", cwe="CWE-284", owasp="A01:2021 - Broken Access Control",
        description=(
            "O endpoint REST do Business Component aceitou metodo de escrita "
            "(POST/PUT/PATCH/DELETE) sem autenticacao ou sem permissao adequada. "
            "Business Components expostos herdam o CRUD completo quando nao ha "
            "restricao explicita por operacao."),
        impact="Criacao, alteracao e exclusao de registros de negocio por terceiro nao autenticado.",
        remediation=(
            "Restringir os metodos expostos ao minimo necessario e exigir autorizacao "
            "especifica por operacao de escrita."),
    ),
    "gx-soap-wsdl": dict(
        title="WSDL de web service GeneXus acessivel sem autenticacao",
        severity="medium", cwe="CWE-651", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "O contrato SOAP (?wsdl) e servido sem autenticacao, entregando a lista "
            "completa de operacoes, parametros e tipos, inclusive de operacoes "
            "administrativas que nao aparecem na interface."),
        impact="Mapa completo da superficie de servico para teste direto das operacoes.",
        remediation="Restringir o acesso ao WSDL e exigir autenticacao nas operacoes.",
    ),
    "gx-swagger-exposed": dict(
        title="Documentacao de API (OpenAPI/Swagger) exposta publicamente",
        severity="low", cwe="CWE-200", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Especificacao OpenAPI gerada pelo GeneXus acessivel sem autenticacao, "
            "descrevendo todos os endpoints, parametros e modelos de dados."),
        impact="Entrega o inventario completo da API ao atacante.",
        remediation="Restringir a especificacao a ambientes internos ou exigir autenticacao.",
    ),
    "gx-upload-service": dict(
        title="Servico de upload do GeneXus acessivel (/gxobject)",
        severity="high", cwe="CWE-434", owasp="A04:2021 - Insecure Design",
        description=(
            "O servlet GXObjectUploadServices, mapeado em /gxobject, responde a "
            "requisicao sem sessao valida. E o canal padrao de upload do GeneXus; "
            "quando aberto, permite testar extensoes aceitas e o local de gravacao dos "
            "arquivos."),
        impact=(
            "Upload de arquivo nao autorizado; dependendo do diretorio de destino e das "
            "extensoes aceitas, execucao remota de codigo."),
        remediation=(
            "Exigir sessao autenticada no servico de upload, validar tipo real do "
            "arquivo por allowlist, gravar fora da raiz web e sem permissao de execucao; "
            "revisar as propriedades Temp media directory e Blob local storage directory."),
    ),
    "gx-gxflow-admin": dict(
        title="Console administrativo do GXflow acessivel",
        severity="critical", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        description=(
            "Interface ou web service administrativo do GXflow (motor de workflow) "
            "responde sem autenticacao. Permite listar processos, ver tarefas de outros "
            "usuarios e, conforme a operacao, aprovar ou redirecionar atividades."),
        impact="Interferencia em processos de negocio: aprovar, reatribuir ou cancelar tarefas de terceiros.",
        remediation="Exigir autenticacao e perfil administrativo; restringir /GXFlow/ por rede.",
    ),
    "gx-gxportal-admin": dict(
        title="Administracao do GXportal acessivel",
        severity="critical", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        description=(
            "Area administrativa do GXportal responde sem autenticacao, tipicamente "
            "oferecendo gestao de usuarios e upload de conteudo."),
        impact="Controle do portal, criacao de usuarios e upload de arquivos.",
        remediation="Exigir autenticacao e restringir o acesso administrativo por rede.",
    ),
    "gx-multicall-exposed": dict(
        title="Servlet GXMultiCall acessivel sem autenticacao",
        severity="medium", cwe="CWE-306", owasp="A01:2021 - Broken Access Control",
        description=(
            "O servlet /gxmulticall, que permite agrupar chamadas a objetos em uma "
            "unica requisicao, responde sem sessao valida. Pode ser usado como canal "
            "indireto para invocar objetos e para amplificar enumeracao e forca bruta."),
        impact="Invocacao indireta de objetos e amplificacao de requisicoes.",
        remediation="Restringir o servlet quando nao utilizado; exigir sessao valida.",
    ),

    # ---- Sessao / cabecalhos / transporte ----------------------------------
    "gx-cookie-flags": dict(
        title="Cookie de sessao sem atributos de seguranca",
        severity="medium", cwe="CWE-614", owasp="A05:2021 - Security Misconfiguration",
        gx_rule="#116 (SetCookie) / #138 (SameSite)",
        description=(
            "O cookie de sessao e emitido sem um ou mais atributos de protecao "
            "(Secure, HttpOnly, SameSite), expondo-o a interceptacao em canal nao "
            "cifrado, a leitura por script e a envio em requisicao cross-site."),
        impact="Roubo ou reuso de sessao via XSS, rede ou CSRF.",
        remediation=(
            "Emitir cookie de sessao com Secure, HttpOnly e SameSite=Lax/Strict "
            "(regra #138 do Security Scanner sinaliza SameSite=None)."),
    ),
    "gx-no-https-redirect": dict(
        title="Aplicacao acessivel por HTTP sem redirecionamento para HTTPS",
        severity="high", cwe="CWE-319", owasp="A02:2021 - Cryptographic Failures",
        gx_rule="#105 (Protocol specification nao Secure)",
        description=(
            "A aplicacao responde em HTTP sem forcar HTTPS, permitindo trafego de "
            "credenciais e cookies em claro. No GeneXus corresponde a propriedade "
            "Protocol specification/Http protocol fora de 'Secure'."),
        impact="Interceptacao de credenciais e sequestro de sessao na rede.",
        remediation=(
            "Forcar redirecionamento 301 para HTTPS, habilitar HSTS e definir "
            "Protocol specification = Secure (regras #105/#137)."),
    ),
    "gx-security-headers": dict(
        title="Cabecalhos de seguranca HTTP ausentes",
        severity="low", cwe="CWE-693", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Respostas sem cabecalhos de defesa em profundidade "
            "(Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, "
            "X-Frame-Options/frame-ancestors, Referrer-Policy)."),
        impact="Amplia o impacto de XSS, clickjacking, sniffing de MIME e vazamento de referer.",
        remediation="Definir os cabecalhos no servidor web, proxy reverso ou WAF.",
    ),
    "gx-cors-permissive": dict(
        title="Politica CORS permissiva",
        severity="high", cwe="CWE-942", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "A aplicacao reflete a origem do atacante em Access-Control-Allow-Origin "
            "ou usa curinga junto com Access-Control-Allow-Credentials, permitindo que "
            "um site externo leia respostas autenticadas."),
        impact="Leitura de dados autenticados da vitima por site de terceiro.",
        remediation=(
            "Usar allowlist estrita de origens; nunca refletir a origem recebida nem "
            "combinar curinga com credenciais."),
    ),
    "gx-http-methods": dict(
        title="Metodos HTTP perigosos habilitados",
        severity="medium", cwe="CWE-650", owasp="A05:2021 - Security Misconfiguration",
        description="O servidor aceita metodos como PUT, DELETE ou TRACE em caminhos da aplicacao.",
        impact="Escrita de arquivo no servidor ou exfiltracao de cabecalhos (Cross-Site Tracing).",
        remediation="Restringir os metodos ao conjunto necessario (GET, POST, HEAD).",
    ),
    "gx-session-fixation": dict(
        title="Identificador de sessao nao renovado na autenticacao",
        severity="medium", cwe="CWE-384", owasp="A07:2021 - Identification and Authentication Failures",
        description=(
            "O identificador de sessao permanece o mesmo antes e depois do login, "
            "permitindo que um atacante que plante o identificador assuma a sessao "
            "autenticada da vitima."),
        impact="Sequestro de sessao por fixacao previa do identificador.",
        remediation="Renovar o identificador de sessao na autenticacao e invalidar o anterior.",
    ),
    "gx-csrf": dict(
        title="Submissao sensivel sem protecao anti-CSRF efetiva",
        severity="medium", cwe="CWE-352", owasp="A01:2021 - Broken Access Control",
        description=(
            "Formulario de acao sensivel nao apresenta token anti-CSRF por requisicao "
            "e o cookie de sessao nao restringe envio cross-site via SameSite."),
        impact="Execucao de acao em nome da vitima autenticada a partir de site externo.",
        remediation="Token anti-CSRF por sessao/requisicao e cookie com SameSite=Lax/Strict.",
    ),
    "gx-open-redirect": dict(
        title="Redirecionamento aberto",
        severity="medium", cwe="CWE-601", owasp="A01:2021 - Broken Access Control",
        description=(
            "Parametro controlado pelo usuario define o destino do redirecionamento, "
            "permitindo encaminhar a vitima para dominio externo com a aparencia de "
            "navegacao legitima na aplicacao."),
        impact="Phishing credivel e, em fluxo OAuth, possivel vazamento de token.",
        remediation="Validar o destino contra allowlist; nunca redirecionar para valor arbitrario.",
    ),
    # ---- artefatos JS / arquivos de descoberta ------------------------------
    "gx-sourcemap-exposed": dict(
        title="Source map publicado em producao",
        severity="medium", cwe="CWE-540", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Um arquivo .map esta acessivel ao lado do JavaScript da aplicacao. O "
            "source map carrega a lista de arquivos originais e, com frequencia, o "
            "codigo fonte inteiro antes da minificacao. Isso entrega a estrutura "
            "interna do projeto, nomes de objeto que nao aparecem em nenhuma tela e "
            "a logica que roda no cliente."),
        impact=(
            "Revela a organizacao interna do projeto e nomes de objeto nao "
            "referenciados na interface, que servem de alvo direto para teste de "
            "controle de acesso."),
        remediation=(
            "Nao publicar arquivo .map no ambiente de producao, ou bloquear a "
            "extensao no servidor web e no CDN."),
    ),
    "gx-secret-in-js": dict(
        title="Credencial ou chave embutida no JavaScript",
        severity="high", cwe="CWE-615", owasp="A02:2021 - Cryptographic Failures",
        description=(
            "O JavaScript entregue ao navegador contem valor com aparencia de "
            "credencial: chave de API, token, segredo de cliente OAuth ou senha. "
            "Tudo que vai para o cliente e publico, independente de ofuscacao."),
        impact=(
            "Qualquer visitante le a credencial e a usa fora da aplicacao, com as "
            "permissoes que ela carrega."),
        remediation=(
            "Remover o valor do codigo cliente e rotacionar a credencial exposta. "
            "Chamada que precisa de segredo passa pelo servidor."),
    ),
    "gx-route-disclosure-js": dict(
        title="Rotas internas reveladas no JavaScript da aplicacao",
        severity="info", cwe="CWE-200", owasp="A01:2021 - Broken Access Control",
        description=(
            "O JavaScript gerado cita caminhos de objeto, chamadas AJAX e rotas de "
            "servico que nao aparecem na navegacao. No GeneXus isso e comum porque o "
            "runtime monta a chamada do objeto no cliente, entao o nome do objeto "
            "fica no arquivo JS mesmo quando a tela correspondente nao tem link."),
        impact=(
            "Entrega o inventario de objetos e servicos sem precisar adivinhar nome, "
            "inclusive telas administrativas fora do menu."),
        remediation=(
            "Nao e possivel esconder o que o cliente precisa chamar. A protecao "
            "correta e dar a cada objeto citado o seu proprio controle de acesso no "
            "servidor."),
    ),
    "gx-discovery-file": dict(
        title="Arquivo de descoberta revela caminhos restritos",
        severity="low", cwe="CWE-200", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Arquivo publico de descoberta (robots.txt, sitemap, crossdomain.xml, "
            "security.txt) lista caminhos da aplicacao. O caso que importa e o "
            "robots.txt com entradas Disallow apontando area administrativa: a "
            "intencao era esconder do buscador, e o efeito foi publicar a lista de "
            "onde olhar primeiro."),
        impact=(
            "Entrega os caminhos que o responsavel considerou sensiveis, prontos "
            "para teste de controle de acesso."),
        remediation=(
            "Nao listar caminho sensivel em robots.txt. Area restrita se protege com "
            "autenticacao, e o buscador nao chega nela de todo modo."),
    ),
    "gx-internal-host-leak": dict(
        title="Nome de host ou endereco interno exposto no cliente",
        severity="low", cwe="CWE-200", owasp="A05:2021 - Security Misconfiguration",
        description=(
            "Artefato entregue ao navegador cita nome de servidor interno, endereco "
            "IP privado ou URL de ambiente de homologacao."),
        impact=(
            "Ajuda a mapear a rede interna e revela ambientes paralelos que costumam "
            "ter controle mais fraco que producao."),
        remediation=(
            "Remover referencia a ambiente interno do artefato publicado e usar "
            "configuracao por ambiente na geracao."),
    ),

    "gx-object-enumerated": dict(
        title="Objetos GeneXus enumeraveis por convencao de nome",
        severity="info", cwe="CWE-200", owasp="A01:2021 - Broken Access Control",
        description=(
            "As respostas do servidor diferenciam objeto existente de inexistente "
            "(status, tamanho ou mensagem), permitindo mapear o inventario de objetos a "
            "partir da convencao de nomes do GeneXus."),
        impact="Mapa do inventario de objetos, incluindo telas administrativas sem link no menu.",
        remediation=(
            "Padronizar a resposta para objeto inexistente e para objeto sem permissao, "
            "e nao deixar o controle de acesso depender de nome dificil de adivinhar."),
    ),
}


class FindingStore:
    """Coleta e deduplica achados."""

    def __init__(self) -> None:
        self._items: Dict[str, Finding] = {}
        self._lock = __import__("threading").Lock()

    def add(
        self,
        key: str,
        *,
        target: str = "",
        summary: str = "",
        module: str = "",
        param: Optional[str] = None,
        severity: Optional[str] = None,
        confidence: str = "firm",
        evidence: Optional[List[Dict[str, Any]]] = None,
        detail: Optional[Dict[str, Any]] = None,
        title: Optional[str] = None,
        references: Optional[List[str]] = None,
    ) -> Finding:
        meta = CATALOG.get(key)
        if meta is None:
            meta = dict(title=title or key, severity=severity or "info",
                        cwe="", owasp="", description="", impact="", remediation="")
        f = Finding(
            key=key,
            title=title or meta["title"],
            severity=severity or meta["severity"],
            confidence=confidence,
            module=module,
            target=target,
            param=param,
            summary=summary,
            description=meta.get("description", ""),
            impact=meta.get("impact", ""),
            remediation=meta.get("remediation", ""),
            cwe=meta.get("cwe", ""),
            owasp=meta.get("owasp", ""),
            gx_rule=meta.get("gx_rule", ""),
            references=references or [],
            evidence=evidence or [],
            detail=detail or {},
        )
        with self._lock:
            prev = self._items.get(f.fid)
            if prev is None:
                self._items[f.fid] = f
            else:
                # mantem a maior severidade e acumula evidencia
                if f.sev_rank < prev.sev_rank:
                    prev.severity = f.severity
                if f.confidence == "confirmed":
                    prev.confidence = "confirmed"
                for ev in f.evidence:
                    if len(prev.evidence) < 6:
                        prev.evidence.append(ev)
                prev.detail.update(f.detail)
                return prev
        return f

    @property
    def items(self) -> List[Finding]:
        return sorted(self._items.values(), key=lambda f: (f.sev_rank, f.key, f.target))

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self._items.values():
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def __len__(self) -> int:
        return len(self._items)

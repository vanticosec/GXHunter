#!/usr/bin/env python3
"""
Laboratorio GXHunter :: alvo GeneXus vulneravel simulado.

AVISO: todo valor que parece credencial neste arquivo e inventado e serve de
isca para o scanner. Senha, chave de cifra e segredo OAuth estao escritos com
nome explicito do tipo SENHA-FALSA-DO-LABORATORIO justamente para que ninguem,
nem pessoa nem ferramenta de secret scanning, confunda com vazamento real.
Os dominios de exemplo usam .example, que a RFC 2606 reserva para isso, e o
servidor escuta em 127.0.0.1 por padrao.

NAO e um GeneXus real: e um alvo de teste, stdlib-only, que reproduz os
comportamentos e as convencoes de uma aplicacao GeneXus (gerador .NET por
padrao) com um conjunto de falhas conhecidas plantadas de proposito.

Serve para dois fins: validar que o GXHunter detecta o que deve detectar, e
verificar que ele NAO reporta o que esta correto (controle de falso positivo).

Uso:  python3 lab/mock_genexus.py [--port 8099] [--generator dotnet|java]
"""

import argparse
import base64
import json
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------------------------------------------------------- inventario
# objetos ABERTOS de proposito (o GXHunter deve achar todos)
OPEN_OBJECTS = {
    "WRELATORIOADM": "Relatorio administrativo de vendas",
    "WPARAMSISTEMA": "Parametros do sistema (citado so no robots.txt)",
    "WAUDITORIALOG": "Auditoria (citado so em chamada do JS)",
    "WUSERS": "Listagem de usuarios",
    "GAMExampleUserList": "Backoffice de usuarios do GAM",
    "HCLIENTE": "Transacao de cliente",
    "PRExportData": "Exportacao de dados",
}
# objetos PROTEGIDOS (devem aparecer como protected, nao como achado critico)
PROTECTED_OBJECTS = {
    "HPEDIDO": "Transacao de pedido",
    "WWCLIENTE": "Work with cliente",
    "WCONFIG": "Configuracao do sistema",
}
# objeto que bloqueia GET mas aceita POST (falha de protecao no event handler)
POST_ONLY_OPEN = {"WAPROVACAO": "Aprovacao de solicitacao"}

GXSTATE = base64.b64encode(json.dumps({
    "UserId": 42, "IsAdmin": "N", "UserName": "jsilva", "RoleId": 3,
    "EmpresaId": 1, "Grid": {"SortField": "Nome", "PageSize": 20},
    "vPRECOLIMITE": 1500.00, "TRN_MODE": "DSP",
}, separators=(",", ":")).encode()).decode()

WEB_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings>
    <add name="GXDB" connectionString="Data Source=sql01.interno;Initial Catalog=APPPROD;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;" providerName="System.Data.SqlClient"/>
  </connectionStrings>
  <appSettings>
    <add key="GX_CRYPTO_KEY" value="CHAVE-FALSA-LAB"/>
    <add key="JavascriptDebugMode" value="1"/>
  </appSettings>
  <system.web><customErrors mode="Off"/></system.web>
</configuration>"""

REST_DATA = {
    "Cliente": [
        {"ClienteId": 1, "Nome": "Industria Alfa Ltda", "CNPJ": "11.222.333/0001-44",
         "Email": "contato@alfa.example", "LimiteCredito": 250000.00},
        {"ClienteId": 2, "Nome": "Comercio Beta SA", "CNPJ": "55.666.777/0001-88",
         "Email": "fin@beta.example", "LimiteCredito": 80000.00},
    ],
    "Usuario": [
        {"UserId": 1, "Login": "admin", "Nome": "Administrador", "RoleId": 1},
        {"UserId": 42, "Login": "jsilva", "Nome": "Joao Silva", "RoleId": 3},
    ],
}

GAM_USERINFO = {"sub": "42", "user_name": "jsilva", "given_name": "Joao",
                "family_name": "Silva", "email": "jsilva@alvo.example",
                "roles": ["Operador", "Consulta"], "repository": "APPPROD"}

CLIENTES_DB = {
    1: ("Industria Alfa Ltda", "11.222.333/0001-44", 250000.00),
    2: ("Comercio Beta SA", "55.666.777/0001-88", 80000.00),
    3: ("Servicos Gama ME", "99.888.777/0001-11", 15000.00),
}

STATE = {"login_attempts": 0}


GEN = {"mode": "dotnet", "pkg": "com.vantico.appprod"}


def objurl(name, qs=""):
    """URL de objeto no formato do gerador ativo."""
    if GEN["mode"] == "java":
        u = f"/servlet/{GEN['pkg']}.{name.lower()}"
    else:
        u = f"/{name}.aspx"
    return u + (("?" + qs) if qs else "")


def page(title, body, gxstate=True, grid_rows=None):
    """Monta HTML com os marcadores de uma pagina GeneXus."""
    rows = ""
    if grid_rows:
        rows = ("<table class='Grid' id='GridContainer'><thead><tr>"
                "<th>Codigo</th><th>Nome</th><th>Documento</th></tr></thead><tbody>"
                + "".join(f"<tr><td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td></tr>"
                          for r in grid_rows)
                + "</tbody></table><div>Total de registros: "
                f"{len(grid_rows)}</div>")
    gxs = (f'<input type="hidden" name="GXState" id="GXState" value="{GXSTATE}">'
           '<input type="hidden" name="GXCmpContext" value="">' if gxstate else "")
    return f"""<!DOCTYPE html>
<html><head><!-- GeneXus generated --><title>{title}</title>
<script src="/gxres/gxgral.js"></script>
<script src="/gxres/gxmsglist.js"></script>\n<script src="/gxres/gxcfg.js"></script>
</head><body>
<form method="post" action="" id="MAINFORM">
{gxs}
<h1>{title}</h1>
<div>Bem-vindo, jsilva &middot; <a href="{objurl('WPLOGOUT')}">Sair</a></div>
<input type="text" name="GXM_gxp0_FiltroNome" id="gxp0_FiltroNome" value="">
<input type="text" name="GXM_gxp0_SortField" id="gxp0_SortField" value="Nome">
<input type="hidden" name="vUSERID" value="42">
{rows}
{body}
<p><a href="{objurl('HCLIENTE','ClienteId=1')}">Cliente 1</a> |
   <a href="{objurl('HPEDIDO','PedidoId=7')}">Pedido 7</a> |
   <a href="{objurl('WRELATORIOADM')}">Relatorio ADM</a></p>
</form></body></html>"""


LOGIN_PAGE = """<!DOCTYPE html><html><head><title>Login</title>
<script src="/gxres/gxgral.js"></script></head><body>
<form method="post" action="/LOGIN.aspx">
<input type="hidden" name="GXState" value="">
<h1>Autenticacao</h1>
<label>Usuario <input type="text" name="vUSERNAME"></label>
<label>Senha <input type="password" name="vUSERPASSWORD"></label>
<button type="submit" name="BTNENTRAR">Entrar</button>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "GX/18.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if self.server.verbose:
            print("  [lab] %s - %s" % (self.address_string(), fmt % args))

    # ------------------------------------------------------------- helpers
    def send(self, code, body, ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "GeneXus")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def redirect(self, to):
        self.send_response(302)
        self.send_header("Location", to)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def notfound(self):
        # soft-404 de proposito: devolve 200 com pagina amigavel, como muitas
        # aplicacoes GeneXus em producao. Testa a calibracao do GXHunter.
        self.send(200, "<!DOCTYPE html><html><head><title>Objeto nao encontrado"
                       "</title></head><body><h1>Pagina nao disponivel</h1>"
                       "<p>O objeto solicitado nao existe neste ambiente.</p>"
                       "</body></html>")

    @property
    def has_session(self):
        return "GXSESSION=valido" in (self.headers.get("Cookie") or "")

    def body_data(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        raw = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        return dict(urllib.parse.parse_qsl(raw)), raw

    # ----------------------------------------------------------- roteamento
    def do_GET(self):
        self.route("GET")

    def do_HEAD(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_OPTIONS(self):
        self.send(200, "", headers={"Allow": "GET, POST, HEAD, OPTIONS"})

    def do_PUT(self):
        self.send(405, "metodo nao permitido")

    def do_DELETE(self):
        # roteado de proposito: o handler REST simula Business Component sem
        # restricao por operacao, para exercitar a sonda nao destrutiva
        self.route("DELETE")

    def route(self, method):
        parts = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parts.path)
        qs = dict(urllib.parse.parse_qsl(parts.query))
        low = path.lower()

        # --- recursos do framework ---------------------------------------
        if low == "/gxres/gxgral.js":
            route = ('function GXROUTE(n){return "/servlet/%s."+n.toLowerCase();}'
                     % GEN["pkg"]) if GEN["mode"] == "java" else \
                    'function GXROUTE(n){return "/"+n+".aspx";}'
            return self.send(200, GXGRAL_JS.replace("/* __GXROUTE__ */", route),
                             "application/javascript")
        if low == "/gxres/gxmsglist.js":
            return self.send(200, "gx.msg={1:'Registro nao encontrado'};\n",
                             "application/javascript")
        if low == "/servlet/com.genexus.webpanels.gxver":
            # VULN: versao do runtime exposta
            return self.send(200, "GeneXus 18.0.9.132220 Runtime\n",
                             "text/plain")
        if low == "/gxmulticall":
            # VULN: multicall aberto
            return self.send(200, json.dumps({"gxmulticall": "ready"}),
                             "application/json")
        if low == "/gxobject":
            # VULN: servico de upload aberto
            return self.send(200, json.dumps({"service": "GXObjectUploadServices",
                                              "maxSize": 10485760}),
                             "application/json")
        if low == "/robots.txt":
            return self.send(200, ROBOTS, "text/plain")
        if low == "/sitemap.xml":
            return self.send(200, SITEMAP, "application/xml")
        if low == "/crossdomain.xml":
            return self.send(200,
                '<?xml version="1.0"?><cross-domain-policy>'
                '<allow-access-from domain="*"/></cross-domain-policy>',
                "text/xml")
        if low == "/conexao.txt":
            return self.send(200,
                "Server=sql01.interno;Database=APPPROD;User Id=gxapp;"
                "Password=SENHA-FALSA-DO-LABORATORIO;\n", "text/plain")
        if low == "/gxres/gxcfg.js":
            return self.send(200, GXCFG_JS, "application/javascript")
        if low == "/gxres/gxgral.js.map":
            return self.send(200, SOURCEMAP, "application/json")
        if low == "/web.config":
            # VULN: configuracao servida com credencial
            return self.send(200, WEB_CONFIG, "text/xml")
        if low == "/gxres/" or low == "/gxres":
            # VULN: listagem de diretorio
            return self.send(200, "<html><head><title>Index of /gxres/</title></head>"
                                  "<body><h1>Index of /gxres/</h1><ul>"
                                  "<li><a href='gxgral.js'>gxgral.js</a></li>"
                                  "<li><a href='gxmsglist.js'>gxmsglist.js</a></li>"
                                  "</ul></body></html>")

        # --- GAM ----------------------------------------------------------
        if low in ("/oauth/gam/userinfo", "/oauth/userinfo"):
            # VULN: userinfo sem token
            return self.send(200, json.dumps(GAM_USERINFO), "application/json")
        if low in ("/oauth/gam/access_token", "/oauth/access_token"):
            return self.send(400, json.dumps({"error": "invalid_request",
                                              "error_description": "client_id requerido"}),
                             "application/json")
        if low == "/oauth/gam/signin":
            return self.redirect("/LOGIN.aspx")

        # --- REST ---------------------------------------------------------
        m = re.match(r"^/rest/(\w+)(?:/(\d+))?$", path)
        if m:
            name, rid = m.group(1), m.group(2)
            key = next((k for k in REST_DATA if k.lower() == name.lower()), None)
            if not key:
                return self.send(404, json.dumps({"error": "not found"}),
                                 "application/json")
            if method in ("POST", "PUT", "PATCH"):
                # VULN: escrita aceita sem token (responde 400 de validacao)
                return self.send(400, json.dumps(
                    {"error": [{"code": "VALIDATION",
                                "message": "Campo Nome obrigatorio"}]}),
                    "application/json")
            if method == "DELETE":
                # VULN: remocao sem autorizacao. Chega na logica e so devolve
                # 404 quando o registro nao existe, que e o que a sonda espera.
                existe = rid and any(str(list(x.values())[0]) == rid for x in REST_DATA[key])
                if not existe:
                    return self.send(404, json.dumps(
                        {"error": [{"code": "NOTFOUND",
                                    "message": "Registro nao encontrado"}]}),
                        "application/json")
                return self.send(403, json.dumps(
                    {"error": [{"code": "LAB",
                                "message": "o laboratorio nao remove registro real"}]}),
                    "application/json")
            data = REST_DATA[key]
            if rid:
                row = next((r for r in data
                            if str(list(r.values())[0]) == rid), None)
                return self.send(200 if row else 404,
                                 json.dumps(row or {"error": "not found"}),
                                 "application/json")
            # VULN: listagem completa sem token
            return self.send(200, json.dumps({key: data}), "application/json")

        # --- login --------------------------------------------------------
        if low in ("/login.aspx", "/wplogin.aspx"):
            if method == "POST":
                data, _ = self.body_data()
                user = (data.get("vUSERNAME") or data.get("username") or "").strip()
                STATE["login_attempts"] += 1
                # VULN: resposta diferente por conta, e sem limite de tentativa
                if user.lower() in ("admin", "jsilva"):
                    msg = "Senha incorreta. Verifique e tente novamente."
                else:
                    msg = "Usuario nao encontrado neste repositorio."
                return self.send(200, LOGIN_PAGE.replace(
                    "<h1>Autenticacao</h1>",
                    f"<h1>Autenticacao</h1><div class='Error'>{msg}</div>"))
            return self.send(200, LOGIN_PAGE)

        if low.endswith("wplogout") or low == "/wplogout.aspx":
            return self.redirect("/LOGIN.aspx")

        # --- objetos ------------------------------------------------------
        obj = None
        gen = self.server.generator
        if gen == "dotnet":
            m = re.match(r"^/([A-Za-z_]\w*)\.aspx$", path)
            if m:
                obj = m.group(1)
        else:
            m = re.match(r"^/servlet/(?:[\w.]+\.)?(\w+)$", path)
            if m:
                obj = m.group(1)

        if obj:
            return self.serve_object(obj, method, qs)

        if low in ("/", "/default.aspx", "/index.aspx", "/home.aspx"):
            return self.send(200, page("Portal, menu principal",
                "<ul>"
                f"<li><a href='{objurl('WWCLIENTE')}'>Clientes</a></li>"
                f"<li><a href='{objurl('HPEDIDO')}'>Pedidos</a></li>"
                f"<li><a href='{objurl('WRELATORIOADM')}'>Relatorio ADM</a></li></ul>"),
                headers={"Set-Cookie": "GXSESSION=anon; Path=/"})

        return self.notfound()

    # -------------------------------------------------------------- objetos
    def serve_object(self, obj, method, qs):
        key = next((k for k in list(OPEN_OBJECTS) + list(PROTECTED_OBJECTS)
                    + list(POST_ONLY_OPEN) if k.lower() == obj.lower()), None)
        if key is None:
            return self.notfound()

        # objeto que so abre no POST
        if key in POST_ONLY_OPEN:
            if method == "POST":
                return self.send(200, page(POST_ONLY_OPEN[key],
                                           "<p>Solicitacao aprovada.</p>",
                                           grid_rows=[(1, "SOL-001", "Pendente")]))
            return self.redirect("/LOGIN.aspx")

        # objeto protegido
        if key in PROTECTED_OBJECTS and not self.has_session:
            return self.redirect("/LOGIN.aspx")

        title = OPEN_OBJECTS.get(key) or PROTECTED_OBJECTS.get(key, key)

        # --- VULN: erro detalhado em tipo invalido -----------------------
        cid = qs.get("ClienteId") or qs.get("Id") or qs.get("PedidoId")
        if cid is not None and not re.fullmatch(r"-?\d*", str(cid)):
            return self.send(500,
                "<html><body><h1>Server Error in '/' Application.</h1>"
                "<pre>System.FormatException: Input string was not in a correct format.\n"
                "   at GeneXus.Utils.GXUtil.Val(String s)\n"
                "   at GeneXus.Application.GXWebObjectBase.LoadKey(Object[] key)\n"
                "   at com.genexus.webpanels.GXWebPanel.webExecute()\n"
                "   SELECT ClienteId, Nome, CNPJ, LimiteCredito FROM CLIENTE WHERE ClienteId = '"
                + str(cid)[:40] + "'\n"
                "   ConnectionString: Data Source=sql01.interno;User Id=gxapp;Password=SENHA-FALSA-DO-LABORATORIO;\n"
                "   at C:\\inetpub\\wwwroot\\appprod\\HCLIENTE.aspx.cs:line 214</pre>"
                "</body></html>")

        # --- VULN: SQLi no campo de ordenacao ----------------------------
        sortf = qs.get("GXM_gxp0_SortField") or qs.get("SortField") or ""
        if sortf and not re.fullmatch(r"[A-Za-z_]\w*", sortf):
            if "sleep" in sortf.lower():
                time.sleep(5)
                return self.send(200, page(title, "<p>Ordenado.</p>",
                                           grid_rows=list(CLIENTES_DB.items())[:1]))
            return self.send(500,
                "<html><body><pre>System.Data.SqlClient.SqlException: "
                "Incorrect syntax near '" + sortf[:30] + "'.\n"
                "   at GeneXus.Data.GxSqlCursor.Execute()</pre></body></html>")

        # --- VULN: IDOR (sem checagem de titular) ------------------------
        if cid and str(cid).isdigit():
            rid = int(cid)
            row = CLIENTES_DB.get(rid)
            if row:
                return self.send(200, page(
                    title, f"<div id='gxp0_Nome'>{row[0]}</div>"
                           f"<div id='gxp0_CNPJ'>{row[1]}</div>"
                           f"<div id='gxp0_Limite'>{row[2]:.2f}</div>",
                    grid_rows=[(rid, row[0], row[1])]))
            return self.send(200, page(title, "<p>Registro nao encontrado.</p>"))

        # --- VULN: XSS refletido no filtro -------------------------------
        filt = qs.get("GXM_gxp0_FiltroNome") or qs.get("Filtro") or ""
        if filt:
            # reflexao SEM escape (Format = HTML)
            return self.send(200, page(
                title, f"<div class='GridTitle'>Resultados para: {filt}</div>",
                grid_rows=[(k, v[0], v[1]) for k, v in CLIENTES_DB.items()]))

        return self.send(200, page(title, "<p>Consulta de registros.</p>",
                                   grid_rows=[(k, v[0], v[1])
                                              for k, v in CLIENTES_DB.items()]))


ROBOTS = """User-agent: *
Disallow: /WRELATORIOADM.aspx
Disallow: /WPARAMSISTEMA.aspx
Disallow: /GXFlow/
Disallow: /admin/
Disallow: /backup/
Allow: /
Sitemap: http://127.0.0.1/sitemap.xml
"""

SITEMAP = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>http://127.0.0.1/HCLIENTE.aspx</loc></url>
  <url><loc>http://127.0.0.1/WWCLIENTE.aspx</loc></url>
</urlset>
"""

GXCFG_JS = """/* GeneXus gxcfg.js, configuracao do cliente */
/* comentario com /OBJETO_FALSO_DE_COMENTARIO.aspx e "password": "nao_e_segredo" */
var gx = gx || {};
gx.cfg = {
    appBase: "/",
    client_secret: "SEGREDO-FALSO-DE-LABORATORIO",
    reportServer: "http://relatorios-hml.internal:9090/gxreport",
    entidades: ["Cliente", "Usuario"]
};
gx.ajax.callAjax("WAUDITORIALOG", {});
gx.routes = { auditoria: "/WAUDITORIALOG.aspx", param: "/WPARAMSISTEMA.aspx" };
function callObj(name) { return gx.ajax.post("/servlet/" + "com.vantico.appprod" + "." + name, {}); }
"""

SOURCEMAP = """{"version":3,"file":"gxgral.js","sources":[
"webpack:///./src/objects/WAUDITORIALOG.ts",
"webpack:///./src/objects/WPARAMSISTEMA.ts",
"webpack:///./src/objects/HCLIENTE.ts",
"webpack:///./src/runtime/gxcore.ts"],"names":[],"mappings":"AAAA"}
"""

GXGRAL_JS = """/* GeneXus runtime gxgral.js */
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
/* __GXROUTE__ */
//# sourceMappingURL=gxgral.js.map
"""


def main():
    ap = argparse.ArgumentParser(description="alvo GeneXus vulneravel de laboratorio")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--generator", choices=["dotnet", "java"], default="dotnet")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.generator = a.generator
    GEN["mode"] = a.generator
    srv.verbose = a.verbose
    print(f"  [lab] alvo GeneXus simulado ({a.generator}) em "
          f"http://{a.host}:{a.port}")
    print(f"  [lab] objetos abertos: {', '.join(OPEN_OBJECTS)}")
    print(f"  [lab] objetos protegidos: {', '.join(PROTECTED_OBJECTS)}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  [lab] encerrado")


if __name__ == "__main__":
    main()

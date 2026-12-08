"""
GXHunter :: report.html
Dashboard web self-contained (um unico arquivo, sem rede, sem dependencia).

Decisao deliberada: nenhum CDN, nenhuma fonte remota, nenhuma biblioteca de
grafico. Em engajamento o relatorio roda em maquina sem internet e nao deve
disparar nenhuma requisicao externa ao ser aberto.
"""

from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict

TEMPLATE = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>__TITLE__</title>
<meta name="description" content="__SEARCH__">
<style>
/* ---------- tokens ---------- */
:root{
  --bg:#0b0f16; --bg2:#111826; --bg3:#161f31; --line:#243049; --line2:#2f3d5a;
  --fg:#e6ecf7; --fg2:#9aa8c2; --fg3:#6b7a99;
  --crit:#ff4d6a; --high:#ff9142; --med:#ffd24d; --low:#54b8ff; --info:#7b8aa8;
  --ok:#3ddc97; --accent:#6ee7ff;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
  --sans:system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.55 var(--sans);
  -webkit-font-smoothing:antialiased}
a{color:var(--accent)}
code,pre,.mono{font-family:var(--mono)}
::selection{background:#2b4a6b}

/* ---------- layout ---------- */
.wrap{max-width:1500px;margin:0 auto;padding:0 20px 80px}
header.top{border-bottom:1px solid var(--line);background:
  linear-gradient(180deg,#0d1420 0%,#0b0f16 100%);padding:22px 0 18px;margin-bottom:22px}
.top-in{max-width:1500px;margin:0 auto;padding:0 20px;display:flex;
  gap:26px;align-items:flex-start;flex-wrap:wrap}
.brand{display:flex;flex-direction:column;gap:3px;min-width:260px;flex:1}
.brand h1{margin:0;font-size:20px;letter-spacing:.2px;font-weight:650}
.brand h1 .v{color:var(--fg3);font-weight:400;font-size:13px;font-family:var(--mono)}
.brand .tag{color:var(--fg3);font-size:12px}
.target{font-family:var(--mono);font-size:13px;color:var(--accent);
  word-break:break-all;margin-top:5px}
.meta{display:flex;gap:7px;flex-wrap:wrap;margin-top:9px}
.chip{background:var(--bg3);border:1px solid var(--line);border-radius:5px;
  padding:3px 9px;font-size:11.5px;color:var(--fg2);font-family:var(--mono)}
.chip b{color:var(--fg);font-weight:600}
.chip.warn{border-color:#5a3a1a;background:#241a0f;color:#ffbe7a}
.chip.danger{border-color:#5a1f2a;background:#241015;color:#ff9fb0}
.chip.ok{border-color:#1d4a3a;background:#0f2019;color:#7fe3b8}

/* risco */
.risk{display:flex;align-items:center;gap:14px;background:var(--bg2);
  border:1px solid var(--line);border-radius:10px;padding:14px 18px}
.gauge{position:relative;width:92px;height:92px;flex:none}
.gauge svg{transform:rotate(-90deg)}
.gauge .num{position:absolute;inset:0;display:flex;flex-direction:column;
  align-items:center;justify-content:center}
.gauge .num b{font-size:25px;font-family:var(--mono);line-height:1}
.gauge .num span{font-size:9.5px;color:var(--fg3);letter-spacing:.9px}
.risk-txt{font-size:12px;color:var(--fg2);max-width:215px}
.risk-txt b{display:block;color:var(--fg);font-size:14px;margin-bottom:3px}

/* ---------- KPIs ---------- */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));
  gap:10px;margin-bottom:20px}
.kpi{background:var(--bg2);border:1px solid var(--line);border-radius:9px;
  padding:12px 13px;position:relative;overflow:hidden}
.kpi .bar{position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--line2)}
.kpi b{display:block;font-size:26px;font-family:var(--mono);line-height:1.1;
  font-weight:600}
.kpi span{display:block;font-size:10.5px;color:var(--fg3);text-transform:uppercase;
  letter-spacing:.7px;margin-top:4px}
.kpi.critical .bar{background:var(--crit)} .kpi.critical b{color:var(--crit)}
.kpi.high .bar{background:var(--high)} .kpi.high b{color:var(--high)}
.kpi.medium .bar{background:var(--med)} .kpi.medium b{color:var(--med)}
.kpi.low .bar{background:var(--low)} .kpi.low b{color:var(--low)}
.kpi.info .bar{background:var(--info)} .kpi.info b{color:var(--info)}
.kpi.neutral .bar{background:var(--accent)} .kpi.neutral b{color:var(--fg)}
.kpi.clickable{cursor:pointer;transition:border-color .12s,transform .12s}
.kpi.clickable:hover{border-color:var(--line2);transform:translateY(-1px)}

/* ---------- cards / grid ---------- */
.row{display:grid;gap:14px;margin-bottom:20px}
.row.c3{grid-template-columns:1.05fr 1fr 1fr}
.row.c2{grid-template-columns:1fr 1fr}
@media(max-width:1050px){.row.c3,.row.c2{grid-template-columns:1fr}}
.card{background:var(--bg2);border:1px solid var(--line);border-radius:10px;
  padding:15px 17px}
.card h3{margin:0 0 12px;font-size:12px;text-transform:uppercase;
  letter-spacing:.8px;color:var(--fg3);font-weight:600}
.card.full{grid-column:1/-1}

/* barras horizontais */
.hbar{display:flex;align-items:center;gap:9px;margin:7px 0;font-size:12.5px}
.hbar .lbl{width:112px;flex:none;color:var(--fg2);font-size:11.5px}
.hbar .track{flex:1;height:8px;background:#0c1220;border-radius:4px;overflow:hidden}
.hbar .fill{height:100%;border-radius:4px;min-width:2px;transition:width .5s}
.hbar .val{width:40px;text-align:right;font-family:var(--mono);font-size:11.5px;
  color:var(--fg)}

/* kv */
.kv{display:grid;grid-template-columns:auto 1fr;gap:5px 14px;font-size:12.5px}
.kv dt{color:var(--fg3)}
.kv dd{margin:0;font-family:var(--mono);word-break:break-all;font-size:12px}

/* ---------- tabs ---------- */
nav.tabs{display:flex;gap:3px;border-bottom:1px solid var(--line);
  margin-bottom:18px;overflow-x:auto;scrollbar-width:thin}
nav.tabs button{background:none;border:0;border-bottom:2px solid transparent;
  color:var(--fg3);padding:10px 15px;font:inherit;font-size:13px;cursor:pointer;
  white-space:nowrap;transition:color .12s}
nav.tabs button:hover{color:var(--fg2)}
nav.tabs button.on{color:var(--fg);border-bottom-color:var(--accent)}
nav.tabs button .n{font-family:var(--mono);font-size:11px;color:var(--fg3);
  margin-left:5px}
nav.tabs button.on .n{color:var(--accent)}
section.pane{display:none} section.pane.on{display:block}

/* ---------- filtros ---------- */
.filters{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.filters input[type=search],.filters select{background:var(--bg3);
  border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:7px 10px;
  font:inherit;font-size:12.5px}
.filters input[type=search]{min-width:250px;flex:1;max-width:420px;
  font-family:var(--mono)}
.filters input[type=search]:focus,.filters select:focus{outline:0;
  border-color:var(--accent)}
.toggle{background:var(--bg3);border:1px solid var(--line);color:var(--fg2);
  border-radius:6px;padding:6px 11px;font:inherit;font-size:12px;cursor:pointer}
.toggle.on{border-color:var(--accent);color:var(--fg);background:#13283a}
.count{color:var(--fg3);font-size:12px;font-family:var(--mono);margin-left:auto}

/* ---------- achados ---------- */
.finding{background:var(--bg2);border:1px solid var(--line);border-left-width:3px;
  border-radius:9px;margin-bottom:10px;overflow:hidden}
.finding.critical{border-left-color:var(--crit)}
.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--med)}
.finding.low{border-left-color:var(--low)}
.finding.info{border-left-color:var(--info)}
.f-head{display:flex;gap:13px;align-items:flex-start;padding:13px 16px;
  cursor:pointer;user-select:none}
.f-head:hover{background:#131c2c}
.sev{font-size:9.5px;font-weight:700;letter-spacing:.8px;padding:3px 7px;
  border-radius:4px;flex:none;margin-top:1px;text-transform:uppercase}
.sev.critical{background:var(--crit);color:#2a0008}
.sev.high{background:var(--high);color:#2b1400}
.sev.medium{background:var(--med);color:#2e2400}
.sev.low{background:var(--low);color:#00203a}
.sev.info{background:var(--info);color:#0b1119}
.f-main{flex:1;min-width:0}
.f-title{font-size:14px;font-weight:600;margin-bottom:3px}
.f-sub{font-size:11.5px;color:var(--fg3);font-family:var(--mono);
  word-break:break-all}
.f-tags{display:flex;gap:5px;flex-wrap:wrap;margin-top:7px}
.tag{font-size:10.5px;padding:2px 7px;border-radius:4px;background:var(--bg3);
  border:1px solid var(--line);color:var(--fg2);font-family:var(--mono)}
.tag.conf-confirmed{border-color:#1d4a3a;color:#7fe3b8}
.tag.conf-tentative{border-color:#5a4a1a;color:#e3cf7f}
.tag.gx{border-color:#2a4466;color:#8fc4ff}
.caret{color:var(--fg3);font-size:11px;flex:none;margin-top:3px;
  transition:transform .15s}
.finding.open .caret{transform:rotate(90deg)}
.f-body{display:none;border-top:1px solid var(--line);padding:15px 16px;
  background:#0e1521}
.finding.open .f-body{display:block}
.f-body h4{margin:15px 0 6px;font-size:11px;text-transform:uppercase;
  letter-spacing:.8px;color:var(--fg3)}
.f-body h4:first-child{margin-top:0}
.f-body p{margin:0 0 9px}
.f-body .obs{background:#0b1322;border:1px solid var(--line);border-radius:7px;
  padding:11px 13px;font-size:13px}
.f-body .rec{background:#0d1a16;border:1px solid #1d4a3a;border-radius:7px;
  padding:11px 13px;font-size:13px}
pre.code{background:#080c14;border:1px solid var(--line);border-radius:7px;
  padding:11px 13px;overflow:auto;max-height:340px;font-size:11.5px;
  line-height:1.5;margin:0 0 9px;white-space:pre-wrap;word-break:break-word}
.ev{margin-bottom:11px}
.ev .ev-h{font-family:var(--mono);font-size:11.5px;color:var(--fg2);
  margin-bottom:5px;word-break:break-all}
.ev .ev-h .m{color:var(--accent);font-weight:600}

/* ---------- tabelas ---------- */
.tbl-wrap{overflow:auto;border:1px solid var(--line);border-radius:9px;
  max-height:72vh}
table{width:100%;border-collapse:collapse;font-size:12.5px}
thead th{position:sticky;top:0;background:#141d2e;text-align:left;
  padding:9px 11px;font-size:10.5px;text-transform:uppercase;letter-spacing:.7px;
  color:var(--fg3);border-bottom:1px solid var(--line);white-space:nowrap;
  cursor:pointer;user-select:none;z-index:2}
thead th:hover{color:var(--fg2)}
thead th .ar{opacity:.45;font-size:9px}
tbody td{padding:7px 11px;border-bottom:1px solid #1b2334;vertical-align:top}
tbody tr:hover{background:#121a28}
tbody tr:last-child td{border-bottom:0}
td.mono,th.mono{font-family:var(--mono);font-size:11.5px}
td.trunc{max-width:420px;overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.badge{font-size:10px;padding:2px 7px;border-radius:4px;font-family:var(--mono);
  white-space:nowrap;font-weight:600}
.badge.open{background:#3a0f1a;color:#ff8fa3;border:1px solid #5a1f2a}
.badge.protected{background:#0f2019;color:#7fe3b8;border:1px solid #1d4a3a}
.badge.redirect{background:#1a2033;color:#9db4d9;border:1px solid #2a3a5a}
.badge.error500,.badge.other{background:#241a0f;color:#ffbe7a;border:1px solid #5a3a1a}
.badge.unknown{background:var(--bg3);color:var(--fg3);border:1px solid var(--line)}
.st{font-family:var(--mono);font-size:11.5px}
.st.s2{color:var(--ok)} .st.s3{color:var(--low)} .st.s4{color:var(--med)}
.st.s5{color:var(--crit)} .st.s0{color:var(--fg3)}
.rtag{font-size:10px;padding:1px 6px;border-radius:3px;background:#2a1520;
  color:#ff9fb0;border:1px solid #4a2030;margin-right:3px;font-family:var(--mono)}
.empty{padding:32px;text-align:center;color:var(--fg3);font-size:13px}

/* timeline */
.tl{position:relative;padding-left:22px}
.tl:before{content:"";position:absolute;left:5px;top:5px;bottom:5px;width:1px;
  background:var(--line)}
.tl-i{position:relative;margin-bottom:11px;font-size:12.5px}
.tl-i:before{content:"";position:absolute;left:-21px;top:5px;width:9px;height:9px;
  border-radius:50%;background:var(--bg);border:2px solid var(--line2)}
.tl-i.warn:before{border-color:var(--med)} .tl-i.error:before{border-color:var(--crit)}
.tl-i .t{font-family:var(--mono);font-size:10.5px;color:var(--fg3);
  margin-right:8px}
.tl-i .m{color:var(--accent);font-family:var(--mono);font-size:11px;
  margin-right:7px}

footer{border-top:1px solid var(--line);margin-top:36px;padding-top:18px;
  color:var(--fg3);font-size:11.5px;display:flex;justify-content:space-between;
  gap:14px;flex-wrap:wrap}
.btn{background:var(--bg3);border:1px solid var(--line);color:var(--fg2);
  border-radius:6px;padding:6px 12px;font:inherit;font-size:12px;cursor:pointer}
.btn:hover{border-color:var(--accent);color:var(--fg)}
@media print{
  body{background:#fff;color:#000}
  nav.tabs,.filters,.btn{display:none!important}
  section.pane{display:block!important}
  .card,.finding,.tbl-wrap{break-inside:avoid;border-color:#ccc}
  .f-body{display:block!important}
}
</style>
</head>
<body>

<header class="top">
  <div class="top-in">
    <div class="brand">
      <h1>GXHunter <span class="v">v__VERSION__</span></h1>
      <div class="tag">GeneXus Object &amp; Endpoint Hunter &middot; relatorio de varredura</div>
      <div class="target" id="target"></div>
      <div class="meta" id="meta"></div>
    </div>
    <div class="risk">
      <div class="gauge">
        <svg width="92" height="92" viewBox="0 0 92 92">
          <circle cx="46" cy="46" r="39" fill="none" stroke="#1a2436" stroke-width="9"/>
          <circle id="gring" cx="46" cy="46" r="39" fill="none" stroke="#3ddc97"
                  stroke-width="9" stroke-linecap="round"
                  stroke-dasharray="245" stroke-dashoffset="245"/>
        </svg>
        <div class="num"><b id="gnum">0</b><span>RISCO</span></div>
      </div>
      <div class="risk-txt"><b id="gverdict">-</b><span id="gdesc"></span></div>
    </div>
  </div>
</header>

<div class="wrap">
  <div class="kpis" id="kpis"></div>

  <div class="row c3">
    <div class="card">
      <h3>Distribuicao de severidade</h3>
      <div id="sevbars"></div>
    </div>
    <div class="card">
      <h3>Superficie de ataque</h3>
      <div id="surface"></div>
    </div>
    <div class="card">
      <h3>Plataforma detectada</h3>
      <dl class="kv" id="fpkv"></dl>
    </div>
  </div>

  <nav class="tabs" id="tabs"></nav>

  <section class="pane on" id="pane-findings">
    <div class="filters">
      <input type="search" id="fq" placeholder="buscar titulo, alvo, parametro, CWE...">
      <select id="fsev"><option value="">todas as severidades</option></select>
      <select id="fmod"><option value="">todos os modulos</option></select>
      <button class="toggle" id="fexp">expandir todos</button>
      <span class="count" id="fcount"></span>
    </div>
    <div id="flist"></div>
  </section>

  <section class="pane" id="pane-objects">
    <div class="filters">
      <input type="search" id="oq" placeholder="buscar objeto, URL, origem...">
      <select id="oacc"><option value="">todo acesso</option></select>
      <select id="okind"><option value="">todo tipo</option></select>
      <button class="toggle" id="oconf">so confirmados</button>
      <button class="toggle" id="orisk">so com risco no nome</button>
      <span class="count" id="ocount"></span>
    </div>
    <div class="tbl-wrap" id="otbl"></div>
  </section>

  <section class="pane" id="pane-endpoints">
    <div class="filters">
      <input type="search" id="eq" placeholder="buscar caminho, tipo, observacao...">
      <select id="ekind"><option value="">todo tipo</option></select>
      <span class="count" id="ecount"></span>
    </div>
    <div class="tbl-wrap" id="etbl"></div>
  </section>

  <section class="pane" id="pane-params">
    <div class="filters">
      <input type="search" id="pq" placeholder="buscar parametro...">
      <select id="pkind"><option value="">toda classificacao</option></select>
      <span class="count" id="pcount"></span>
    </div>
    <div class="tbl-wrap" id="ptbl"></div>
  </section>

  <section class="pane" id="pane-gxstate"><div id="gxlist"></div></section>
  <section class="pane" id="pane-forms"><div id="formlist"></div></section>

  <section class="pane" id="pane-requests">
    <div class="filters">
      <input type="search" id="rq" placeholder="buscar URL, metodo, tag...">
      <select id="rstat"><option value="">todo status</option></select>
      <select id="rtag"><option value="">toda fase</option></select>
      <span class="count" id="rcount"></span>
    </div>
    <div class="tbl-wrap" id="rtbl"></div>
  </section>

  <section class="pane" id="pane-scan">
    <div class="row c2">
      <div class="card"><h3>Execucao dos modulos</h3><div id="modtbl"></div></div>
      <div class="card"><h3>Respostas por status HTTP</h3><div id="statbars"></div></div>
      <div class="card"><h3>Calibracao (linha de base)</h3><dl class="kv" id="blkv"></dl></div>
      <div class="card"><h3>Fuzzing</h3><dl class="kv" id="wlkv"></dl></div>
      <div class="card full"><h3>Linha do tempo</h3><div class="tl" id="tl"></div></div>
      <div class="card full"><h3>Observacoes de coleta</h3><div id="notes"></div></div>
    </div>
  </section>
</div>

<footer class="wrap" style="padding-bottom:30px">
  <div>GXHunter v__VERSION__ &middot; gerado em <span id="genat"></span> &middot;
    relatorio self-contained (nenhuma requisicao externa)</div>
  <div style="display:flex;gap:8px">
    <button class="btn" id="btnprint">imprimir / PDF</button>
    <button class="btn" id="dljson">exportar JSON</button>
  </div>
</footer>

<script id="gxdata" type="application/json">__DATA__</script>
<script>
"use strict";
const D = JSON.parse(document.getElementById("gxdata").textContent);
const SEV = ["critical","high","medium","low","info"];
const SEVLBL = {critical:"Critica",high:"Alta",medium:"Media",low:"Baixa",info:"Informativa"};
const $ = (s,r)=> (r||document).querySelector(s);
const $$ = (s,r)=> Array.from((r||document).querySelectorAll(s));
const esc = s => String(s==null?"":s).replace(/[&<>"']/g, c =>
  ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtB = n => { n=+n||0; const u=["B","KiB","MiB","GiB"]; let i=0;
  while(n>=1024 && i<3){n/=1024;i++} return (i?n.toFixed(1):n.toFixed(0))+" "+u[i]; };
const stCls = s => !s ? "s0" : "s"+String(s)[0];
const dt = e => new Date(e*1000).toLocaleString("pt-BR");

/* ---------------- cabecalho ---------------- */
$("#target").textContent = D.scan.target;
$("#genat").textContent = dt(D.scan.finished || D.scan.started);

(function(){
  const s=D.scan, m=[];
  m.push(`<span class="chip ${s.active?"warn":"ok"}">modo <b>${esc(s.mode)}</b></span>`);
  m.push(`<span class="chip">${esc(dt(s.started))}</span>`);
  m.push(`<span class="chip">duracao <b>${s.elapsed_seconds}s</b></span>`);
  m.push(`<span class="chip">${D.http.requests} req <b>${D.http.rps_effective}/s</b></span>`);
  m.push(`<span class="chip">${fmtB(D.http.bytes)}</span>`);
  m.push(`<span class="chip ${s.authenticated?"ok":""}">${s.authenticated?"com sessao autenticada":"sem credenciais"}</span>`);
  if(s.deep) m.push('<span class="chip">varredura profunda</span>');
  if(s.proxy) m.push(`<span class="chip">proxy <b>${esc(s.proxy)}</b></span>`);
  if(D.http.errors) m.push(`<span class="chip warn">${D.http.errors} erros de transporte</span>`);
  $("#meta").innerHTML = m.join("");
})();

(function(){
  const sc = D.stats.risk_score, C=245, off = C - (C*sc/100);
  const col = sc>=70?"#ff4d6a": sc>=40?"#ff9142": sc>=15?"#ffd24d":"#3ddc97";
  const ring=$("#gring"); ring.setAttribute("stroke",col);
  setTimeout(()=>ring.setAttribute("stroke-dashoffset",off),60);
  $("#gnum").textContent=sc; $("#gnum").style.color=col;
  const c=D.counts;
  const verdict = c.critical? "Exposicao critica" : c.high? "Exposicao alta"
    : c.medium? "Exposicao moderada" : c.low? "Exposicao baixa" : "Nenhum achado relevante";
  $("#gverdict").textContent=verdict;
  $("#gdesc").textContent =
    `${c.critical} critica(s), ${c.high} alta(s), ${c.medium} media(s), ${c.low} baixa(s) e ${c.info} informativa(s).`;
})();

/* ---------------- KPIs ---------------- */
(function(){
  const c=D.counts, s=D.stats, k=[];
  SEV.forEach(sv => k.push({cls:sv,n:c[sv]||0,l:SEVLBL[sv],sev:sv}));
  k.push({cls:"neutral",n:s.objects_confirmed,l:"objetos confirmados",go:"objects"});
  k.push({cls:"neutral",n:s.objects_open,l:"objetos sem auth",go:"objects",acc:"open"});
  k.push({cls:"neutral",n:s.endpoints_total,l:"endpoints",go:"endpoints"});
  k.push({cls:"neutral",n:s.params_total,l:"parametros",go:"params"});
  k.push({cls:"neutral",n:s.gxstates_total,l:"GXState",go:"gxstate"});
  k.push({cls:"neutral",n:D.http.requests,l:"requisicoes",go:"requests"});
  $("#kpis").innerHTML = k.map(x=>
    `<div class="kpi ${x.cls} ${(x.sev||x.go)?"clickable":""}"
      data-sev="${x.sev||""}" data-go="${x.go||""}" data-acc="${x.acc||""}">
      <span class="bar"></span><b>${x.n}</b><span>${esc(x.l)}</span></div>`).join("");
  $$("#kpis .clickable").forEach(el=>el.addEventListener("click",()=>{
    if(el.dataset.sev){ tab("findings"); $("#fsev").value=el.dataset.sev; renderF(); }
    else { tab(el.dataset.go);
      if(el.dataset.acc){ $("#oacc").value=el.dataset.acc; renderO(); } }
  }));
})();

/* ---------------- graficos ---------------- */
function bars(el, rows, colorOf){
  const max = Math.max(1, ...rows.map(r=>r[1]));
  el.innerHTML = rows.map(r=>
    `<div class="hbar"><span class="lbl">${esc(r[0])}</span>
     <span class="track"><span class="fill" style="width:${(r[1]/max*100).toFixed(1)}%;
       background:${colorOf?colorOf(r[0],r[1]):"#54b8ff"}"></span></span>
     <span class="val">${r[1]}</span></div>`).join("");
}
bars($("#sevbars"), SEV.map(s=>[SEVLBL[s], D.counts[s]||0]),
  l => ({Critica:"#ff4d6a",Alta:"#ff9142",Media:"#ffd24d",Baixa:"#54b8ff",
         Informativa:"#7b8aa8"}[l]));
bars($("#surface"), [
  ["Objetos abertos", D.stats.objects_open],
  ["Obj. protegidos", D.stats.objects_protected],
  ["Obj. confirmados", D.stats.objects_confirmed],
  ["Endpoints", D.stats.endpoints_total],
  ["Parametros", D.stats.params_total],
  ["Formularios", D.stats.forms_total],
], l => l==="Objetos abertos" ? "#ff4d6a" : l==="Obj. protegidos" ? "#3ddc97" : "#54b8ff");

(function(){
  const fp=D.fingerprint, g={java:"Java (servlet)",dotnet:".NET (.aspx)",
    dotnetcore:".NET Core",spa:"Angular/SPA (REST)",ruby:"Ruby",
    unknown:"nao identificado"}[fp.generator]||fp.generator;
  const kv=[
    ["GeneXus", fp.is_genexus ? `sim (confianca ${fp.confidence})`
                              : `nao confirmado (${fp.confidence})`],
    ["Gerador", g],
    ["Versao", fp.version || "nao identificada"],
    ["Pacote Java", fp.java_package || "-"],
    ["GAM", fp.gam && fp.gam.detected ? "detectado" : "nao detectado"],
    ["Marcadores", (fp.markers||[]).length + " encontrados"],
  ];
  Object.entries(fp.server||{}).forEach(([k,v])=>kv.push([k,v]));
  $("#fpkv").innerHTML = kv.map(([k,v])=>
    `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
})();

/* ---------------- tabs ---------------- */
const TABS=[["findings","Achados",D.findings.length],
  ["objects","Objetos",D.stats.objects_confirmed],
  ["endpoints","Endpoints",D.endpoints.length],
  ["params","Parametros",D.params.length],
  ["gxstate","GXState",D.gxstates.length],
  ["forms","Formularios",D.forms.length],
  ["requests","Requisicoes",D.requests_log.length],
  ["scan","Execucao",null]];
$("#tabs").innerHTML = TABS.map(([id,l,n],i)=>
  `<button data-t="${id}" class="${i?"":"on"}">${esc(l)}${
    n!=null?`<span class="n">${n}</span>`:""}</button>`).join("");
function tab(id){
  $$("#tabs button").forEach(b=>b.classList.toggle("on", b.dataset.t===id));
  $$("section.pane").forEach(p=>p.classList.toggle("on", p.id==="pane-"+id));
  window.scrollTo({top:0,behavior:"smooth"});
}
$$("#tabs button").forEach(b=>b.addEventListener("click",()=>tab(b.dataset.t)));

/* ---------------- achados ---------------- */
(function(){
  const sevs=[...new Set(D.findings.map(f=>f.severity))].sort(
    (a,b)=>SEV.indexOf(a)-SEV.indexOf(b));
  $("#fsev").innerHTML='<option value="">todas as severidades</option>'+
    sevs.map(s=>`<option value="${s}">${SEVLBL[s]} (${D.counts[s]||0})</option>`).join("");
  const mods=[...new Set(D.findings.map(f=>f.module))].filter(Boolean).sort();
  $("#fmod").innerHTML='<option value="">todos os modulos</option>'+
    mods.map(m=>`<option value="${esc(m)}">${esc(m)}</option>`).join("");
})();

function evBlock(ev){
  if(ev.method){
    return `<div class="ev"><div class="ev-h"><span class="m">${esc(ev.method)}</span>
      ${esc(ev.url)} &rarr; HTTP ${esc(ev.status)} &middot; ${esc(ev.len)} bytes
      &middot; ${esc(ev.elapsed_ms)}ms${ev.location?" &middot; Location: "+esc(ev.location):""}</div>
      ${ev.req_body?`<pre class="code">${esc(ev.req_body)}</pre>`:""}
      <pre class="code">${esc(ev.body_excerpt||"(corpo vazio)")}${
        ev.body_truncated?"\n\n[... truncado ...]":""}</pre></div>`;
  }
  return `<div class="ev"><div class="ev-h">${esc(ev.tipo||"evidencia")}${
    ev.url?" &middot; "+esc(ev.url):""}</div>
    <pre class="code">${esc(ev.valor||"")}</pre></div>`;
}

function fCard(f){
  const tags=[];
  if(f.cwe) tags.push(`<span class="tag">${esc(f.cwe)}</span>`);
  if(f.owasp) tags.push(`<span class="tag">${esc(f.owasp)}</span>`);
  if(f.gx_rule) tags.push(`<span class="tag gx">GX ${esc(f.gx_rule)}</span>`);
  tags.push(`<span class="tag conf-${esc(f.confidence)}">confianca: ${esc(f.conf_label)}</span>`);
  tags.push(`<span class="tag">modulo: ${esc(f.module)}</span>`);
  if(f.param) tags.push(`<span class="tag">param: ${esc(f.param)}</span>`);
  tags.push(`<span class="tag">#${esc(f.fid)}</span>`);
  return `<div class="finding ${esc(f.severity)}" data-fid="${esc(f.fid)}">
    <div class="f-head"><span class="sev ${esc(f.severity)}">${esc(f.sev_label)}</span>
      <div class="f-main"><div class="f-title">${esc(f.title)}</div>
        <div class="f-sub">${esc(f.target)}</div>
        <div class="f-tags">${tags.join("")}</div></div>
      <span class="caret">&#9654;</span></div>
    <div class="f-body">
      ${f.summary?`<h4>Observado neste alvo</h4><div class="obs">${esc(f.summary)}</div>`:""}
      ${f.description?`<h4>Descricao da classe</h4><p>${esc(f.description)}</p>`:""}
      ${f.impact?`<h4>Impacto</h4><p>${esc(f.impact)}</p>`:""}
      ${(f.detail && Object.keys(f.detail).length)?
        `<h4>Dados tecnicos</h4><pre class="code">${
          esc(JSON.stringify(f.detail,null,2))}</pre>`:""}
      ${(f.evidence&&f.evidence.length)?
        `<h4>Evidencia (${f.evidence.length})</h4>${f.evidence.map(evBlock).join("")}`:""}
      ${f.remediation?`<h4>Recomendacao</h4><div class="rec">${esc(f.remediation)}</div>`:""}
      ${(f.references&&f.references.length)?`<h4>Referencias</h4><p>${
        f.references.map(r=>`<a href="${esc(r)}" target="_blank" rel="noreferrer noopener">${esc(r)}</a>`).join("<br>")}</p>`:""}
    </div></div>`;
}

let fExpanded=false;
function renderF(){
  const q=$("#fq").value.toLowerCase().trim(), sv=$("#fsev").value, md=$("#fmod").value;
  const rows=D.findings.filter(f=>{
    if(sv && f.severity!==sv) return false;
    if(md && f.module!==md) return false;
    if(!q) return true;
    return [f.title,f.target,f.param,f.cwe,f.owasp,f.summary,f.key,f.gx_rule]
      .some(v=>String(v||"").toLowerCase().includes(q));
  });
  $("#flist").innerHTML = rows.length? rows.map(fCard).join("")
    : '<div class="empty">Nenhum achado corresponde ao filtro.</div>';
  $("#fcount").textContent = `${rows.length} de ${D.findings.length} achados`;
  $$("#flist .f-head").forEach(h=>h.addEventListener("click",
    ()=>h.parentElement.classList.toggle("open")));
  if(fExpanded) $$("#flist .finding").forEach(c=>c.classList.add("open"));
}
["#fq","#fsev","#fmod"].forEach(s=>$(s).addEventListener("input",renderF));
$("#fexp").addEventListener("click",()=>{
  fExpanded=!fExpanded;
  $("#fexp").classList.toggle("on",fExpanded);
  $("#fexp").textContent = fExpanded?"recolher todos":"expandir todos";
  $$("#flist .finding").forEach(c=>c.classList.toggle("open",fExpanded));
});
renderF();

/* ---------------- tabela generica com ordenacao ---------------- */
function table(host, cols, rows, sortState){
  if(!rows.length){ host.innerHTML='<div class="empty">Nada a exibir.</div>'; return; }
  const th = cols.map((c,i)=>`<th data-i="${i}" class="${c.mono?"mono":""}">${esc(c.h)}
    <span class="ar">${sortState.i===i?(sortState.dir>0?"&#9650;":"&#9660;"):"&#8661;"}</span></th>`).join("");
  const body = rows.map(r=>"<tr>"+cols.map(c=>{
    const v=c.cell(r);
    return `<td class="${c.cls||""}">${v==null?"":v}</td>`;}).join("")+"</tr>").join("");
  host.innerHTML=`<table><thead><tr>${th}</tr></thead><tbody>${body}</tbody></table>`;
  $$("th",host).forEach(h=>h.addEventListener("click",()=>{
    const i=+h.dataset.i;
    sortState.dir = (sortState.i===i)? -sortState.dir : 1;
    sortState.i=i; sortState.render();
  }));
}
function sortRows(rows, cols, st){
  if(st.i==null) return rows;
  const key=cols[st.i].sort || cols[st.i].raw;
  if(!key) return rows;
  return rows.slice().sort((a,b)=>{
    const x=key(a), y=key(b);
    if(x==null) return 1; if(y==null) return -1;
    if(typeof x==="number" && typeof y==="number") return (x-y)*st.dir;
    return String(x).localeCompare(String(y),"pt-BR")*st.dir;
  });
}

/* ---------------- objetos ---------------- */
(function(){
  const accs=[...new Set(D.objects.map(o=>o.access))].filter(Boolean).sort();
  $("#oacc").innerHTML='<option value="">todo acesso</option>'+
    accs.map(a=>`<option value="${esc(a)}">${esc(a)}</option>`).join("");
  const ks=[...new Set(D.objects.map(o=>o.kind))].filter(Boolean).sort();
  $("#okind").innerHTML='<option value="">todo tipo</option>'+
    ks.map(k=>`<option value="${esc(k)}">${esc(k)}</option>`).join("");
})();
const OCOLS=[
  {h:"Objeto",cls:"mono",raw:o=>o.name,cell:o=>esc(o.name)},
  {h:"Tipo",raw:o=>o.kind,cell:o=>esc(o.kind)},
  {h:"Acesso",raw:o=>o.access,
   cell:o=>`<span class="badge ${esc(o.access)}">${esc(o.access)}</span>`},
  {h:"HTTP",raw:o=>o.status,
   cell:o=>`<span class="st ${stCls(o.status)}">${o.status==null?"-":esc(o.status)}</span>`},
  {h:"Bytes",raw:o=>o.length,cell:o=>o.length==null?"-":esc(o.length)},
  {h:"Risco",raw:o=>(o.risk_tags||[]).join(","),
   cell:o=>(o.risk_tags||[]).map(t=>`<span class="rtag">${esc(t)}</span>`).join("")||"-"},
  {h:"URL",cls:"mono trunc",raw:o=>(o.urls||[])[0],
   cell:o=>esc((o.urls||[])[0]||"-")},
  {h:"Origem",cls:"trunc",raw:o=>o.source,cell:o=>esc(o.source||"-")},
];
const oSt={i:2,dir:1,render:renderO};
function renderO(){
  const q=$("#oq").value.toLowerCase().trim(), acc=$("#oacc").value,
    kd=$("#okind").value, onlyC=$("#oconf").classList.contains("on"),
    onlyR=$("#orisk").classList.contains("on");
  let rows=D.objects.filter(o=>{
    if(onlyC && !o.confirmed) return false;
    if(onlyR && !(o.risk_tags||[]).length) return false;
    if(acc && o.access!==acc) return false;
    if(kd && o.kind!==kd) return false;
    if(!q) return true;
    return [o.name,(o.urls||[]).join(" "),o.source,o.template]
      .some(v=>String(v||"").toLowerCase().includes(q));
  });
  rows=sortRows(rows,OCOLS,oSt);
  table($("#otbl"),OCOLS,rows,oSt);
  $("#ocount").textContent=`${rows.length} de ${D.objects.length} objetos`;
}
["#oq","#oacc","#okind"].forEach(s=>$(s).addEventListener("input",renderO));
["#oconf","#orisk"].forEach(s=>$(s).addEventListener("click",()=>{
  $(s).classList.toggle("on"); renderO(); }));
$("#oconf").classList.add("on");
renderO();

/* ---------------- endpoints ---------------- */
(function(){
  const ks=[...new Set(D.endpoints.map(e=>e.kind))].filter(Boolean).sort();
  $("#ekind").innerHTML='<option value="">todo tipo</option>'+
    ks.map(k=>`<option value="${esc(k)}">${esc(k)}</option>`).join("");
})();
const ECOLS=[
  {h:"Caminho",cls:"mono",raw:e=>e.path,cell:e=>esc(e.path)},
  {h:"Tipo",raw:e=>e.kind,cell:e=>esc(e.kind||"-")},
  {h:"HTTP",raw:e=>e.status,
   cell:e=>`<span class="st ${stCls(e.status)}">${e.status==null?"-":esc(e.status)}</span>`},
  {h:"Bytes",raw:e=>e.length,cell:e=>e.length==null?"-":esc(e.length)},
  {h:"Content-Type",cls:"mono",raw:e=>e.ctype,cell:e=>esc(e.ctype||"-")},
  {h:"Acesso",raw:e=>e.access,
   cell:e=>e.access?`<span class="badge ${esc(e.access)}">${esc(e.access)}</span>`:"-"},
  {h:"Observacao",cls:"trunc",raw:e=>e.note,
   cell:e=>esc(e.note||e.location||"-")},
];
const eSt={i:1,dir:1,render:renderE};
function renderE(){
  const q=$("#eq").value.toLowerCase().trim(), kd=$("#ekind").value;
  let rows=D.endpoints.filter(e=>{
    if(kd && e.kind!==kd) return false;
    if(!q) return true;
    return [e.path,e.kind,e.note,e.ctype,e.access]
      .some(v=>String(v||"").toLowerCase().includes(q));
  });
  rows=sortRows(rows,ECOLS,eSt);
  table($("#etbl"),ECOLS,rows,eSt);
  $("#ecount").textContent=`${rows.length} de ${D.endpoints.length} endpoints`;
}
["#eq","#ekind"].forEach(s=>$(s).addEventListener("input",renderE));
renderE();

/* ---------------- parametros ---------------- */
(function(){
  const ks=[...new Set(D.params.map(p=>p.kind))].filter(Boolean).sort();
  $("#pkind").innerHTML='<option value="">toda classificacao</option>'+
    ks.map(k=>`<option value="${esc(k)}">${esc(k)}</option>`).join("");
})();
const PCOLS=[
  {h:"Parametro",cls:"mono",raw:p=>p.name,cell:p=>esc(p.name)},
  {h:"Classificacao",raw:p=>p.kind,cell:p=>esc(p.kind)},
  {h:"Significado",raw:p=>p.description,cell:p=>esc(p.description)},
  {h:"Amostra",cls:"mono trunc",raw:p=>p.value_sample,
   cell:p=>esc(p.value_sample||"-")},
  {h:"Onde",cls:"trunc",raw:p=>(p.seen_in||[]).join(" "),
   cell:p=>esc((p.seen_in||[]).join("; ")||"-")},
];
const pSt={i:1,dir:1,render:renderP};
function renderP(){
  const q=$("#pq").value.toLowerCase().trim(), kd=$("#pkind").value;
  let rows=D.params.filter(p=>{
    if(kd && p.kind!==kd) return false;
    if(!q) return true;
    return [p.name,p.kind,p.description,(p.seen_in||[]).join(" ")]
      .some(v=>String(v||"").toLowerCase().includes(q));
  });
  rows=sortRows(rows,PCOLS,pSt);
  table($("#ptbl"),PCOLS,rows,pSt);
  $("#pcount").textContent=`${rows.length} de ${D.params.length} parametros`;
}
["#pq","#pkind"].forEach(s=>$(s).addEventListener("input",renderP));
renderP();

/* ---------------- GXState ---------------- */
$("#gxlist").innerHTML = D.gxstates.length ? D.gxstates.map((g,i)=>`
  <div class="card" style="margin-bottom:14px">
    <h3>Amostra ${i+1} &middot; ${esc(g.object||g.page||"-")}</h3>
    <dl class="kv">
      <dt>Pagina</dt><dd>${esc(g.page||"-")}</dd>
      <dt>Codificacao</dt><dd>${esc(g.encoding||"-")}</dd>
      <dt>Tamanho bruto</dt><dd>${esc(g.raw_len||0)} bytes</dd>
      <dt>Chaves</dt><dd>${esc(g.key_count||0)}</dd>
      <dt>Campos de assinatura</dt><dd>${esc((g.signed_hint||[]).join(", ")||"nenhum")}</dd>
    </dl>
    ${(g.sensitive&&g.sensitive.length)?`
      <h3 style="margin-top:14px">Chaves sensiveis (${g.sensitive.length})</h3>
      <div class="tbl-wrap" style="max-height:none"><table><thead><tr>
        <th>Caminho</th><th>Motivo</th><th>Valor</th></tr></thead><tbody>
        ${g.sensitive.map(s=>`<tr><td class="mono">${esc(s.caminho)}</td>
          <td>${esc(s.motivo)}</td><td class="mono">${esc(s.valor)}</td></tr>`).join("")}
      </tbody></table></div>`:""}
    ${(g.tamper_results&&g.tamper_results.length)?`
      <h3 style="margin-top:14px">Teste de integridade</h3>
      <div class="tbl-wrap" style="max-height:none"><table><thead><tr>
        <th>Mutacao</th><th>HTTP</th><th>Bytes</th><th>Resultado</th>
      </tr></thead><tbody>${g.tamper_results.map(t=>`<tr>
        <td class="mono">${esc(t.mutacao)}</td><td class="st ${stCls(t.status)}">${esc(t.status)}</td>
        <td>${esc(t.bytes)}</td><td><span class="badge ${t.rejeitada?"protected":"open"}">${
          t.rejeitada?"rejeitada":"ACEITA"}</span></td></tr>`).join("")}
      </tbody></table></div>`:""}
    ${g.pretty?`<h3 style="margin-top:14px">Conteudo decodificado</h3>
      <pre class="code">${esc(g.pretty)}</pre>`:""}
    <h3 style="margin-top:14px">Valor bruto (inicio)</h3>
    <pre class="code">${esc(g.raw_sample||"")}</pre>
  </div>`).join("")
  : '<div class="empty">Nenhum GXState coletado. A aplicacao pode ser SPA/REST, ou usar ViewState (.NET).</div>';

/* ---------------- formularios ---------------- */
$("#formlist").innerHTML = D.forms.length ? D.forms.map((f,i)=>`
  <div class="card" style="margin-bottom:14px">
    <h3>Formulario ${i+1} &middot; ${esc(f.method)} ${esc(f.action)}</h3>
    <dl class="kv">
      <dt>Pagina</dt><dd>${esc(f.page)}</dd>
      <dt>Campos</dt><dd>${esc(f.field_count)}</dd>
      <dt>Token anti-CSRF</dt><dd>${f.has_csrf_token?"presente":
        '<span style="color:var(--med)">ausente</span>'}</dd>
      <dt>Campo de senha</dt><dd>${f.has_password?"sim":"nao"}</dd>
    </dl>
    <div class="tbl-wrap" style="max-height:none;margin-top:11px"><table><thead><tr>
      <th>Campo</th><th>Tipo</th><th>Valor</th></tr></thead><tbody>
      ${f.fields.map(x=>`<tr><td class="mono">${esc(x.name)}</td>
        <td>${esc(x.type)}</td><td class="mono trunc">${esc(x.value||"")}</td></tr>`).join("")}
    </tbody></table></div></div>`).join("")
  : '<div class="empty">Nenhum formulario coletado.</div>';

/* ---------------- requisicoes ---------------- */
(function(){
  const sts=[...new Set(D.requests_log.map(r=>r.status))].sort((a,b)=>a-b);
  $("#rstat").innerHTML='<option value="">todo status</option>'+
    sts.map(s=>`<option value="${s}">${s||"erro"}</option>`).join("");
  const tags=[...new Set(D.requests_log.map(r=>(r.tag||"").split(":")[0]))]
    .filter(Boolean).sort();
  $("#rtag").innerHTML='<option value="">toda fase</option>'+
    tags.map(t=>`<option value="${esc(t)}">${esc(t)}</option>`).join("");
})();
const RCOLS=[
  {h:"#",raw:r=>r.seq,cell:r=>esc(r.seq)},
  {h:"Metodo",cls:"mono",raw:r=>r.method,cell:r=>esc(r.method)},
  {h:"URL",cls:"mono trunc",raw:r=>r.url,cell:r=>esc(r.url)},
  {h:"HTTP",raw:r=>r.status,
   cell:r=>`<span class="st ${stCls(r.status)}">${r.status||"ERR"}</span>`},
  {h:"Bytes",raw:r=>r.len,cell:r=>esc(r.len)},
  {h:"ms",raw:r=>r.elapsed_ms,cell:r=>esc(r.elapsed_ms)},
  {h:"Fase",cls:"mono",raw:r=>r.tag,cell:r=>esc(r.tag||"-")},
];
const rSt={i:0,dir:1,render:renderR};
function renderR(){
  const q=$("#rq").value.toLowerCase().trim(), st=$("#rstat").value,
    tg=$("#rtag").value;
  let rows=D.requests_log.filter(r=>{
    if(st && String(r.status)!==st) return false;
    if(tg && !String(r.tag||"").startsWith(tg)) return false;
    if(!q) return true;
    return [r.url,r.method,r.tag,r.ctype].some(v=>
      String(v||"").toLowerCase().includes(q));
  });
  rows=sortRows(rows,RCOLS,rSt);
  const LIM=2500, shown=rows.slice(0,LIM);
  table($("#rtbl"),RCOLS,shown,rSt);
  const om = D.requests_log_omitted||0;
  $("#rcount").textContent=`${rows.length} de ${D.requests_log.length} requisicoes`+
    (rows.length>LIM?` (exibindo ${LIM})`:"")+
    (om?` · ${om} do fuzzing omitidas por amostragem`:"");
}
["#rq","#rstat","#rtag"].forEach(s=>$(s).addEventListener("input",renderR));
renderR();

/* ---------------- execucao ---------------- */
(function(){
  const mods=Object.entries(D.scan.modules||{});
  $("#modtbl").innerHTML = mods.length? `<div class="tbl-wrap" style="max-height:none">
    <table><thead><tr><th>Modulo</th><th>Status</th><th>Tempo</th>
    <th>Req</th><th>Achados</th></tr></thead><tbody>
    ${mods.map(([k,m])=>`<tr><td class="mono">${esc(k)}</td>
      <td>${m.status==="ok"?'<span class="badge protected">ok</span>':
        m.status==="erro"?'<span class="badge open">erro</span>':
        '<span class="badge unknown">pulado</span>'}
        ${m.reason?`<div style="color:var(--fg3);font-size:11px">${esc(m.reason)}</div>`:""}</td>
      <td class="mono">${esc(m.seconds)}s</td><td class="mono">${esc(m.requests)}</td>
      <td class="mono">${esc(m.findings)}</td></tr>`).join("")}
    </tbody></table></div>`:'<div class="empty">-</div>';

  const st=Object.entries(D.http.by_status||{}).sort();
  bars($("#statbars"), st.map(([k,v])=>[k,v]),
    k=>k==="ERR"?"#7b8aa8":k[0]==="2"?"#3ddc97":k[0]==="3"?"#54b8ff":
       k[0]==="4"?"#ffd24d":"#ff4d6a");

  const bl=D.baseline;
  $("#blkv").innerHTML=[
    ["Status para inexistente",(bl.statuses||[]).join(", ")||"n/d"],
    ["Tamanhos de referencia",(bl.lengths||[]).join(", ")||"n/d"],
    ["Pagina de login",bl.login_url||"nao identificada"],
    ["Calibracao concluida",bl.ready?"sim":"nao"],
  ].map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");

  const wl=D.wordlist_stats||{};
  $("#wlkv").innerHTML=Object.entries(wl).map(([k,v])=>
    `<dt>${esc(k)}</dt><dd>${esc(typeof v==="object"?JSON.stringify(v):v)}</dd>`
  ).join("") || '<dt>-</dt><dd>sem dados</dd>';

  $("#tl").innerHTML=(D.timeline||[]).map(t=>
    `<div class="tl-i ${esc(t.level||"info")}">
      <span class="t">${new Date(t.ts*1000).toLocaleTimeString("pt-BR")}</span>
      <span class="m">${esc(t.module)}</span>${esc(t.text)}</div>`).join("")
    || '<div class="empty">-</div>';

  $("#notes").innerHTML=(D.notes||[]).length? `<div class="tbl-wrap" style="max-height:none">
    <table><thead><tr><th>Tipo</th><th>Observacao</th></tr></thead><tbody>
    ${D.notes.map(n=>`<tr><td class="mono">${esc(n.kind)}</td>
      <td>${esc(n.text)}${(n.data&&Object.keys(n.data).length)?
        `<pre class="code" style="margin-top:7px;max-height:180px">${
          esc(JSON.stringify(n.data,null,2))}</pre>`:""}</td></tr>`).join("")}
    </tbody></table></div>`:'<div class="empty">Nenhuma observacao.</div>';
})();

/* ---------------- exportar JSON ----------------
   O relatorio e, antes de tudo, um arquivo local: ali <a download> funciona.
   Mas o mesmo HTML pode estar embarcado num viewer que bloqueia download; nesse
   caso o clique falharia em silencio. Entao: tenta salvar, confirma que algo
   aconteceu e, se nao, copia o JSON para a area de transferencia e avisa. */
function toast(msg, ok){
  const t=document.createElement("div");
  t.textContent=msg;
  t.style.cssText="position:fixed;bottom:22px;left:50%;transform:translateX(-50%);"+
    "background:"+(ok?"#0f2019":"#241a0f")+";border:1px solid "+(ok?"#1d4a3a":"#5a3a1a")+
    ";color:"+(ok?"#7fe3b8":"#ffbe7a")+";padding:10px 16px;border-radius:8px;"+
    "font:13px var(--sans);z-index:99;box-shadow:0 6px 24px #0008;max-width:80vw";
  document.body.appendChild(t);
  setTimeout(()=>t.remove(),4200);
}
$("#btnprint").addEventListener("click",()=>{
  try{ window.print(); }
  catch(e){ toast("Impressao bloqueada neste visualizador. Abra o index.html local.", false); }
});
$("#dljson").addEventListener("click", async ()=>{
  const text=JSON.stringify(D,null,2);
  const name="gxhunter-"+(D.scan.host||"scan").replace(/[^a-z0-9.-]/gi,"_")+".json";
  const kib=(text.length/1024)|0;

  // 1. frame sandboxed: <a download> e ignorado em silencio.
  //    Copiar e o unico caminho honesto, e o usuario precisa saber disso.
  if(window.self !== window.top){
    try{
      await navigator.clipboard.writeText(text);
      return toast("Download bloqueado neste visualizador. "+kib+" KiB de JSON "+
                   "copiados para a area de transferencia.", true);
    }catch(e){
      return toast("Este visualizador nao permite download nem copia. Use o "+
                   "findings.json gravado junto ao index.html.", false);
    }
  }

  // 2. pagina em janela propria (tipicamente file://): download normal
  try{
    const blob=new Blob([text],{type:"application/json"});
    const a=document.createElement("a");
    a.href=URL.createObjectURL(blob); a.download=name;
    a.style.display="none"; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(()=>URL.revokeObjectURL(a.href),1500);
    toast("Download iniciado: "+name+" ("+kib+" KiB)", true);
  }catch(e){
    toast("Falha ao exportar: "+e.message, false);
  }
});

/* atalhos */
document.addEventListener("keydown",e=>{
  if(e.key==="/" && !/input|select|textarea/i.test(document.activeElement.tagName)){
    e.preventDefault();
    const pane=$("section.pane.on");
    const inp=pane && $('input[type=search]',pane);
    if(inp) inp.focus();
  }
  if(e.key>="1" && e.key<="8"){
    const b=$$("#tabs button")[+e.key-1]; if(b) b.click();
  }
});
</script>
</body>
</html>
"""


def render(res: Dict[str, Any]) -> str:
    """Injeta os dados no template. Sem f-string: o template tem { } de CSS/JS."""
    host = res["scan"].get("host") or "alvo"
    title = f"GXHunter {host}"
    c = res.get("counts", {})
    st = res.get("stats", {})
    search = (
        f"Relatorio de varredura do GXHunter em {host}. "
        f"{st.get('findings_total', 0)} achados, sendo {c.get('critical', 0)} "
        f"criticos e {c.get('high', 0)} altos, em "
        f"{st.get('objects_confirmed', 0)} objetos GeneXus mapeados."
    )[:300].replace('"', "'")

    # </script> dentro do JSON quebraria o <script>; escapa de forma segura.
    data = json.dumps(res, ensure_ascii=False, default=str)
    data = (data.replace("</", "<\\/")
                .replace(" ", "\\u2028")
                .replace(" ", "\\u2029"))
    return (TEMPLATE
            .replace("__TITLE__", title)
            .replace("__VERSION__", str(res["tool"]["version"]))
            .replace("__SEARCH__", search)
            .replace("__DATA__", data))

"use strict";
/* CTI Workbench — interface */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const CONF = { alta: "alta", media: "média", baixa: "baixa" };
const TYPE_LABEL = { ator: "Ator", malware: "Malware", ferramenta: "Ferramenta", campanha: "Campanha", infraestrutura: "Infraestrutura",
  vitima: "Vítima", vulnerabilidade: "Vulnerabilidade", organizacao: "Organização", pessoa: "Pessoa", pais: "País" };
const TYPE_ORDER = Object.keys(TYPE_LABEL);
const KIND_LABEL = { grupo: "Grupo de ameaça", malware: "Malware", ataque: "Ataque / campanha", outro: "Alvo" };
const SRC_TYPES = { governo: "Governo", fornecedor_seguranca: "Fornecedor", pesquisador_independente: "Pesquisador", midia: "Mídia",
  base_conhecimento: "Base de conhecimento", repositorio_codigo: "Repositório", forum_social: "Fórum/rede social", outro: "Outro" };
const STEPS = [["attack", "Base ATT&CK"], ["database", "Banco local"], ["research", "Pesquisa web"], ["structure", "Estruturação"], ["validate", "Validação"]];
const tcolor = (t) => `var(--t-${TYPE_LABEL[t] ? t : "organizacao"})`;

let META = null, CUR = null, ES = null, POLL = null, TAB = "resumo";
const counters = { search: 0, fetch: 0 };

const ls = { get(k, d) { try { return localStorage.getItem(k) ?? d; } catch { return d; } },
             set(k, v) { try { localStorage.setItem(k, v); } catch { /* sem armazenamento */ } } };

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (r.status === 401) { location.href = "/login"; throw new Error("Sessão expirada."); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}
let toastT = null;
function toast(msg) {
  const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden");
  clearTimeout(toastT); toastT = setTimeout(() => t.classList.add("hidden"), Math.max(3500, String(msg).length * 70));
}

/* ------------------------------------------------------------ fontes e texto */
function srcMap() { const m = {}; (CUR?.sources || []).forEach((s) => (m[s.id] = s)); return m; }
function chips(ids) {
  if (!ids || !ids.length) return "";
  const m = srcMap();
  const html = ids.map((id) => {
    const s = m[id];
    return s ? `<a class="ref" href="${esc(s.url)}" target="_blank" rel="noopener noreferrer" title="${esc(s.title)}">${esc(id)}</a>` : "";
  }).join("");
  return html ? ` <span class="refs">${html}</span>` : "";
}
const linkify = (html) => html.replace(/\[((?:S\d+)(?:\s*,\s*S\d+)*)\]/g, (_, g) => chips(g.split(/\s*,\s*/)));
const txt = (s) => linkify(esc(s));
const lvl = (c) => (c ? `<span class="lvl ${esc(c)}">${/^[A-F]$/.test(c) ? esc(c) : "conf. " + esc(CONF[c] || c)}</span>` : "");
let SECN = 0;
const sec = (title, body, note = "") => `<section class="sec"><header class="sec-h"><span class="sec-n">${String(++SECN).padStart(2, "0")}</span>
  <h2>${title}</h2>${note ? `<small>${note}</small>` : ""}</header><div class="sec-b">${body}</div></section>`;
const plain = (list) => (list || []).map(esc).join(" · ");
const items = (list) => list && list.length
  ? `<ol class="find">${list.map((i) => `<li><span>${txt(i.text)}${chips(i.source_ids)} ${lvl(i.confidence)}</span></li>`).join("")}</ol>`
  : `<p class="empty">Sem evidências nas fontes.</p>`;

/* Markdown → HTML (títulos, listas, tabelas, citações, código, links) */
function renderMD(src) {
  const inline = (s) => linkify(esc(s)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:]|$)/g, "$1<i>$2</i>")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>'));
  const lines = String(src || "").replace(/\r/g, "").split("\n");
  const out = [];
  let i = 0;
  const isTableSep = (l) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l || "");
  const cells = (l) => l.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
  while (i < lines.length) {
    const l = lines[i];
    if (/^```/.test(l)) {
      const buf = []; i++;
      while (i < lines.length && !/^```/.test(lines[i])) buf.push(lines[i++]);
      i++; out.push(`<pre><code>${esc(buf.join("\n"))}</code></pre>`); continue;
    }
    const h = l.match(/^(#{1,4})\s+(.*)/);
    if (h) { out.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`); i++; continue; }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(l)) { out.push("<hr>"); i++; continue; }
    if (/^\s*\|/.test(l) && isTableSep(lines[i + 1])) {
      const head = cells(l); i += 2;
      const rows = [];
      while (i < lines.length && /^\s*\|/.test(lines[i])) rows.push(cells(lines[i++]));
      out.push(`<table><thead><tr>${head.map((c) => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`);
      continue;
    }
    if (/^\s*([-*+]|\d+[.)])\s+/.test(l)) {
      const ordered = /^\s*\d/.test(l); const buf = [];
      while (i < lines.length && /^\s*([-*+]|\d+[.)])\s+/.test(lines[i])) buf.push(lines[i++].replace(/^\s*([-*+]|\d+[.)])\s+/, ""));
      out.push(`<${ordered ? "ol" : "ul"}>${buf.map((b) => `<li>${inline(b)}</li>`).join("")}</${ordered ? "ol" : "ul"}>`); continue;
    }
    if (/^>\s?/.test(l)) {
      const buf = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) buf.push(lines[i++].replace(/^>\s?/, ""));
      out.push(`<blockquote>${inline(buf.join(" "))}</blockquote>`); continue;
    }
    if (!l.trim()) { i++; continue; }
    const buf = [];
    while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|```|>|\s*([-*+]|\d+[.)])\s+|\s*\|)/.test(lines[i])) buf.push(lines[i++]);
    if (!buf.length) buf.push(lines[i++]);
    out.push(`<p>${inline(buf.join(" "))}</p>`);
  }
  return out.join("\n");
}

/* ------------------------------------------------------------ tema */
const currentTheme = () => document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark";
function setTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  ls.set("theme", t);
  $("#theme-label").textContent = t === "light" ? "Tema escuro" : "Tema claro";
}
$("#theme-toggle").onclick = () => setTheme(currentTheme() === "light" ? "dark" : "light");
$("#theme-label").textContent = currentTheme() === "light" ? "Tema escuro" : "Tema claro";

/* ------------------------------------------------------------ menu lateral */
function setCollapsed(c) {
  document.body.classList.toggle("sb-collapsed", c);
  ls.set("sb-collapsed", c ? "1" : "0");
  $("#sb-toggle").title = c ? "Expandir menu" : "Recolher menu";
}
$("#sb-toggle").onclick = () => setCollapsed(!document.body.classList.contains("sb-collapsed"));
$$(".sb-nav button[data-view]").forEach((b) => (b.onclick = () => {
  const h = { new: "nova", kb: "base", settings: "configuracoes", account: "conta" }[b.dataset.view];
  if (location.hash.slice(1) === h) route(); else location.hash = h;
}));

const isAdmin = () => META && META.user && META.user.role === "admin";
function renderStatus() {
  const a = META.attack || {};
  $('.sb-nav button[data-view="settings"]').classList.toggle("hidden", !isAdmin());
  const u = META.user;
  $("#sb-user").innerHTML = u ? `<span class="avatar" title="${esc(u.username)}">${esc(u.username.slice(0, 1).toUpperCase())}</span>
    <span class="sb-label"><b>${esc(u.username)}</b><small>${esc(u.role_label)}</small></span>` : "";
  const conf = META.configured_providers || [];
  const provs = Object.entries(META.providers || {});
  $("#status-box").innerHTML = `
    <div class="sb-st-title">Chaves de API</div>
    <div class="provs">${conf.length ? provs.map(([k, l]) => `<span class="prov ${conf.includes(k) ? "" : "off"}" title="${conf.includes(k) ? "chave configurada" : "sem chave"}"><i></i>${esc(l.replace(" (Claude)", "").replace("Google ", ""))}</span>`).join("")
      : `<span class="warn">Nenhuma configurada${isAdmin() ? " — veja Configurações" : ""}</span>`}</div>
    <div class="sb-st-att">ATT&amp;CK ${a.loaded ? `v${esc(a.version)} · ${a.techniques} técnicas` : `<span class="warn">indisponível</span>`}${isAdmin() ? ` · <a href="#" id="upd-attack">atualizar</a>` : ""}</div>`;
  $("#logout").onclick = async () => { await fetch("/api/auth/logout", { method: "POST", headers: { "Content-Type": "application/json" } }); location.href = "/login"; };
  if ($("#upd-attack")) $("#upd-attack").onclick = async (e) => { e.preventDefault(); const r = await api("/api/attack/update", { method: "POST" }); toast(r.msg); };
}
let HIST = [];
async function loadHistory() {
  HIST = await api("/api/investigations").catch(() => []);
  drawHistory();
}
function drawHistory() {
  const f = $("#hist-filter").value.toLowerCase();
  const list = HIST.filter((i) => !f || `${i.name} ${i.query}`.toLowerCase().includes(f));
  $("#history").innerHTML = list.map((i) => `
    <li data-id="${esc(i.id)}" class="${CUR && CUR.id === i.id && location.hash.startsWith("#inv/") ? "active" : ""}" title="${esc(i.query)}">
      <b><span class="st ${esc(i.status)}"></span>${esc(i.name)}</b>
      <small>${esc((i.created_at || "").slice(0, 16))}${i.status === "done" ? ` · ${i.techniques} téc. · ${i.sources} fontes` : i.status === "error" ? " · erro" : " · em andamento"}${i.use_web ? "" : " · sem web"}</small>
    </li>`).join("") || `<li class="muted" style="cursor:default">Nenhuma investigação.</li>`;
  $$("#history li[data-id]").forEach((li) => (li.onclick = () => goInv(li.dataset.id)));
}
$("#hist-filter").oninput = drawHistory;
function goInv(id) { if (location.hash === "#inv/" + id) route(); else location.hash = "inv/" + id; }

/* ------------------------------------------------------------ roteamento */
function show(view) {
  stopGraph();
  $$(".view").forEach((v) => v.classList.add("hidden"));
  $("#v-" + view).classList.remove("hidden");
  $$(".sb-nav button[data-view]").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view !== "inv") { if (ES) { ES.close(); ES = null; } clearInterval(POLL); }
  $("#drawer").classList.add("hidden");
  drawHistory();
}
function route() {
  const h = location.hash.slice(1);
  if (h.startsWith("inv/")) openInv(h.slice(4));
  else if (h === "base") showKB();
  else if (h === "conta") showAccount();
  else if (h === "configuracoes" || (META && !META.api_key && isAdmin())) isAdmin() ? showSettings() : showNew();
  else showNew();
}
window.addEventListener("hashchange", route);

async function init() {
  setCollapsed(ls.get("sb-collapsed", "0") === "1");
  META = await api("/api/status");
  $("#etype").innerHTML = Object.entries(META.entity_types).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join("");
  $("#depth").innerHTML = Object.entries(META.depths).map(([k, v]) => `<option value="${k}" ${k === "padrao" ? "selected" : ""}>${esc(v)}</option>`).join("");
  setupModelPickers();
  renderStatus(); srcNote(); loadHistory(); route();
  setInterval(async () => { META = await api("/api/status").catch(() => META); renderStatus(); }, 30000);
}

/* ------------------------------------------------------------ lista de modelos (substitui o datalist) */
// O <datalist> do navegador filtra pelo texto já digitado e esconde os demais modelos.
// Esta lista mostra TODOS ao abrir (clique/foco/seta) e só filtra enquanto o usuário digita.
function attachCombo(inp, getList) {
  inp.removeAttribute("list");
  if (inp._combo) { inp._combo.getList = getList; return; }
  inp.setAttribute("autocomplete", "off"); inp.setAttribute("role", "combobox");
  inp.setAttribute("aria-autocomplete", "list"); inp.setAttribute("aria-expanded", "false");
  const st = inp._combo = { getList, box: null, items: [], idx: -1, all: true };
  const close = () => { if (st.box) { st.box.remove(); st.box = null; } st.idx = -1; inp.setAttribute("aria-expanded", "false"); };
  const pick = (v) => { inp.value = v; close(); st.picking = true;
    inp.dispatchEvent(new Event("input", { bubbles: true })); inp.dispatchEvent(new Event("change", { bubbles: true })); st.picking = false; };
  const render = () => {
    const list = st.getList() || [], q = inp.value.trim().toLowerCase();
    let shown = st.all || !q ? list : list.filter((m) => m.toLowerCase().includes(q));
    if (!shown.length) shown = list;
    if (!shown.length || inp.disabled) return close();
    if (!st.box) {
      st.box = document.createElement("div"); st.box.className = "combo-list"; st.box.setAttribute("role", "listbox");
      st.box.addEventListener("mousedown", (e) => { e.preventDefault(); const o = e.target.closest(".combo-opt"); if (o) pick(o.dataset.v); });
      document.body.appendChild(st.box);
    }
    st.items = shown; if (st.idx >= shown.length) st.idx = shown.length - 1;
    const cur = inp.value.trim();
    st.box.innerHTML = shown.map((m, i) => `<div class="combo-opt${i === st.idx ? " on" : ""}${m === cur ? " cur" : ""}" role="option" data-v="${esc(m)}">${esc(m)}</div>`).join("");
    const r = inp.getBoundingClientRect();
    Object.assign(st.box.style, { left: r.left + "px", top: r.bottom + 2 + "px", width: Math.max(r.width, 180) + "px" });
    inp.setAttribute("aria-expanded", "true");
    const on = st.box.querySelector(".on"); if (on) on.scrollIntoView({ block: "nearest" });
  };
  const openAll = () => { st.all = true; render(); };
  inp.addEventListener("focus", openAll);
  inp.addEventListener("click", () => { if (!st.box) openAll(); });
  inp.addEventListener("input", () => { if (st.picking) return; st.all = false; st.idx = -1; render(); });
  inp.addEventListener("blur", close);
  inp.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); if (!st.box) { openAll(); }
      const n = st.items.length; if (!n) return;
      st.idx = e.key === "ArrowDown" ? (st.idx + 1) % n : (st.idx <= 0 ? n - 1 : st.idx - 1); render();
    } else if (e.key === "Enter" && st.box && st.idx >= 0) { e.preventDefault(); pick(st.items[st.idx]); }
    else if (e.key === "Escape" && st.box) { e.preventDefault(); close(); }
  });
  window.addEventListener("scroll", (e) => { if (st.box && !st.box.contains(e.target)) close(); }, true);
  window.addEventListener("resize", close);
}

/* ------------------------------------------------------------ escolha de modelos */
function setupModelPickers() {
  const defaults = { research: [META.research_provider, META.research_model], report: [META.provider, META.model] };
  let saved = {};
  try { saved = JSON.parse(ls.get("models", "{}")) || {}; } catch { saved = {}; }
  for (const role of ["research", "report"]) {
    const sel = $(`#m-${role}-prov`), inp = $(`#m-${role}-model`);
    const fill = () => {
      const prov = sel.value;
      const h = $(`#m-${role}-hint`);
      if (!(META.configured_providers || []).includes(prov)) { h.className = "hint warn"; h.textContent = "Sem chave de API para este provedor — informe em Configurações."; }
      else if (prov === "deepseek" && inp.value.trim() && inp.value.trim() !== "deepseek-flash" && role === "research") { h.className = "hint warn"; h.textContent = "Na DeepSeek a busca na web só funciona no deepseek-flash; a pesquisa na web usará ele automaticamente."; }
      else { h.className = "hint"; h.textContent = role === "research" ? "Busca e lê as páginas (também usado para compactar dossiês)." : "Estrutura o relatório, responde às perguntas e redige relatórios."; }
    };
    sel.innerHTML = Object.entries(META.providers).map(([k, l]) => `<option value="${k}">${esc(l)}${(META.configured_providers || []).includes(k) ? "" : " (sem chave)"}</option>`).join("");
    const [p0, m0] = saved[role] && META.providers[saved[role][0]] ? saved[role] : defaults[role];
    sel.value = p0; inp.value = m0; fill();
    attachCombo(inp, () => META.model_suggestions[sel.value] || []);
    inp.addEventListener("input", fill);
    sel.onchange = () => { inp.value = sel.value === defaults[role][0] ? defaults[role][1] : (META.model_suggestions[sel.value] || [""])[0]; fill(); };
  }
}
function chosenModels() {
  const m = {};
  for (const role of ["research", "report"]) m[role] = { provider: $(`#m-${role}-prov`).value, model: $(`#m-${role}-model`).value.trim() };
  return m;
}

/* ------------------------------------------------------------ nova investigação */
function showNew() { show("new"); setTimeout(() => $("#q").focus(), 0); }
function srcNote() {
  const db = $("#use-db").checked, web = $("#use-web").checked, n = $("#src-note");
  $("#depth").disabled = !web;
  n.className = "note";
  if (db && web) n.textContent = "O banco local é consultado primeiro. A pesquisa web busca novidades e preenche o que faltar, evitando reler fontes já conhecidas.";
  else if (db) n.textContent = "Sem buscas na web: o relatório é montado com o que já está no banco e na base MITRE ATT&CK. Há apenas o custo do modelo para estruturar o relatório.";
  else if (web) n.textContent = "Ignora o banco local e faz toda a pesquisa na web.";
  else { n.className = "note warn"; n.textContent = "Nenhuma fonte selecionada: apenas a base MITRE ATT&CK será usada."; }
}
$("#use-db").onchange = srcNote; $("#use-web").onchange = srcNote;
let acT = null;
$("#q").addEventListener("input", () => {
  clearTimeout(acT);
  const q = $("#q").value.trim();
  if (q.length < 2) { $("#ac").classList.add("hidden"); $("#prior").classList.add("hidden"); return; }
  acT = setTimeout(async () => {
    const [res, prior] = await Promise.all([api("/api/attack/search?q=" + encodeURIComponent(q)).catch(() => []),
      api("/api/kb/prior?q=" + encodeURIComponent(q)).catch(() => [])]);
    if (res.length) {
      $("#ac").innerHTML = res.map((r) => `<div data-n="${esc(r.name)}" data-k="${esc(r.kind)}">${esc(r.name)} <span class="tag">${esc(r.id)}</span> <span class="muted">${esc(r.kind)}</span>
        <small>${esc(r.aliases.join(", "))}</small></div>`).join("");
      $("#ac").classList.remove("hidden");
      $$("#ac div").forEach((d) => (d.onclick = () => {
        $("#q").value = d.dataset.n;
        $("#etype").value = { grupo: "grupo", malware: "malware", ferramenta: "malware", campanha: "ataque" }[d.dataset.k] || "auto";
        $("#ac").classList.add("hidden"); $("#q").dispatchEvent(new Event("input"));
      }));
    } else $("#ac").classList.add("hidden");
    const p = $("#prior");
    if (prior.length) {
      p.innerHTML = `Já existe no banco: ${prior.map((x) => `<a data-inv="${esc(x.id)}">${esc(x.name)}</a> <span class="muted">(${esc(x.created_at.slice(0, 10))})</span>`).join(", ")}.
        ${$("#use-db").checked ? "Esse conteúdo será reaproveitado." : "Marque “Banco de dados local” para reaproveitá-lo."}`;
      p.classList.remove("hidden");
      $$("a[data-inv]", p).forEach((a) => (a.onclick = () => goInv(a.dataset.inv)));
    } else p.classList.add("hidden");
  }, 250);
});
document.addEventListener("click", (e) => {
  if (!e.target.closest(".ac-wrap")) $("#ac").classList.add("hidden");
  if (!e.target.closest(".menu-wrap")) $("#exp-menu").classList.add("hidden");
});
$("#new-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("#go").disabled = true;
  try {
    const r = await api("/api/investigations", { method: "POST", body: JSON.stringify({
      query: $("#q").value, entity_type: $("#etype").value, depth: $("#depth").value, notes: $("#notes").value,
      include_kb: $("#include-kb").checked, use_db: $("#use-db").checked, use_web: $("#use-web").checked, models: chosenModels() }) });
    const cm = chosenModels();
    ls.set("models", JSON.stringify({ research: [cm.research.provider, cm.research.model], report: [cm.report.provider, cm.report.model] }));
    $("#q").value = ""; $("#notes").value = ""; $("#prior").classList.add("hidden");
    await loadHistory(); goInv(r.id);
  } catch (err) { toast(err.message); }
  finally { $("#go").disabled = false; }
});

/* ------------------------------------------------------------ base de conhecimento */
async function showKB() {
  show("kb");
  const s = await api("/api/kb/stats").catch(() => ({}));
  $("#kb-stats").innerHTML = [["investigations", "Investigações"], ["entities", "Entidades"], ["techniques", "Técnicas"], ["iocs", "IOCs"],
    ["relations", "Vínculos"], ["sources", "Fontes"]].map(([k, l]) => `<div><b>${s[k] ?? 0}</b><span>${l}</span></div>`).join("");
  $("#kb-q").focus();
  if ($("#kb-q").value) kbSearch();
}
let kbT = null;
$("#kb-q").oninput = () => { clearTimeout(kbT); kbT = setTimeout(kbSearch, 250); };
async function kbSearch() {
  const q = $("#kb-q").value.trim();
  if (q.length < 2) { $("#kb-results").innerHTML = ""; return; }
  const r = await api("/api/kb/search?q=" + encodeURIComponent(q));
  const inv = (x) => `<a class="inv-link" data-inv="${esc(x.inv_id || x.id)}">${esc(x.inv_name || x.name)}</a>`;
  const group = (title, rows, head, row) => rows.length ? `<div class="kb-group"><h3>${title} · ${rows.length}</h3><div class="tbl-wrap"><table>
    <thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map(row).join("")}</tbody></table></div></div>` : "";
  const html = [
    group("Investigações", r.investigations, ["Nome", "Consulta", "Data"], (x) => `<tr><td>${inv(x)}</td><td>${esc(x.query)}</td><td>${esc(x.created_at)}</td></tr>`),
    group("Entidades", r.entities, ["Nome", "Tipo", "Papel", "Investigação"], (x) => `<tr><td>${esc(x.name)}</td><td>${esc(x.kind)}</td><td>${esc(x.role)}</td><td>${inv(x)}</td></tr>`),
    group("Indicadores", r.iocs, ["Tipo", "Valor", "Contexto", "Investigação"], (x) => `<tr><td>${esc(x.type)}</td><td><code>${esc(defang(x.value, x.type))}</code></td><td>${esc(x.context)}</td><td>${inv(x)}</td></tr>`),
    group("Técnicas ATT&CK", r.techniques, ["Técnica", "Tática", "Procedimento", "Investigação"], (x) => `<tr><td><code>${esc(x.technique_id)}</code> ${esc(x.name || "")}</td><td>${esc(x.tactic)}</td><td>${esc((x.procedure || "").slice(0, 220))}</td><td>${inv(x)}</td></tr>`),
    group("Vínculos", r.relations, ["Origem", "Relação", "Destino", "Investigação"], (x) => `<tr><td>${esc(x.src)}</td><td>${esc(x.relation)}</td><td>${esc(x.dst)}</td><td>${inv(x)}</td></tr>`),
    group("Fontes", r.sources, ["Título", "Domínio", "Confiab.", "Investigação"], (x) => `<tr><td><a href="${esc(x.url)}" target="_blank" rel="noopener noreferrer">${esc(x.title)}</a></td><td>${esc(x.domain)}</td><td>${lvl(x.reliability)}</td><td>${inv(x)}</td></tr>`),
  ].join("");
  $("#kb-results").innerHTML = html || `<p class="empty">Nada encontrado no banco para “${esc(q)}”.</p>`;
  $$(".inv-link", $("#kb-results")).forEach((a) => (a.onclick = () => goInv(a.dataset.inv)));
}

/* ------------------------------------------------------------ investigação */
async function openInv(id) {
  if (ES) { ES.close(); ES = null; }
  clearInterval(POLL);
  try { CUR = await api("/api/investigations/" + id); } catch (e) { toast(e.message); location.hash = "nova"; return; }
  show("inv");
  $$("#exp-menu a").forEach((a) => (a.href = `/api/investigations/${id}/export?format=${a.dataset.fmt}`));
  $("#exp-btn").onclick = (e) => { e.stopPropagation(); $("#exp-menu").classList.toggle("hidden"); };
  $("#v-delete").onclick = async () => {
    if (!confirm("Excluir esta investigação do banco de dados? Esta ação não pode ser desfeita.")) return;
    try { await api("/api/investigations/" + id, { method: "DELETE" }); CUR = null; await loadHistory(); location.hash = "nova"; } catch (e) { toast(e.message); }
  };
  counters.search = (CUR.log || []).filter((e) => e.kind === "search").length;
  counters.fetch = (CUR.log || []).filter((e) => e.kind === "fetch").length;
  if (CUR.status === "running") { TAB = "log"; startStream(id); } else if (TAB === "log" || (!CUR.report && TAB !== "dossies")) TAB = CUR.report ? "resumo" : "log";
  render();
}
function startStream(id) {
  let seen = (CUR.log || []).length;
  ES = new EventSource(`/api/investigations/${id}/events`);
  ES.onmessage = async (m) => {
    const ev = JSON.parse(m.data);
    if (ev.kind === "end") {
      ES.close(); ES = null; clearInterval(POLL);
      CUR = await api("/api/investigations/" + id);
      if (CUR.status === "done") TAB = "resumo";
      render(); loadHistory(); return;
    }
    if (ev.seq < seen) return;
    seen = ev.seq + 1;
    CUR.log.push(ev);
    if (ev.kind === "phase") CUR.phase = ev.phase;
    if (ev.kind === "search") counters.search++;
    if (ev.kind === "fetch") counters.fetch++;
    renderProgress();
    if (TAB === "log") appendLog(ev);
  };
  POLL = setInterval(async () => {
    const r = await api("/api/investigations/" + id).catch(() => null);
    if (r && CUR && CUR.id === id) { CUR.sources = r.sources; CUR.dossiers = r.dossiers; renderProgress(); if (TAB === "fontes") renderTab(); }
  }, 8000);
}
function render() {
  const rep = CUR.report || {}, ent = rep.entity || {}, am = CUR.attack_match;
  $("#v-kind").textContent = [am ? am.id : "", (KIND_LABEL[ent.type] || "investigação").toLowerCase()].filter(Boolean).join(" / ");
  $("#v-title").textContent = ent.name || CUR.query;
  const srcs = [CUR.use_db !== false ? "banco local" : "", CUR.use_web !== false ? "web" : ""].filter(Boolean).join(" + ") || "somente ATT&CK";
  $("#v-sub").innerHTML = [`Consulta “${esc(CUR.query)}”`, esc(CUR.created_at), `fontes: ${srcs}`,
    CUR.use_web !== false ? `profundidade ${esc(META.depths[CUR.depth] || CUR.depth)}` : "",
    (CUR.db_matches || []).length ? `reaproveitou ${CUR.db_matches.length} investigação(ões) do banco` : "",
    CUR.models ? `pesquisa: <span class="mono">${esc((CUR.models.research || "").split(":").pop())}</span> · relatório: <span class="mono">${esc((CUR.models.report || "").split(":").pop())}</span>` : "",
    CUR.status === "error" ? `<span class="err">Erro: ${esc(CUR.error)}</span>` : ""].filter(Boolean).join(" · ");
  $("#exp-btn").parentElement.classList.toggle("hidden", !CUR.report);
  const canRetry = CUR.status === "error" && Object.values(CUR.dossiers || {}).some((d) => d && d.trim());
  $("#v-retry").classList.toggle("hidden", !canRetry);
  $("#v-retry").onclick = async () => {
    $("#v-retry").disabled = true;
    try { await api(`/api/investigations/${CUR.id}/restructure`, { method: "POST" }); await openInv(CUR.id); loadHistory(); }
    catch (e) { toast(e.message); } finally { $("#v-retry").disabled = false; }
  };
  renderProgress(); renderTabs();
}
function renderProgress() {
  const running = CUR.status === "running";
  $("#progress").classList.toggle("hidden", !running);
  if (!running) return;
  const idx = STEPS.findIndex(([k]) => k === CUR.phase);
  const skip = { database: CUR.use_db === false, research: CUR.use_web === false };
  $("#steps").innerHTML = STEPS.map(([k, l], i) => `<li class="${skip[k] ? "skip" : i < idx ? "ok" : i === idx ? "on" : ""}">${l}</li>`).join("");
  const s = CUR.sources || [];
  $("#counters").innerHTML = `<span><b>${counters.search}</b>buscas</span><span><b>${counters.fetch}</b>páginas lidas</span>
    <span><b>${s.length}</b>fontes</span><span><b>${s.filter((x) => (x.found_via || []).includes("banco")).length}</b>do banco</span>`;
}

const TABS = [["resumo", "Resumo"], ["killchain", "Kill Chain"], ["diamond", "Diamond Model"], ["attack", "MITRE ATT&CK"],
  ["vinculos", "Matriz de vínculos"], ["iocs", "Indicadores"], ["timeline", "Linha do tempo"], ["fontes", "Fontes"],
  ["relatorio", "Relatório personalizado"], ["dossies", "Dossiês"], ["perguntar", "Perguntar"], ["log", "Log"]];
function renderTabs() {
  const rep = CUR.report || {};
  const n = { attack: (rep.attack_techniques || []).length, iocs: (rep.iocs || []).length, timeline: (rep.timeline || []).length,
    vinculos: ((rep.relationships || {}).links || []).length, relatorio: (CUR.custom_reports || []).length,
    fontes: (CUR.sources || []).filter((s) => s.used_in_report || s.cited || s.fetched).length };
  const avail = CUR.report ? TABS : TABS.filter(([k]) => ["log", "fontes", "dossies"].includes(k));
  if (!avail.find(([k]) => k === TAB)) TAB = "log";
  $("#tabs").innerHTML = avail.map(([k, l]) => `<button data-t="${k}" class="${k === TAB ? "active" : ""}">${l}${n[k] ? `<span class="n">${n[k]}</span>` : ""}</button>`).join("");
  $$("#tabs button").forEach((b) => (b.onclick = () => { TAB = b.dataset.t; renderTabs(); }));
  renderTab();
}
function renderTab() {
  stopGraph();
  const fn = { resumo: tResumo, killchain: tKill, diamond: tDiamond, attack: tAttack, vinculos: tLinks, iocs: tIocs, timeline: tTimeline,
    fontes: tFontes, relatorio: tReport, dossies: tDossies, perguntar: tAsk, log: tLog }[TAB];
  SECN = 0; $("#tab-body").innerHTML = ""; fn($("#tab-body"));
}

/* ---- resumo */
function tResumo(el) {
  const rep = CUR.report, e = rep.entity || {}, srcs = CUR.sources || [];
  const facts = [["Tipo", esc(KIND_LABEL[e.type] || e.type)], ["Origem suspeita", txt(e.suspected_origin)], ["Motivação", txt(e.motivation)],
    ["Atividade", e.first_seen || e.last_seen ? esc(`${e.first_seen || "?"} – ${e.last_seen || "?"}`) : ""],
    ["Confiança na atribuição", esc(CONF[e.attribution_confidence] || e.attribution_confidence || "")]].filter(([, v]) => v);
  const web = (rep.attack_techniques || []).filter((t) => t.origin === "pesquisa").length;
  const sw = rep.software || [], cves = rep.cves || [], rec = rep.recommendations || [];
  const g = rep.relationships || {};
  const CAT = { deteccao: "Detecção", mitigacao: "Mitigação", hunting: "Hunting", resposta: "Resposta" };
  el.innerHTML = `
    <div class="facts">${facts.map(([k, v]) => `<div><span>${k}</span><b>${v}</b></div>`).join("")}</div>
    ${(e.aliases || []).length ? `<p class="meta-line">Também conhecido como: ${plain(e.aliases)}</p>` : ""}
    ${sec("Resumo executivo", `<div class="lede">${(e.summary || "").split(/\n+/).map((p) => `<p>${txt(p)}</p>`).join("")}</div>`)}
    ${sec("Principais conclusões", items(rep.key_findings))}
    ${e.attribution_notes || (e.related_entities || []).length ? sec("Atribuição", `${e.attribution_notes ? `<p class="prose" style="max-width:90ch">${txt(e.attribution_notes)}</p>` : ""}
      ${(e.related_entities || []).length ? `<p class="meta-line">Entidades relacionadas: ${plain(e.related_entities)}</p>` : ""}`) : ""}
    ${sw.length ? sec("Malware e ferramentas", `<dl class="rows">${sw.map((s) => `<dt>${esc(s.name)}<small>${esc(s.kind)}</small></dt><dd>${txt(s.description)}${chips(s.source_ids)}</dd>`).join("")}</dl>`) : ""}
    ${cves.length ? sec("Vulnerabilidades exploradas", `<dl class="rows">${cves.map((c) => `<dt class="mono">${esc(c.id)}</dt><dd>${txt(c.description)}${chips(c.source_ids)}</dd>`).join("")}</dl>`) : ""}
    ${rec.length ? sec("Recomendações", `<dl class="rows">${rec.map((r) => `<dt>${esc(CAT[r.category] || r.category)}${(r.related_techniques || []).length ? `<small class="mono">${esc(r.related_techniques.join(" "))}</small>` : ""}</dt><dd>${txt(r.text)}${chips(r.source_ids)}</dd>`).join("")}</dl>`) : ""}
    ${(rep.conflicts || []).length ? sec("Divergências entre fontes", items(rep.conflicts)) : ""}
    ${sec("Lacunas de inteligência", (rep.intelligence_gaps || []).length ? `<ol class="find">${rep.intelligence_gaps.map((x) => `<li><span>${esc(x)}</span></li>`).join("")}</ol>` : `<p class="empty">Nenhuma registrada.</p>`)}
    ${sec("Cobertura", `<div class="meta-line">
      <span><b>${srcs.filter((s) => s.used_in_report).length}</b> fontes no relatório de ${srcs.length} consultadas</span>
      <span><b>${srcs.filter((s) => (s.found_via || []).includes("banco")).length}</b> vindas do banco</span>
      <span><b>${web}</b> técnicas da pesquisa · <b>${(rep.attack_techniques || []).length - web}</b> da base ATT&amp;CK</span>
      <span><b>${(rep.kill_chain || []).filter((p) => p.findings.length).length}/7</b> fases da Kill Chain</span>
      <span><b>${(g.nodes || []).length}</b> envolvidos · <b>${(g.links || []).length}</b> vínculos</span>
      <span><b>${(rep.iocs || []).length}</b> IOCs</span><span>API: ${fmtUsage(CUR.usage)}</span></div>`)}`;
}
function fmtUsage(u) {
  if (!u || !u.input_tokens) return "—";
  const k = (n) => (n >= 1000 ? Math.round(n / 1000) + "k" : n || 0);
  return `${k(u.input_tokens)} entrada · ${k(u.output_tokens)} saída · ${u.web_search_requests || 0} buscas`;
}

/* ---- kill chain */
function tKill(el) {
  const meta = Object.fromEntries((META.kill_chain || []).map((p) => [p.id, p]));
  const techs = (tactics) => [...new Map((CUR.report.attack_techniques || []).filter((t) => tactics.includes(t.tactic) && t.valid !== false).map((t) => [t.technique_id, t])).values()];
  el.innerHTML = `<div class="kc">${(CUR.report.kill_chain || []).map((p, i) => {
    const m = meta[p.phase] || { label: p.phase, desc: "", tactics: [] };
    const u = techs(m.tactics);
    return `<div class="kc-row ${p.findings.length ? "has" : ""}"><div class="no">${String(i + 1).padStart(2, "0")}</div>
      <div class="lbl"><b>${esc(m.label.replace(/^\d+\.\s*/, ""))}</b><small>${esc(m.desc)}</small>
        <small class="mono" style="margin-top:6px">${m.tactics.map(esc).join(" · ")}</small></div>
      <div class="body">${p.findings.length ? items(p.findings) : `<p class="empty">${u.length ? "Sem descrição nas fontes; técnicas associadas a esta fase:" : "Sem evidências nas fontes para esta fase."}</p>`}
        ${u.length ? `<div class="kc-techs">${u.map((t) => `<span class="tag ${t.origin === "pesquisa" ? "" : "kb"}" data-tid="${esc(t.technique_id)}" data-tac="${esc(t.tactic)}" title="${esc(t.name)}">${esc(t.technique_id)}</span>`).join("")}</div>` : ""}
      </div></div>`;
  }).join("")}</div>`;
  $$(".kc-techs .tag", el).forEach((s) => (s.onclick = () => showTech(s.dataset.tid, s.dataset.tac)));
}

/* ---- diamond */
function tDiamond(el) {
  const d = CUR.report.diamond || {}, meta = d.meta || {};
  const v = (id, label, color) => { const x = d[id] || {};
    return `<div class="v ${id}" style="--vc:${color}"><h3>${label}</h3>${x.summary ? `<p class="prose">${txt(x.summary)}</p>` : ""}${(x.items || []).length || !x.summary ? items(x.items) : ""}</div>`; };
  el.innerHTML = `<div class="dia">
    ${v("adversary", "Adversário", "var(--t-ator)")}
    ${v("infrastructure", "Infraestrutura", "var(--t-infraestrutura)")}
    <svg class="dshape" viewBox="0 0 260 260" aria-hidden="true">
      <polygon points="130,14 246,130 130,246 14,130" style="stroke:var(--dia-line)"/>
      <line x1="130" y1="14" x2="130" y2="246" style="stroke:var(--dia-axis)" stroke-dasharray="3 4"/>
      <line x1="14" y1="130" x2="246" y2="130" style="stroke:var(--dia-axis)" stroke-dasharray="3 4"/>
      <circle cx="130" cy="14" r="6" fill="var(--t-ator)" stroke="none"/><circle cx="14" cy="130" r="6" fill="var(--t-infraestrutura)" stroke="none"/>
      <circle cx="246" cy="130" r="6" fill="var(--t-malware)" stroke="none"/><circle cx="130" cy="246" r="6" fill="var(--t-vitima)" stroke="none"/>
      <text x="136" y="78" style="fill:var(--muted)" stroke="none" font-size="10">sociopolítico</text>
      <text x="166" y="124" style="fill:var(--muted)" stroke="none" font-size="10">tecnológico</text>
    </svg>
    ${v("capability", "Capacidade", "var(--t-malware)")}
    ${v("victim", "Vítima", "var(--t-vitima)")}
  </div>
  <div style="margin-top:22px">
  ${sec("Eixo sociopolítico", `<p class="prose" style="max-width:90ch">${txt(d.socio_political || "—")}</p>`, "Relação entre adversário e vítima: intenção e motivação.")}
  ${sec("Eixo tecnológico", `<p class="prose" style="max-width:90ch">${txt(d.technology || "—")}</p>`, "Relação entre capacidade e infraestrutura.")}
  ${sec("Meta-atributos", `<dl class="rows">${[["timestamp", "Período"], ["phase", "Fase"], ["result", "Resultado"], ["direction", "Direção"], ["methodology", "Metodologia"], ["resources", "Recursos"]]
    .map(([k, l]) => `<dt>${l}</dt><dd>${txt(meta[k] || "—")}</dd>`).join("")}</dl>`)}</div>`;
}

/* ---- attack */
let MX_WEB_ONLY = false;
function tAttack(el) {
  const techs = CUR.report.attack_techniques || [];
  const tactics = CUR.report.attack_tactics || META.tactics;
  const shown = techs.filter((t) => !MX_WEB_ONLY || t.origin === "pesquisa");
  const invalid = shown.filter((t) => t.valid === false);
  const cols = tactics.map((tac) => ({ tac, items: shown.filter((t) => t.tactic === tac.shortname && t.valid !== false) })).filter((c) => c.items.length);
  el.innerHTML = `<div class="toolbar">
      <span class="legend"><i style="background:var(--mx-web-bg);border-color:var(--mx-web-border)"></i>Observada na pesquisa</span>
      <span class="legend"><i style="background:var(--mx-kb-bg);border-color:var(--mx-kb-border)"></i>Somente base MITRE ATT&amp;CK</span>
      <label class="check"><input type="checkbox" id="mx-web" ${MX_WEB_ONLY ? "checked" : ""}> Somente observadas na pesquisa</label>
    </div>
    <div class="matrix">${cols.map((c) => `<div class="mx-col"><h4>${esc(c.tac.name)}<small>${esc(c.tac.id)} · ${c.items.length}</small></h4>
      ${c.items.map((t) => `<div class="mx-cell ${t.origin === "pesquisa" ? "web" : "kb"}" data-tid="${esc(t.technique_id)}" data-tac="${esc(t.tactic)}"><code>${esc(t.technique_id)}</code>${esc(t.name || "")}</div>`).join("")}</div>`).join("") || `<p class="empty">Nenhuma técnica.</p>`}</div>
    ${invalid.length ? `<div class="panel"><h3 class="err">IDs não encontrados na base ATT&amp;CK (${invalid.length})</h3><ul class="items">${invalid.map((t) => `<li><code>${esc(t.technique_id)}</code> ${txt(t.procedure)}${chips(t.source_ids)}</li>`).join("")}</ul></div>` : ""}
    <h2 style="margin-top:14px">Procedimentos</h2>
    <div class="tbl-wrap"><table><thead><tr><th>Tática</th><th>Técnica</th><th>Procedimento</th><th>Conf.</th><th>Fontes</th></tr></thead><tbody>
      ${shown.filter((t) => t.valid !== false).map((t) => `<tr class="${t.origin === "pesquisa" ? "" : "dim"}"><td>${esc(t.tactic)}</td>
        <td><a href="${esc(t.url || "#")}" target="_blank" rel="noopener noreferrer"><code>${esc(t.technique_id)}</code></a> ${esc(t.name || "")}${t.tactic_note ? `<br><small class="muted">${esc(t.tactic_note)}</small>` : ""}</td>
        <td>${txt(t.procedure)}</td><td>${lvl(t.confidence)}</td><td>${chips(t.source_ids)}</td></tr>`).join("")}</tbody></table></div>`;
  $("#mx-web").onchange = (e) => { MX_WEB_ONLY = e.target.checked; renderTab(); };
  $$(".mx-cell", el).forEach((c) => (c.onclick = () => showTech(c.dataset.tid, c.dataset.tac)));
}
function showTech(tid, tac) {
  const all = (CUR.report.attack_techniques || []).filter((t) => t.technique_id === tid);
  const t = all.find((x) => x.tactic === tac) || all[0];
  if (!t) return;
  drawer(`<div class="eyebrow">Técnica MITRE ATT&amp;CK</div><h2><code>${esc(t.technique_id)}</code> ${esc(t.name || "")}</h2>
    <p>${all.map((x) => `<span class="tag">${esc(x.tactic)}</span>`).join("")} ${lvl(t.confidence)} · <span class="muted">${t.origin === "pesquisa" ? "observada na pesquisa" : "base ATT&CK"}</span></p>
    <h3>Procedimento</h3><p class="prose">${txt(t.procedure)}</p>${srcList(t.source_ids)}
    ${t.url ? `<p><a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">Abrir no MITRE ATT&amp;CK</a></p>` : ""}`);
}
function srcList(ids) {
  const m = srcMap();
  return `<h3>Fontes</h3><ul class="items">${(ids || []).map((id) => m[id] ? `<li><span class="mono">${esc(id)}</span> <a href="${esc(m[id].url)}" target="_blank" rel="noopener noreferrer">${esc(m[id].title)}</a></li>` : "").join("") || "<li class='muted'>—</li>"}</ul>`;
}
function drawer(html) { $("#drawer-body").innerHTML = html; $("#drawer").classList.remove("hidden"); }
$("#drawer-close").onclick = () => $("#drawer").classList.add("hidden");

/* ---- matriz de vínculos */
let LM_MODE = "matriz";
function tLinks(el) {
  const g = CUR.report.relationships || { nodes: [], links: [] };
  if (!(g.links || []).length) { el.innerHTML = `<p class="empty">Nenhum vínculo identificado nesta investigação.</p>`; return; }
  const deg = {};
  g.links.forEach((l) => { deg[l.source] = (deg[l.source] || 0) + 1; deg[l.target] = (deg[l.target] || 0) + 1; });
  const nodes = [...g.nodes].sort((a, b) => (TYPE_ORDER.indexOf(a.type) - TYPE_ORDER.indexOf(b.type)) || (deg[b.id] || 0) - (deg[a.id] || 0) || a.name.localeCompare(b.name));
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const types = [...new Set(nodes.map((n) => n.type))];
  el.innerHTML = `<div class="toolbar">
      <div class="seg">${[["matriz", "Matriz"], ["grafo", "Grafo"], ["lista", "Lista"]].map(([k, l]) => `<button data-m="${k}" class="${LM_MODE === k ? "on" : ""}">${l}</button>`).join("")}</div>
      <span>${nodes.length} envolvidos · ${g.links.length} relações</span>
      <span class="types-legend">${types.map((t) => `<span><i class="dot-type" style="background:${tcolor(t)}"></i>${esc(TYPE_LABEL[t] || t)}</span>`).join("")}</span>
    </div><div id="lm-body"></div>`;
  $$(".seg button", el).forEach((b) => (b.onclick = () => { LM_MODE = b.dataset.m; tLinks(el); }));
  const body = $("#lm-body", el);
  const nm = (id) => byId[id]?.name || id;
  const openPair = (a, b) => {
    const rel = g.links.filter((l) => (l.source === a && l.target === b) || (l.source === b && l.target === a));
    drawer(`<div class="eyebrow">Vínculo</div><h2>${esc(nm(a))} ↔ ${esc(nm(b))}</h2>
      ${rel.map((l) => `<div class="panel"><b>${esc(nm(l.source))}</b> <span class="muted">${esc(l.relation)}</span> <b>${esc(nm(l.target))}</b>
        <div class="small muted" style="margin:4px 0">${l.origin === "attack_kb" ? "fonte: base MITRE ATT&CK" : l.origin === "derivado" ? "derivado do relatório" : "pesquisa"} ${lvl(l.confidence)}</div>${srcList(l.source_ids)}</div>`).join("")}`);
  };
  const openNode = (id) => {
    const n = byId[id];
    const rel = g.links.filter((l) => l.source === id || l.target === id);
    drawer(`<div class="eyebrow">${esc(TYPE_LABEL[n.type] || n.type)}</div><h2>${esc(n.name)}</h2>${n.description ? `<p class="prose">${txt(n.description)}</p>` : ""}
      <h3>Relações (${rel.length})</h3><ul class="items">${rel.map((l) => `<li>${esc(nm(l.source))} <span class="muted">${esc(l.relation)}</span> ${esc(nm(l.target))}${chips(l.source_ids)}</li>`).join("")}</ul>`);
  };

  if (LM_MODE === "matriz") {
    const cell = {};
    g.links.forEach((l) => { (cell[l.source + "|" + l.target] ||= []).push(l.relation); });
    body.innerHTML = `<p class="small muted" style="margin:0 0 8px">Leia da linha para a coluna: “linha <i>relação</i> coluna”. Clique numa célula para ver as fontes.</p>
      <div class="lm-wrap"><table class="lm"><thead><tr><th class="corner">origem ↓ · destino →</th>
      ${nodes.map((n, j) => `<th data-c="${j}" title="${esc(n.name)}"><div><i class="dot-type" style="background:${tcolor(n.type)}"></i>${esc(n.name)}</div></th>`).join("")}</tr></thead>
      <tbody>${nodes.map((a, i) => `<tr><th data-r="${i}" class="node-h" data-id="${esc(a.id)}"><i class="dot-type" style="background:${tcolor(a.type)}"></i>${esc(a.name)}</th>
        ${nodes.map((b, j) => { const r = cell[a.id + "|" + b.id];
          return a.id === b.id ? `<td class="self"></td>` : r ? `<td class="has" data-a="${esc(a.id)}" data-b="${esc(b.id)}" data-r="${i}" data-c="${j}" title="${esc(a.name + " " + r.join(", ") + " " + b.name)}">${esc(r.join(", "))}</td>` : `<td data-r="${i}" data-c="${j}"></td>`;
        }).join("")}</tr>`).join("")}</tbody></table></div>`;
    const tbl = $("table.lm", body);
    tbl.addEventListener("mouseover", (e) => {
      const td = e.target.closest("td"); $$(".hl", tbl).forEach((x) => x.classList.remove("hl"));
      if (!td || td.dataset.r === undefined) return;
      $$(`[data-r="${td.dataset.r}"],[data-c="${td.dataset.c}"]`, tbl).forEach((x) => x.classList.add("hl"));
    });
    $$("td.has", tbl).forEach((td) => (td.onclick = () => openPair(td.dataset.a, td.dataset.b)));
    $$("th.node-h", tbl).forEach((th) => { th.style.cursor = "pointer"; th.onclick = () => openNode(th.dataset.id); });
  } else if (LM_MODE === "grafo") {
    mountGraph(body, g, byId, deg, openNode, openPair);
  } else {
    body.innerHTML = `<div class="tbl-wrap"><table><thead><tr><th>Origem</th><th>Relação</th><th>Destino</th><th>Conf.</th><th>Base</th><th>Fontes</th></tr></thead><tbody>
      ${g.links.map((l) => `<tr><td><i class="dot-type" style="background:${tcolor(byId[l.source]?.type)}"></i>${esc(nm(l.source))}</td><td>${esc(l.relation)}</td>
        <td><i class="dot-type" style="background:${tcolor(byId[l.target]?.type)}"></i>${esc(nm(l.target))}</td><td>${lvl(l.confidence)}</td>
        <td class="muted">${l.origin === "attack_kb" ? "ATT&amp;CK" : l.origin === "derivado" ? "derivado" : "pesquisa"}</td><td>${chips(l.source_ids)}</td></tr>`).join("")}</tbody></table></div>`;
  }
}


/* ---- grafo interativo (simulação de forças, arrastar, zoom, painel de ajustes) */
const GDEF = { labels: true, edgeLabels: "hover", arrows: true, textFade: 0.7, nodeSize: 1, linkWidth: 1,
  center: 0.5, repel: 1.6, linkForce: 1, linkDist: 150, types: {}, origins: { pesquisa: true, attack_kb: true, derivado: true },
  panel: true };
let GCFG = (() => { try { return { ...GDEF, ...JSON.parse(ls.get("graph-cfg", "{}")) }; } catch { return { ...GDEF }; } })();
const saveG = () => { const { search, ...rest } = GCFG; ls.set("graph-cfg", JSON.stringify(rest)); };
let GRAF = null;
function stopGraph() { if (GRAF) { cancelAnimationFrame(GRAF.raf); window.removeEventListener("keydown", GRAF.onKey); GRAF = null; } }
const ORIG_LABEL = { pesquisa: "Pesquisa", attack_kb: "Base ATT&CK", derivado: "Derivado do relatório" };
const SVGNS = "http://www.w3.org/2000/svg";
const svgEl = (tag, attrs = {}) => { const e = document.createElementNS(SVGNS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };

function mountGraph(body, g, byId, deg, openNode, openPair) {
  stopGraph();
  GCFG.search = "";
  const types = [...new Set(g.nodes.map((n) => n.type))];
  const origins = [...new Set(g.links.map((l) => l.origin || "pesquisa"))];
  const cnt = (arr, key) => arr.reduce((m, x) => ((m[x[key] || "pesquisa"] = (m[x[key] || "pesquisa"] || 0) + 1), m), {});
  const tCount = cnt(g.nodes, "type"), oCount = cnt(g.links, "origin");
  const sl = (key, label, min, max, step) => `<label class="gs"><span>${label}<b id="gv-${key}">${GCFG[key]}</b></span>
    <input type="range" data-k="${key}" min="${min}" max="${max}" step="${step}" value="${GCFG[key]}"></label>`;
  body.innerHTML = `<div class="gwrap">
    <div class="graph" id="graph"><svg id="gsvg"><defs><marker id="garrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,1 L9,5 L0,9" fill="none" style="stroke:var(--graph-arrow)" stroke-width="1.4"/></marker></defs>
      <g id="gview"><g id="glinks"></g><g id="gelabels"></g><g id="gnodes"></g></g></svg>
      <div class="gtools">
        <button class="btn" id="g-fit" title="Enquadrar o grafo na tela">Enquadrar</button>
        <button class="btn" id="g-relayout" title="Soltar os nós fixados e reorganizar">Reorganizar</button>
        <button class="btn" id="g-panel" title="Painel de ajustes">Ajustes</button>
      </div>
      <div class="ghelp">Arraste os nós para posicioná-los (ficam fixos; clique duplo solta) · roda do mouse: zoom · arraste o fundo: mover · clique: destacar · clique de novo: detalhes</div>
    </div>
    <aside class="gpanel ${GCFG.panel ? "" : "hidden"}" id="gpanel">
      <details open><summary>Filtros</summary>
        <input id="g-search" placeholder="Buscar nó…">
        <div class="gsub">Tipos</div>
        ${types.map((t) => `<label class="check"><input type="checkbox" data-type="${esc(t)}" ${GCFG.types[t] === false ? "" : "checked"}><i class="dot-type" style="background:${tcolor(t)}"></i>${esc(TYPE_LABEL[t] || t)} <span class="muted">${tCount[t]}</span></label>`).join("")}
        <div class="gsub">Origem do vínculo</div>
        ${origins.map((o) => `<label class="check"><input type="checkbox" data-origin="${esc(o)}" ${GCFG.origins[o] === false ? "" : "checked"}>${esc(ORIG_LABEL[o] || o)} <span class="muted">${oCount[o]}</span></label>`).join("")}
      </details>
      <details open><summary>Exibição</summary>
        <label class="check"><input type="checkbox" id="g-labels" ${GCFG.labels ? "checked" : ""}> Nomes dos nós</label>
        <label class="check"><input type="checkbox" id="g-arrows" ${GCFG.arrows ? "checked" : ""}> Setas de direção</label>
        <label class="gs"><span>Nomes das relações</span><select id="g-elabels">
          ${[["never", "Nunca"], ["hover", "Ao passar o mouse / destacar"], ["always", "Sempre"]].map(([v, l]) => `<option value="${v}" ${GCFG.edgeLabels === v ? "selected" : ""}>${l}</option>`).join("")}</select></label>
        ${sl("textFade", "Zoom mínimo para nomes", 0, 2, 0.05)}
        ${sl("nodeSize", "Tamanho dos nós", 0.4, 2.5, 0.05)}
        ${sl("linkWidth", "Espessura das linhas", 0.3, 3, 0.1)}
      </details>
      <details><summary>Forças</summary>
        ${sl("center", "Força central", 0, 2, 0.05)}
        ${sl("repel", "Repulsão", 0.1, 4, 0.05)}
        ${sl("linkForce", "Força dos vínculos", 0.1, 3, 0.05)}
        ${sl("linkDist", "Distância dos vínculos", 30, 300, 5)}
      </details>
      <button class="btn" id="g-reset" style="margin-top:8px;width:100%">Restaurar padrões</button>
    </aside></div>`;

  const svg = $("#gsvg", body), view = $("#gview", body), wrap = $("#graph", body);
  const W = () => wrap.clientWidth, H = () => wrap.clientHeight;
  const S = { k: 1, tx: 0, ty: 0, alpha: 1, focus: null, hover: null, raf: 0, onKey: null };
  GRAF = S;
  // posições iniciais em círculo (por tipo), preservadas entre filtros
  const nodes = g.nodes.map((n, i) => { const a = (2 * Math.PI * i) / g.nodes.length;
    return { ...n, x: Math.cos(a) * 220 + (Math.random() - 0.5) * 20, y: Math.sin(a) * 160 + (Math.random() - 0.5) * 20, vx: 0, vy: 0, pinned: false }; });
  const N = Object.fromEntries(nodes.map((n) => [n.id, n]));
  let vNodes = [], vLinks = [], els = {};
  const radius = (n) => (5 + Math.sqrt(deg[n.id] || 1) * 2.4) * GCFG.nodeSize;

  function applyFilters() {
    vLinks = g.links.filter((l) => GCFG.origins[l.origin || "pesquisa"] !== false && N[l.source] && N[l.target]
      && GCFG.types[N[l.source].type] !== false && GCFG.types[N[l.target].type] !== false);
    const used = new Set(vLinks.flatMap((l) => [l.source, l.target]));
    vNodes = nodes.filter((n) => GCFG.types[n.type] !== false && (used.has(n.id) || !g.links.some((l) => l.source === n.id || l.target === n.id)));
    build();
    S.alpha = Math.max(S.alpha, 0.5);
  }
  function build() {
    const gl = $("#glinks", body), ge = $("#gelabels", body), gn = $("#gnodes", body);
    gl.innerHTML = ""; ge.innerHTML = ""; gn.innerHTML = ""; els = { links: [], elabels: [], nodes: {} };
    vLinks.forEach((l) => {
      els.links.push(gl.appendChild(svgEl("line", { "data-a": l.source, "data-b": l.target })));
      const t = ge.appendChild(svgEl("text", { class: "lbl-edge", "text-anchor": "middle" })); t.textContent = l.relation; els.elabels.push(t);
    });
    vNodes.forEach((n) => {
      const grp = gn.appendChild(svgEl("g", { class: "node", "data-id": n.id }));
      grp.appendChild(svgEl("circle", { fill: tcolor(n.type) }));
      const t = grp.appendChild(svgEl("text", { class: "nlabel" })); t.textContent = n.name;
      els.nodes[n.id] = grp;
    });
    style();
  }
  const neighbors = (id) => new Set(vLinks.flatMap((l) => (l.source === id ? [l.target] : l.target === id ? [l.source] : [])).concat([id]));
  function style() {
    const act = S.hover || S.focus;
    const nb = act ? neighbors(act) : null;
    const q = (GCFG.search || "").toLowerCase();
    wrap.classList.toggle("focus", !!act || !!q);
    vNodes.forEach((n) => {
      const el = els.nodes[n.id]; if (!el) return;
      const on = (nb && nb.has(n.id)) || (q && n.name.toLowerCase().includes(q));
      el.classList.toggle("on", !!on);
      el.classList.toggle("pinned", n.pinned);
      const r = radius(n);
      el.firstChild.setAttribute("r", r);
      el.lastChild.setAttribute("x", r + 4); el.lastChild.setAttribute("y", 4);
      el.lastChild.style.fontSize = (11.5 / Math.sqrt(S.k)).toFixed(2) + "px";
      const showName = GCFG.labels && (S.k >= GCFG.textFade || on);
      el.lastChild.style.opacity = showName ? 1 : 0;
    });
    vLinks.forEach((l, i) => {
      const on = !!act && (l.source === act || l.target === act);
      els.links[i].classList.toggle("on", on);
      els.links[i].style.strokeWidth = (on ? 1.6 : 1) * GCFG.linkWidth / Math.max(S.k, 0.35);
      if (GCFG.arrows) els.links[i].setAttribute("marker-end", "url(#garrow)"); else els.links[i].removeAttribute("marker-end");
      const showE = GCFG.edgeLabels === "always" || (GCFG.edgeLabels === "hover" && on);
      els.elabels[i].style.opacity = showE ? 1 : 0;
      els.elabels[i].classList.toggle("on", on);
      els.elabels[i].style.fontSize = (10 / Math.sqrt(S.k)).toFixed(2) + "px";
    });
  }
  function draw() {
    view.setAttribute("transform", `translate(${S.tx},${S.ty}) scale(${S.k})`);
    vLinks.forEach((l, i) => {
      const a = N[l.source], b = N[l.target];
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
      const ra = radius(a), rb = radius(b) + (GCFG.arrows ? 3 : 0);
      const ln = els.links[i];
      ln.setAttribute("x1", a.x + (dx / d) * ra); ln.setAttribute("y1", a.y + (dy / d) * ra);
      ln.setAttribute("x2", b.x - (dx / d) * rb); ln.setAttribute("y2", b.y - (dy / d) * rb);
      const t = els.elabels[i]; t.setAttribute("x", (a.x + b.x) / 2); t.setAttribute("y", (a.y + b.y) / 2 - 4);
    });
    vNodes.forEach((n) => { const el = els.nodes[n.id]; if (el) el.setAttribute("transform", `translate(${n.x},${n.y})`); });
  }
  function step() {
    const A = S.alpha;
    {
      const rep = 900 * GCFG.repel;
      for (let i = 0; i < vNodes.length; i++) for (let j = i + 1; j < vNodes.length; j++) {
        const a = vNodes[i], b = vNodes[j]; let dx = a.x - b.x, dy = a.y - b.y; let d2 = dx * dx + dy * dy;
        if (d2 < 1) { dx = Math.random() - 0.5; dy = Math.random() - 0.5; d2 = 1; }
        const d = Math.sqrt(d2);
        let f = (rep / d2) * A;
        const minD = radius(a) + radius(b) + 14;  // colisão: mantém uma folga entre os nós
        if (d < minD) f += (minD - d) * 0.5;
        a.vx += (dx / d) * f; a.vy += (dy / d) * f; b.vx -= (dx / d) * f; b.vy -= (dy / d) * f;
      }
      vLinks.forEach((l) => {
        const a = N[l.source], b = N[l.target]; const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
        const f = ((d - GCFG.linkDist) / d) * 0.06 * GCFG.linkForce * A;
        a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      });
      vNodes.forEach((n) => {
        n.vx -= n.x * 0.004 * GCFG.center * A; n.vy -= n.y * 0.004 * GCFG.center * A;
        if (n.pinned) { n.vx = n.vy = 0; return; }
        n.vx *= 0.62; n.vy *= 0.62;
        n.x += Math.max(-40, Math.min(40, n.vx)); n.y += Math.max(-40, Math.min(40, n.vy));
      });
      S.alpha *= 0.985;
    }
  }
  function tick() {
    if (S.alpha > 0.004) { step(); draw(); }
    S.raf = requestAnimationFrame(tick);
  }
  function fit() {
    if (!vNodes.length) return;
    const xs = vNodes.map((n) => n.x), ys = vNodes.map((n) => n.y);
    const x0 = Math.min(...xs) - 60, x1 = Math.max(...xs) + 160, y0 = Math.min(...ys) - 40, y1 = Math.max(...ys) + 40;
    const avail = W() - (GCFG.panel && W() > 900 ? 285 : 0);  // não centraliza atrás do painel de ajustes
    S.k = Math.max(0.2, Math.min(1.1, Math.min(avail / (x1 - x0), (H() - 40) / (y1 - y0))));
    S.tx = avail / 2 - ((x0 + x1) / 2) * S.k; S.ty = H() / 2 - ((y0 + y1) / 2) * S.k;
    style(); draw();
  }
  const toWorld = (cx, cy) => { const r = svg.getBoundingClientRect(); return [(cx - r.left - S.tx) / S.k, (cy - r.top - S.ty) / S.k]; };

  // arrastar nós, mover o fundo, zoom
  let drag = null;
  svg.addEventListener("pointerdown", (e) => {
    const nd = e.target.closest("g.node");
    svg.setPointerCapture(e.pointerId);
    if (nd) { const n = N[nd.dataset.id]; drag = { kind: "node", n, sx: e.clientX, sy: e.clientY, moved: false, wasPinned: n.pinned }; }
    else drag = { kind: "pan", sx: e.clientX, sy: e.clientY, tx: S.tx, ty: S.ty, moved: false };
  });
  svg.addEventListener("pointermove", (e) => {
    if (!drag) {
      const nd = e.target.closest("g.node"); const id = nd ? nd.dataset.id : null;
      if (id !== S.hover) { S.hover = id; style(); }
      return;
    }
    if (Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) > 3) drag.moved = true;
    if (drag.kind === "node" && drag.moved) {
      const [x, y] = toWorld(e.clientX, e.clientY);
      drag.n.x = x; drag.n.y = y; drag.n.pinned = true; drag.n.vx = drag.n.vy = 0;
      S.alpha = Math.max(S.alpha, 0.25); draw();
    } else if (drag.kind === "pan") { S.tx = drag.tx + e.clientX - drag.sx; S.ty = drag.ty + e.clientY - drag.sy; draw(); }
  });
  svg.addEventListener("pointerup", () => {
    if (!drag) return;
    if (!drag.moved) {
      if (drag.kind === "node") { const id = drag.n.id; if (S.focus === id) openNode(id); else S.focus = id; }
      else S.focus = null;
    }
    drag = null; style();
  });
  svg.addEventListener("pointerleave", () => { if (!drag && S.hover) { S.hover = null; style(); } });
  svg.addEventListener("dblclick", (e) => {
    const nd = e.target.closest("g.node"); if (!nd) return;
    N[nd.dataset.id].pinned = false; S.alpha = Math.max(S.alpha, 0.3); style();
  });
  svg.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = svg.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const k2 = Math.max(0.15, Math.min(4, S.k * Math.exp(-e.deltaY * 0.0015)));
    S.tx = mx - ((mx - S.tx) * k2) / S.k; S.ty = my - ((my - S.ty) * k2) / S.k; S.k = k2;
    style(); draw();
  }, { passive: false });
  S.onKey = (e) => { if (e.key === "Escape") { S.focus = null; GCFG.search = ""; const si = $("#g-search", body); if (si) si.value = ""; style(); } };
  window.addEventListener("keydown", S.onKey);

  // painel
  $("#g-panel", body).onclick = () => { GCFG.panel = !GCFG.panel; $("#gpanel", body).classList.toggle("hidden", !GCFG.panel); saveG(); fit(); };
  $("#g-fit", body).onclick = fit;
  $("#g-relayout", body).onclick = () => {
    nodes.forEach((n) => { n.pinned = false; n.x += (Math.random() - 0.5) * 80; n.y += (Math.random() - 0.5) * 80; });
    S.alpha = 1; for (let i = 0; i < 200 && S.alpha > 0.02; i++) step(); style(); fit();
  };
  $("#g-search", body).oninput = (e) => { GCFG.search = e.target.value.trim(); style(); };
  $$("input[data-type]", body).forEach((c) => (c.onchange = () => { GCFG.types[c.dataset.type] = c.checked; saveG(); applyFilters(); draw(); }));
  $$("input[data-origin]", body).forEach((c) => (c.onchange = () => { GCFG.origins[c.dataset.origin] = c.checked; saveG(); applyFilters(); draw(); }));
  $("#g-labels", body).onchange = (e) => { GCFG.labels = e.target.checked; saveG(); style(); };
  $("#g-arrows", body).onchange = (e) => { GCFG.arrows = e.target.checked; saveG(); style(); draw(); };
  $("#g-elabels", body).onchange = (e) => { GCFG.edgeLabels = e.target.value; saveG(); style(); };
  $$("input[type=range]", body).forEach((r) => (r.oninput = () => {
    GCFG[r.dataset.k] = parseFloat(r.value); $("#gv-" + r.dataset.k, body).textContent = r.value; saveG();
    if (["center", "repel", "linkForce", "linkDist"].includes(r.dataset.k)) S.alpha = Math.max(S.alpha, 0.6);
    style(); draw();
  }));
  $("#g-reset", body).onclick = () => { GCFG = { ...GDEF, types: {}, origins: { ...GDEF.origins } }; saveG(); mountGraph(body, g, byId, deg, openNode, openPair); };

  applyFilters();
  // acomoda a simulação antes de exibir, para o grafo já abrir organizado
  S.alpha = 1;
  for (let i = 0; i < 260 && S.alpha > 0.02; i++) step();
  fit();
  S.raf = requestAnimationFrame(tick);
}

/* ---- indicadores, linha do tempo, fontes, dossiês */
const defang = (v, k) => (["dominio", "ip", "url", "email"].includes(k) ? String(v).replace(/http/gi, "hxxp").replace(/\./g, "[.]").replace(/@/g, "[@]") : v);
function tIocs(el) {
  const iocs = CUR.report.iocs || [];
  const types = [...new Set(iocs.map((i) => i.type))];
  el.innerHTML = `<div class="toolbar"><input id="ioc-f" placeholder="Filtrar…"><select id="ioc-t"><option value="">Todos os tipos</option>${types.map((t) => `<option>${esc(t)}</option>`).join("")}</select>
    <span>Exibidos com defang; o CSV exportado traz os valores originais.</span></div>
    <div class="tbl-wrap"><table><thead><tr><th>Tipo</th><th>Valor</th><th>Contexto</th><th>Fontes</th></tr></thead><tbody id="ioc-rows"></tbody></table></div>`;
  const draw = () => {
    const f = $("#ioc-f").value.toLowerCase(), ty = $("#ioc-t").value;
    $("#ioc-rows").innerHTML = iocs.filter((i) => (!ty || i.type === ty) && (!f || (i.value + " " + (i.context || "")).toLowerCase().includes(f)))
      .map((i) => `<tr><td class="muted">${esc(i.type)}</td><td><code>${esc(defang(i.value, i.type))}</code></td><td>${txt(i.context)}</td><td>${chips(i.source_ids)}</td></tr>`).join("")
      || `<tr><td colspan="4" class="empty">Nenhum indicador nas fontes.</td></tr>`;
  };
  $("#ioc-f").oninput = draw; $("#ioc-t").onchange = draw; draw();
}
function tTimeline(el) {
  const tl = [...(CUR.report.timeline || [])].sort((a, b) => String(a.date).localeCompare(String(b.date)));
  el.innerHTML = tl.length ? `<dl class="rows" style="max-width:120ch">${tl.map((t) => `<dt class="mono">${esc(t.date)}</dt><dd>${txt(t.event)}${chips(t.source_ids)}</dd>`).join("")}</dl>`
    : `<p class="empty">Sem eventos datados.</p>`;
}
let SRC_ALL = false;
function tFontes(el) {
  const all = CUR.sources || [];
  const list = (SRC_ALL ? [...all] : all.filter((s) => s.used_in_report || s.cited || s.fetched || (s.found_via || []).some((v) => v === "attack_kb" || v === "banco")))
    .sort((a, b) => (b.used_in_report || 0) - (a.used_in_report || 0) || (b.cited || 0) - (a.cited || 0));
  el.innerHTML = `<div class="toolbar"><input id="src-f" placeholder="Filtrar por título ou domínio…">
    <label class="check"><input type="checkbox" id="src-all" ${SRC_ALL ? "checked" : ""}> Incluir todos os resultados de busca (${all.length})</label></div>
    <div class="tbl-wrap"><table><thead><tr><th>ID</th><th>Fonte</th><th>Tipo</th><th>Confiab.</th><th>Data</th><th>Origem</th><th>Uso</th></tr></thead><tbody id="src-rows"></tbody></table></div>`;
  const origin = (s) => [(s.found_via || []).includes("banco") ? "banco" : "", s.fetched ? "lida" : (s.found_via || []).includes("search") ? "busca" : "",
    (s.found_via || []).includes("attack_kb") ? "ATT&CK" : ""].filter(Boolean).join(" · ");
  const draw = () => {
    const f = $("#src-f").value.toLowerCase();
    $("#src-rows").innerHTML = list.filter((s) => !f || `${s.title} ${s.domain}`.toLowerCase().includes(f)).map((s) => `<tr>
      <td class="mono">${esc(s.id)}</td><td><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.title)}</a><br><small class="muted">${esc(s.publisher || s.domain)}${s.notes ? " · " + esc(s.notes) : ""}</small></td>
      <td>${esc(SRC_TYPES[s.type] || "")}</td><td>${s.reliability ? `<span class="lvl ${esc(s.reliability)}">${esc(s.reliability)}</span>` : ""}</td>
      <td class="small">${esc(s.published || s.page_age || "")}</td><td class="small muted">${esc(origin(s))}</td><td>${s.used_in_report || ""}</td></tr>`).join("")
      || `<tr><td colspan="7" class="empty">Nenhuma fonte ainda.</td></tr>`;
  };
  $("#src-f").oninput = draw; $("#src-all").onchange = (e) => { SRC_ALL = e.target.checked; renderTab(); }; draw();
}
function tDossies(el) {
  const ds = CUR.dossiers || {};
  const keys = Object.keys(ds);
  el.innerHTML = keys.length ? keys.map((k) => sec(esc(META.angles[k] || k), `<div class="md" style="max-width:100ch">${renderMD(ds[k])}</div>`, k === "banco" ? "Conhecimento reaproveitado de investigações anteriores." : "Pesquisa web desta investigação.")).join("")
    : `<p class="empty">Os dossiês aparecem quando a pesquisa termina.</p>`;
}

/* ---- relatório personalizado */
const PRESETS = {
  executivo: { label: "Executivo", audience: "executivo", detail: "resumido", sections: ["resumo", "conclusoes", "perfil", "vinculos", "recomendacoes", "lacunas"], attack_scope: "pesquisa" },
  tecnico: { label: "Técnico completo", audience: "tecnico", detail: "detalhado", sections: null, attack_scope: "todas" },
  soc: { label: "SOC / detecção", audience: "soc", detail: "padrao", sections: ["resumo", "attack", "killchain", "iocs", "cves", "recomendacoes", "fontes"], attack_scope: "pesquisa" },
  iocs: { label: "Somente IOCs", audience: "tecnico", detail: "padrao", sections: ["iocs", "fontes"], attack_scope: "todas" },
};
let SEL_REPORT = null;
function tReport(el) {
  const o = META.report_options;
  const reps = CUR.custom_reports || [];
  if (!SEL_REPORT || !reps.find((r) => r.id === SEL_REPORT)) SEL_REPORT = reps[0]?.id || null;
  const sel = (id, obj, val) => `<select id="${id}">${Object.entries(obj).map(([k, v]) => `<option value="${esc(k)}" ${k === val ? "selected" : ""}>${esc(v)}</option>`).join("")}</select>`;
  el.innerHTML = `<div class="rp"><div>
    <form class="panel" id="rp-form">
      <h2>Montar relatório</h2>
      <div class="opt-group"><label>Modelos prontos</label><div class="presets">${Object.entries(PRESETS).map(([k, p]) => `<button type="button" class="btn" data-p="${k}">${p.label}</button>`).join("")}</div></div>
      <div class="opt-group"><label for="rp-title">Título</label><input id="rp-title" placeholder="Relatório CTI — ${esc(CUR.report.entity?.name || CUR.query)}"></div>
      <div class="opt-group grid2x"><label for="rp-aud">Público</label>${sel("rp-aud", o.audiences, "tecnico")}</div>
      <div class="opt-group"><label for="rp-det">Nível de detalhe</label>${sel("rp-det", o.details, "padrao")}</div>
      <div class="opt-group"><label for="rp-lang">Idioma</label>${sel("rp-lang", o.languages, "pt-BR")}</div>
      <div class="opt-group"><label for="rp-tlp">Classificação (TLP)</label>${sel("rp-tlp", Object.fromEntries(o.tlp.map((t) => [t, t || "Sem classificação"])), "")}</div>
      <div class="opt-group"><label>Seções</label><div class="sec-grid">${o.sections.map(([k, l]) => `<label class="check"><input type="checkbox" name="sec" value="${k}" ${k !== "perguntas" ? "checked" : ""}> ${esc(l)}</label>`).join("")}</div>
        <div class="sec-tools"><a data-all="1">marcar todas</a><a data-all="0">desmarcar todas</a></div></div>
      <div class="opt-group"><label for="rp-scope">Técnicas ATT&amp;CK</label>${sel("rp-scope", { todas: "Todas (pesquisa + base ATT&CK)", pesquisa: "Somente observadas na pesquisa" }, "todas")}</div>
      <div class="opt-group"><label class="check"><input type="checkbox" id="rp-defang" checked> IOCs com defang (hxxp, [.])</label></div>
      <div class="opt-group"><label for="rp-author">Autor / assinatura <span class="muted">(opcional)</span></label><input id="rp-author"></div>
      <div class="opt-group"><label for="rp-instr">O que você quer no relatório <span class="muted">(texto livre, opcional)</span></label>
        <textarea id="rp-instr" rows="4" placeholder="ex.: Uma página para a diretoria sobre o risco para bancos brasileiros, com 5 recomendações priorizadas e sem IOCs."></textarea></div>
      <div class="opt-group"><label>Montagem</label><div class="checks">
        <label><input type="radio" name="rp-mode" value="modelo" checked> Automática: monta as seções escolhidas na hora, sem custo</label>
        <label><input type="radio" name="rp-mode" value="ia"> Redigida pela IA: segue público, idioma e texto livre (consome tokens)</label></div>
        <div class="note" id="rp-note" style="margin:8px 0 0"></div></div>
      <button type="submit" class="btn primary" id="rp-go">Gerar relatório</button>
    </form>
    <div class="panel"><h2>Relatórios gerados</h2>${reps.length ? `<ul class="rp-list">${reps.map((r) => `<li data-id="${esc(r.id)}" class="${r.id === SEL_REPORT ? "active" : ""}"><span>${esc(r.title)}<br><small class="muted">${esc(r.created_at)} · ${r.mode === "ia" ? "IA" : "automático"}</small></span></li>`).join("")}</ul>` : `<p class="empty">Nenhum ainda.</p>`}</div>
  </div><div id="rp-view"></div></div>`;

  const f = $("#rp-form");
  const setMode = () => {
    const needIA = $("#rp-instr").value.trim() || $("#rp-aud").value !== "tecnico" || $("#rp-lang").value !== "pt-BR";
    if (needIA) $$('input[name="rp-mode"]', f).forEach((r) => (r.checked = r.value === "ia"));
    const ia = $('input[name="rp-mode"]:checked', f).value === "ia";
    $("#rp-note").textContent = ia
      ? "A IA redige o texto a partir dos dados desta investigação, sem nova pesquisa, e mantém as referências [S#]."
      : "Montagem direta dos dados: público, idioma e texto livre não são aplicados.";
  };
  ["rp-instr", "rp-aud", "rp-lang"].forEach((id) => $("#" + id).addEventListener("input", setMode));
  $$('input[name="rp-mode"]', f).forEach((r) => (r.onchange = () => {
    const ia = $('input[name="rp-mode"]:checked', f).value === "ia";
    $("#rp-note").textContent = ia ? "A IA redige o texto a partir dos dados desta investigação, sem nova pesquisa, e mantém as referências [S#]."
      : "Montagem direta dos dados: público, idioma e texto livre não são aplicados.";
  }));
  setMode();
  $$(".sec-tools a", f).forEach((a) => (a.onclick = () => $$('input[name="sec"]', f).forEach((c) => (c.checked = a.dataset.all === "1"))));
  $$(".presets button", f).forEach((b) => (b.onclick = () => {
    const p = PRESETS[b.dataset.p];
    $("#rp-aud").value = p.audience; $("#rp-det").value = p.detail; $("#rp-scope").value = p.attack_scope;
    $$('input[name="sec"]', f).forEach((c) => (c.checked = p.sections ? p.sections.includes(c.value) : c.value !== "perguntas"));
    setMode();
  }));
  f.onsubmit = async (e) => {
    e.preventDefault();
    const sections = $$('input[name="sec"]:checked', f).map((c) => c.value);
    if (!sections.length && !$("#rp-instr").value.trim()) { toast("Escolha ao menos uma seção ou descreva o relatório."); return; }
    const mode = $('input[name="rp-mode"]:checked', f).value;
    $("#rp-go").disabled = true; $("#rp-go").textContent = mode === "ia" ? "Redigindo…" : "Gerando…";
    try {
      const r = await api(`/api/investigations/${CUR.id}/reports`, { method: "POST", body: JSON.stringify({ mode, instructions: $("#rp-instr").value,
        options: { title: $("#rp-title").value, author: $("#rp-author").value, audience: $("#rp-aud").value, detail: $("#rp-det").value,
          language: $("#rp-lang").value, tlp: $("#rp-tlp").value, sections, attack_scope: $("#rp-scope").value, defang: $("#rp-defang").checked } }) });
      CUR.custom_reports = [r, ...(CUR.custom_reports || [])]; SEL_REPORT = r.id; renderTabs();
    } catch (err) { toast(err.message); $("#rp-go").disabled = false; $("#rp-go").textContent = "Gerar relatório"; }
  };
  $$(".rp-list li").forEach((li) => (li.onclick = () => { SEL_REPORT = li.dataset.id; tReport(el); }));
  const r = reps.find((x) => x.id === SEL_REPORT);
  $("#rp-view").innerHTML = r ? `<div class="doc-bar">
      <button class="btn" id="rd-copy">Copiar Markdown</button><button class="btn" id="rd-md">Baixar .md</button>
      <button class="btn" id="rd-html">Baixar .html</button><button class="btn" id="rd-print">Imprimir / PDF</button>
      <button class="btn danger" id="rd-del">Excluir</button></div>
    <article class="doc md">${renderMD(r.content)}</article>` : `<div class="panel"><p class="empty">Escolha as opções ao lado ou descreva o que precisa e clique em “Gerar relatório”.</p></div>`;
  if (!r) return;
  const fname = (r.title || "relatorio").replace(/[^\w\-]+/g, "_").slice(0, 60);
  const dl = (content, type, ext) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([content], { type })); a.download = `${fname}.${ext}`; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); };
  $("#rd-copy").onclick = async () => { try { await navigator.clipboard.writeText(r.content); toast("Markdown copiado."); } catch { toast("Não foi possível copiar."); } };
  $("#rd-md").onclick = () => dl(r.content, "text/markdown;charset=utf-8", "md");
  $("#rd-html").onclick = () => dl(reportHTML(r), "text/html;charset=utf-8", "html");
  $("#rd-print").onclick = () => window.print();
  $("#rd-del").onclick = async () => {
    if (!confirm("Excluir este relatório?")) return;
    await api("/api/reports/" + r.id, { method: "DELETE" });
    CUR.custom_reports = CUR.custom_reports.filter((x) => x.id !== r.id); SEL_REPORT = null; renderTabs();
  };
}
function reportHTML(r) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>${esc(r.title)}</title><style>
body{font:14px/1.6 -apple-system,"Segoe UI",Roboto,Arial,sans-serif;max-width:860px;margin:40px auto;padding:0 24px;color:#1c1d1f}
h1{font-size:24px;margin-bottom:6px}h2{font-size:17px;border-bottom:1px solid #d9dbde;padding-bottom:4px;margin-top:28px}h3{font-size:14.5px}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0 16px}th,td{border:1px solid #d5d7da;padding:5px 7px;text-align:left;vertical-align:top}
th{background:#f2f3f4}code{font-family:Consolas,monospace;font-size:12px}a{color:#2d5677}.ref{font-family:Consolas,monospace;font-size:11px;text-decoration:none}
blockquote{border-left:3px solid #ccc;margin:0;padding:2px 12px;color:#555}@media print{body{margin:0;max-width:none}}
</style></head><body>${renderMD(r.content)}</body></html>`;
}

/* ---- perguntas e log */
function tAsk(el) {
  const qa = CUR.qa || [];
  const [defProv, defModel] = (CUR.models && CUR.models.report && CUR.models.report.includes(":")) ? CUR.models.report.split(":") : [META.provider, META.model];
  let saved = null;
  try { saved = JSON.parse(ls.get("ask-model:" + CUR.id, "null")); } catch { saved = null; }
  const [p0, m0] = saved && META.providers[saved[0]] ? saved : [defProv, defModel];
  const label = (m) => (m || "").replace(":", " · ");
  el.innerHTML = `<div class="panel"><h2>Perguntar ao agente</h2>
      <div class="qa-form"><textarea id="qa-q" rows="3" placeholder="ex.: Quais técnicas de persistência foram usadas em 2026? Há regras Sigma públicas?"></textarea>
        <div class="qa-side">
          <div class="pm"><select id="qa-prov" aria-label="Provedor">${Object.entries(META.providers).map(([k, l]) => `<option value="${k}" ${k === p0 ? "selected" : ""}>${esc(l)}${(META.configured_providers || []).includes(k) ? "" : " (sem chave)"}</option>`).join("")}</select>
            <input id="qa-model" value="${esc(m0)}" aria-label="Modelo"></div>
          <div class="hint" id="qa-hint"></div>
          <div class="qa-actions"><label class="check small"><input type="checkbox" id="qa-web" checked> buscar na web</label>
            <button class="btn primary" id="qa-go">Perguntar</button></div>
        </div></div></div>
    ${qa.slice().reverse().map((x) => sec(esc(x.question), `<div class="md" style="max-width:100ch">${renderMD(x.answer)}</div>`,
      `${esc(x.ts)}${x.web ? " · com busca web" : ""}${x.model ? ` · <span class="mono">${esc(label(x.model))}</span>` : ""}`)).join("")}`;
  const fill = () => {
    const p = $("#qa-prov").value;
    const h = $("#qa-hint");
    if (!(META.configured_providers || []).includes(p)) { h.className = "hint warn"; h.textContent = "Sem chave de API para este provedor."; }
    else if (p === "deepseek" && $("#qa-web").checked && $("#qa-model").value.trim() !== "deepseek-flash") { h.className = "hint warn"; h.textContent = "Com busca na web, a DeepSeek usa o deepseek-flash para esta pergunta."; }
    else { h.className = "hint"; h.textContent = p === defProv && $("#qa-model").value === defModel ? "Modelo do relatório desta investigação." : `Padrão desta investigação: ${defModel}`; }
  };
  $("#qa-prov").onchange = () => { const p = $("#qa-prov").value; $("#qa-model").value = p === defProv ? defModel : (META.model_suggestions[p] || [""])[0]; fill(); };
  $("#qa-model").oninput = fill;
  $("#qa-web").addEventListener("change", fill);
  attachCombo($("#qa-model"), () => META.model_suggestions[$("#qa-prov").value] || []);
  fill();
  $("#qa-go").onclick = async () => {
    const q = $("#qa-q").value.trim(); if (!q) return;
    const model = { provider: $("#qa-prov").value, model: $("#qa-model").value.trim() };
    $("#qa-go").disabled = true; $("#qa-go").textContent = "Pesquisando…";
    try {
      const r = await api(`/api/investigations/${CUR.id}/ask`, { method: "POST", body: JSON.stringify({ question: q, web: $("#qa-web").checked, model }) });
      ls.set("ask-model:" + CUR.id, JSON.stringify([model.provider, model.model]));
      CUR.qa = [...(CUR.qa || []), r.entry]; CUR.sources = r.sources; renderTab();
    } catch (e) { toast(e.message); $("#qa-go").disabled = false; $("#qa-go").textContent = "Perguntar"; }
  };
}
const KLBL = { search: "busca", fetch: "leitura", warn: "aviso", error: "erro", phase: "fase", done: "fim", angle_start: "frente", angle_done: "frente", info: "info" };
function logLine(ev) {
  return `<div class="k-${esc(ev.kind)}"><span class="muted">${esc(ev.ts)}</span> <span class="k">${KLBL[ev.kind] || ev.kind}</span> ${ev.angle ? `<span class="ang">[${esc((META.angles || {})[ev.angle] || ev.angle)}]</span> ` : ""}${esc(ev.msg)}</div>`;
}
function tLog(el) { el.innerHTML = `<div class="log" id="log">${(CUR.log || []).map(logLine).join("")}</div>`; const l = $("#log"); l.scrollTop = l.scrollHeight; }
function appendLog(ev) {
  const l = $("#log"); if (!l) return;
  const stick = l.scrollTop + l.clientHeight >= l.scrollHeight - 30;
  l.insertAdjacentHTML("beforeend", logLine(ev)); if (stick) l.scrollTop = l.scrollHeight;
}

/* ------------------------------------------------------------ conta e usuários */
async function showAccount() {
  show("account");
  const u = META.user || {};
  $("#acct-sub").textContent = `${u.username} · ${u.role_label}${META.tls ? " · conexão TLS" : " · conexão sem TLS"}`;
  let html = `<div class="set-group"><h2>Trocar senha</h2>
    <form id="pw-form" class="acct-form" autocomplete="off">
      <div class="field"><label for="pw-cur">Senha atual</label><input id="pw-cur" type="password" autocomplete="current-password" required></div>
      <div class="field"><label for="pw-new">Nova senha</label><input id="pw-new" type="password" autocomplete="new-password" required></div>
      <div class="field"><label for="pw-new2">Confirmar</label><input id="pw-new2" type="password" autocomplete="new-password" required></div>
      <button class="btn primary" type="submit">Salvar</button>
    </form><p class="hint" id="pw-msg">Mínimo de 10 caracteres. Ao trocar, as suas outras sessões são encerradas.</p></div>`;
  if (isAdmin()) {
    html += `<div class="set-group"><h2>Usuários</h2>
      <div class="tbl-wrap" style="max-width:980px"><table><thead><tr><th>Usuário</th><th>Papel</th><th>Criado</th><th>Último acesso</th><th></th></tr></thead><tbody id="users-rows"></tbody></table></div>
      <h3 style="margin-top:18px">Novo usuário</h3>
      <form id="nu-form" class="acct-form" autocomplete="off">
        <div class="field"><label for="nu-user">Usuário</label><input id="nu-user" required></div>
        <div class="field"><label for="nu-pass">Senha inicial</label><input id="nu-pass" type="password" autocomplete="new-password" required></div>
        <div class="field"><label for="nu-role">Papel</label><select id="nu-role"><option value="analista">Analista</option><option value="admin">Administrador</option></select></div>
        <button class="btn" type="submit">Criar</button>
      </form><p class="hint" id="nu-msg">O usuário precisará trocar a senha no primeiro acesso. Analistas investigam e geram relatórios; só administradores mudam configurações e chaves.</p></div>`;
  }
  $("#acct-body").innerHTML = html;
  $("#pw-form").onsubmit = async (e) => {
    e.preventDefault(); const m = $("#pw-msg");
    if ($("#pw-new").value !== $("#pw-new2").value) { m.className = "hint msg-err"; m.textContent = "As senhas não conferem."; return; }
    try { const r = await api("/api/auth/password", { method: "POST", body: JSON.stringify({ current: $("#pw-cur").value, new: $("#pw-new").value }) });
      m.className = "hint msg-ok"; m.textContent = r.msg; e.target.reset(); }
    catch (err) { m.className = "hint msg-err"; m.textContent = err.message; }
  };
  if (isAdmin()) { await drawUsers();
    $("#nu-form").onsubmit = async (e) => {
      e.preventDefault(); const m = $("#nu-msg");
      try { await api("/api/users", { method: "POST", body: JSON.stringify({ username: $("#nu-user").value, password: $("#nu-pass").value, role: $("#nu-role").value }) });
        m.className = "hint msg-ok"; m.textContent = "Usuário criado."; e.target.reset(); drawUsers(); }
      catch (err) { m.className = "hint msg-err"; m.textContent = err.message; }
    };
  }
}
async function drawUsers() {
  const { users, roles } = await api("/api/users");
  $("#users-rows").innerHTML = users.map((x) => `<tr data-u="${esc(x.username)}"><td>${esc(x.username)}${x.must_change ? ' <span class="muted small">(deve trocar a senha)</span>' : ""}</td>
    <td><select class="u-role" ${x.username === META.user.username ? "disabled" : ""}>${Object.entries(roles).map(([k, l]) => `<option value="${k}" ${k === x.role ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></td>
    <td class="small">${esc(x.created_at || "")}</td><td class="small">${esc(x.last_login || "—")}</td>
    <td style="white-space:nowrap">${x.username === META.user.username ? "" : `<button class="btn u-reset">Redefinir senha</button> <button class="btn danger u-del">Excluir</button>`}</td></tr>`).join("");
  $$("#users-rows tr").forEach((tr) => {
    const u = tr.dataset.u;
    const role = $(".u-role", tr); if (role) role.onchange = async () => { try { await api(`/api/users/${encodeURIComponent(u)}/role`, { method: "POST", body: JSON.stringify({ role: role.value }) }); toast("Papel alterado."); } catch (e) { toast(e.message); drawUsers(); } };
    const rs = $(".u-reset", tr); if (rs) rs.onclick = async () => {
      const pw = prompt(`Nova senha temporária para ${u} (mín. 10 caracteres):`); if (!pw) return;
      try { const r = await api(`/api/users/${encodeURIComponent(u)}/password`, { method: "POST", body: JSON.stringify({ password: pw }) }); toast(r.msg); drawUsers(); } catch (e) { toast(e.message); } };
    const del = $(".u-del", tr); if (del) del.onclick = async () => {
      if (!confirm(`Excluir o usuário ${u}? As sessões dele serão encerradas.`)) return;
      try { await api(`/api/users/${encodeURIComponent(u)}`, { method: "DELETE" }); drawUsers(); } catch (e) { toast(e.message); } };
  });
}

/* ------------------------------------------------------------ configurações */
async function showSettings() {
  show("settings");
  const S = await api("/api/settings");
  $("#set-path").innerHTML = `Gravado em <code>${esc(S.env_path)}</code>. As alterações valem para as próximas investigações.`
    + (S.missing_keys.length ? `<br><span class="msg-warn">Falta a chave de: ${S.missing_keys.map(esc).join(", ")}.</span>` : "");
  const v = S.values, groups = [...new Set(S.fields.map((f) => f.group))];
  const field = (f) => {
    const id = "set-" + f.key, val = v[f.key] ?? "";
    let input;
    if (f.type === "secret") input = `<div class="set-inline"><input type="password" id="${id}" data-key="${f.key}" placeholder="${val ? "Atual: " + esc(val) + " — deixe vazio para manter" : "não configurada"}">
        <button type="button" class="btn set-show" data-for="${id}">Mostrar</button><button type="button" class="btn set-test" data-provider="${esc(f.provider)}" data-for="${id}">Testar</button></div>
        <div class="help set-test-msg" id="msg-${id}"></div>`;
    else if (f.type === "model") input = `<input id="${id}" data-key="${f.key}" data-pfield="${esc(f.provider_field || "")}" value="${esc(val)}" placeholder="${f.key === "CTI_RESEARCH_MODEL" ? "igual ao modelo do relatório / padrão do provedor" : ""}">`;
    else if (f.type === "int") input = `<input type="number" id="${id}" data-key="${f.key}" min="${f.min}" max="${f.max}" value="${esc(val)}" style="max-width:160px">`;
    else if (f.type === "list") input = `<textarea id="${id}" data-key="${f.key}" rows="3" placeholder="um domínio por linha">${esc(String(val).split(",").filter(Boolean).join("\n"))}</textarea>`;
    else if (f.type === "select") input = `<select id="${id}" data-key="${f.key}">${f.options.map(([o, l]) => `<option value="${esc(o)}" ${o === val ? "selected" : ""}>${esc(l)}</option>`).join("")}</select>`;
    else if (f.type === "multi") { const cur = String(val).split(",").map((x) => x.trim());
      input = `<div class="set-checks" data-key="${f.key}" data-multi="1">${f.options.map(([o, l]) => `<label class="check"><input type="checkbox" value="${esc(o)}" ${cur.includes(o) ? "checked" : ""}> ${esc(l)}</label>`).join("")}</div>`; }
    else input = `<input id="${id}" data-key="${f.key}" value="${esc(val)}">`;
    if (f.locked) input = input.replace(/<(input|select|textarea)\b/g, "<$1 disabled");
    return `<div class="set-field"><label for="${id}">${esc(f.label)}${f.restart ? `<span class="restart">reiniciar</span>` : ""}</label><div>${input}${f.locked ? `<div class="help msg-warn">Definido pelo ambiente (ex.: docker-compose); altere lá.</div>` : ""}${f.help ? `<div class="help">${esc(f.help)}</div>` : ""}</div></div>`;
  };
  $("#set-form").innerHTML = groups.map((g) => `<div class="set-group"><h2>${esc(g)}</h2>${S.fields.filter((f) => f.group === g).map(field).join("")}</div>`).join("") +
    `<div class="set-bar"><button type="submit" class="btn primary" id="set-save">Salvar</button><span id="set-msg"></span></div>`;

  // sugestões de modelo conforme o provedor escolhido
  const provOf = (modelInput) => {
    const pf = modelInput.dataset.pfield; let p = pf ? $("#set-" + pf).value : "";
    if (!p && pf === "CTI_RESEARCH_PROVIDER") p = $("#set-CTI_PROVIDER").value;
    return p || "anthropic";
  };
  const guess = (m) => (/^claude/i.test(m) ? "anthropic" : /^(models\/)?gemini/i.test(m) ? "gemini" : /^deepseek/i.test(m) ? "deepseek" : /^(gpt|o\d|chatgpt|codex)/i.test(m) ? "openai" : "");
  const syncModels = (changed) => $$('#set-form input[data-pfield]').forEach((mi) => {
    const p = provOf(mi);
    attachCombo(mi, () => S.models[provOf(mi)] || []);
    if (changed && mi.value && guess(mi.value) && guess(mi.value) !== p) mi.value = mi.dataset.key === "CTI_MODEL" ? S.models[p][0] : "";
  });
  ["CTI_PROVIDER", "CTI_RESEARCH_PROVIDER"].forEach((k) => $("#set-" + k).addEventListener("change", () => syncModels(true)));
  syncModels(false);

  $$(".set-show").forEach((b) => (b.onclick = () => { const i = $("#" + b.dataset.for); i.type = i.type === "password" ? "text" : "password"; b.textContent = i.type === "password" ? "Mostrar" : "Ocultar"; }));
  $$(".set-test").forEach((b) => (b.onclick = async () => {
    const p = b.dataset.provider, m = $("#msg-" + b.dataset.for);
    const model = [$("#set-CTI_MODEL"), $("#set-CTI_RESEARCH_MODEL")].find((mi) => mi.value && provOf(mi) === p)?.value || S.models[p][0];
    m.className = "help"; m.textContent = `Testando com ${model}…`;
    const r = await api("/api/settings/test", { method: "POST", body: JSON.stringify({ provider: p, model, api_key: $("#" + b.dataset.for).value }) })
      .catch((e) => ({ ok: false, msg: e.message }));
    m.className = "help " + (r.ok ? "msg-ok" : "msg-err"); m.textContent = r.msg;
  }));
}
$("#set-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const values = {};
  $$("#set-form [data-key]").forEach((el) => {
    values[el.dataset.key] = el.dataset.multi ? $$("input:checked", el).map((c) => c.value).join(",")
      : el.tagName === "TEXTAREA" ? el.value.split("\n").map((x) => x.trim()).filter(Boolean).join(",") : el.value;
  });
  const msg = $("#set-msg"); $("#set-save").disabled = true;
  try {
    const r = await api("/api/settings", { method: "POST", body: JSON.stringify({ values }) });
    if (!r.changed.length) { msg.className = "muted"; msg.textContent = "Nada foi alterado."; }
    else { msg.className = r.restart_required.length ? "msg-warn" : "msg-ok";
      msg.textContent = r.restart_required.length ? `Salvo. Reinicie o servidor para aplicar: ${r.restart_required.join(", ")}.` : "Salvo e aplicado."; }
    $$('#set-form input[type="password"], #set-form input[data-key$="_API_KEY"]').forEach((k) => {
      const cur = r.settings.values[k.dataset.key]; k.value = "";
      k.placeholder = cur ? `Atual: ${cur} — deixe vazio para manter` : "não configurada"; });
    META = await api("/api/status"); renderStatus(); setupModelPickers();
  } catch (err) { msg.className = "msg-err"; msg.textContent = err.message; }
  finally { $("#set-save").disabled = false; }
});

init();

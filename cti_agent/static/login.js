"use strict";
const $ = (s) => document.querySelector(s);
async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(d.error || `Erro ${r.status}`);
  return d;
}
const show = (id) => ["#f-login", "#f-setup", "#f-change"].forEach((f) => $(f).classList.toggle("hidden", f !== id));
const fail = (el, e) => { $(el).textContent = e.message || e; };

async function init() {
  const st = await fetch("/api/auth/state").then((r) => r.json()).catch(() => ({}));
  $("#foot").textContent = st.tls ? "Conexão protegida por TLS." : "Atenção: conexão sem TLS (HTTP).";
  if (st.user && st.user.must_change) { show("#f-change"); $("#c-cur").focus(); }
  else if (st.user) location.replace("/");
  else if (st.setup_required) { show("#f-setup"); $("#s-code").focus(); }
  else { show("#f-login"); $("#l-user").focus(); }
}

$("#f-login").addEventListener("submit", async (e) => {
  e.preventDefault(); $("#l-msg").textContent = "";
  const b = e.submitter; b.disabled = true;
  try {
    const r = await post("/api/auth/login", { username: $("#l-user").value, password: $("#l-pass").value });
    $("#l-pass").value = "";
    if (r.must_change) { show("#f-change"); $("#c-cur").focus(); } else location.replace("/");
  } catch (err) { fail("#l-msg", err); $("#l-pass").select(); }
  finally { b.disabled = false; }
});
$("#f-setup").addEventListener("submit", async (e) => {
  e.preventDefault(); $("#s-msg").textContent = "";
  if ($("#s-pass").value !== $("#s-pass2").value) return fail("#s-msg", "As senhas não conferem.");
  const b = e.submitter; b.disabled = true;
  try {
    await post("/api/auth/setup", { code: $("#s-code").value, username: $("#s-user").value, password: $("#s-pass").value });
    location.replace("/#configuracoes");
  } catch (err) { fail("#s-msg", err); }
  finally { b.disabled = false; }
});
$("#f-change").addEventListener("submit", async (e) => {
  e.preventDefault(); $("#c-msg").textContent = "";
  if ($("#c-new").value !== $("#c-new2").value) return fail("#c-msg", "As senhas não conferem.");
  const b = e.submitter; b.disabled = true;
  try { await post("/api/auth/password", { current: $("#c-cur").value, new: $("#c-new").value }); location.replace("/"); }
  catch (err) { fail("#c-msg", err); }
  finally { b.disabled = false; }
});
const themeLabel = () => { $("#theme-toggle").textContent = document.documentElement.getAttribute("data-theme") === "light" ? "Tema escuro" : "Tema claro"; };
$("#theme-toggle").onclick = () => {
  const t = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", t);
  try { localStorage.setItem("theme", t); } catch (e) { /* sem armazenamento */ }
  themeLabel();
};
themeLabel();
init();

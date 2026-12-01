/* Aplica o tema antes de a página ser desenhada (evita "piscar" o tema errado). */
(function () {
  var t = null;
  try { t = localStorage.getItem("theme"); } catch (e) { /* sem armazenamento */ }
  if (t !== "light" && t !== "dark") {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  }
  document.documentElement.setAttribute("data-theme", t);
})();

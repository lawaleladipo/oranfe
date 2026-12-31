/* Applies a saved theme before first paint to avoid a flash. Tiny and render-blocking on purpose. */
(function () {
  try {
    var t = localStorage.getItem("oranfe-theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) {}
})();

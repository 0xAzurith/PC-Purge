/*
 * Setzt das Farbschema, bevor die Seite gezeichnet wird (verhindert kurzes Aufblitzen).
 * Standard: dunkel. Die Wahl wird nur lokal im Browser gespeichert (localStorage), nie übertragen.
 */
(function () {
  var theme = "dark";
  try {
    var saved = localStorage.getItem("theme");
    if (saved === "light" || saved === "dark") theme = saved;
  } catch (e) { /* localStorage nicht verfügbar – Standard bleibt */ }
  document.documentElement.setAttribute("data-theme", theme);
})();

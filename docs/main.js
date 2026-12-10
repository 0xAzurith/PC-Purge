/*
 * Dark/Light-Umschalter und mobiles Menü – wie auf der Unternehmens-Website.
 * Texte kommen aus translations.js über i18n.js (window.i18n).
 * Kein Framework, keine externen Abhängigkeiten, kein Tracking.
 * Design- und Sprachwahl liegen nur lokal im Browser (localStorage "theme" / "lang"),
 * gemeinsam mit der Hauptseite.
 */
(function () {
  "use strict";

  var i18n = window.i18n || { t: function (k) { return k; } };

  var btn = document.getElementById("theme-toggle");
  function updateThemeButton() {
    if (!btn) return;
    var dark = document.documentElement.getAttribute("data-theme") !== "light";
    var label = i18n.t(dark ? "common.themeToLight" : "common.themeToDark");
    btn.setAttribute("aria-label", label);
    btn.setAttribute("title", label);
    btn.setAttribute("aria-pressed", dark ? "false" : "true");
    btn.textContent = dark ? "☀" : "☾";
  }
  if (btn) {
    btn.addEventListener("click", function () {
      var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) { /* ignorieren */ }
      updateThemeButton();
    });
    updateThemeButton();
  }
  document.addEventListener("i18n:change", updateThemeButton);

  var toggle = document.getElementById("nav-toggle");
  var nav = document.getElementById("site-nav");
  if (toggle && nav) {
    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    nav.addEventListener("click", function (e) {
      if (e.target.tagName === "A") {
        nav.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  var year = document.getElementById("year");
  if (year) year.textContent = String(new Date().getFullYear());
})();

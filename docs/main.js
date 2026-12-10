/*
 * Dark/Light-Umschalter und mobiles Menü – wie auf der Unternehmens-Website.
 * Kein Framework, keine externen Abhängigkeiten, kein Tracking.
 * Die Design-Wahl liegt nur lokal im Browser (localStorage "theme"), gemeinsam mit der Hauptseite.
 */
(function () {
  "use strict";

  var btn = document.getElementById("theme-toggle");
  if (btn) {
    var update = function () {
      var dark = document.documentElement.getAttribute("data-theme") !== "light";
      btn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
      btn.setAttribute("aria-pressed", dark ? "false" : "true");
      btn.textContent = dark ? "☀" : "☾";
    };
    btn.addEventListener("click", function () {
      var next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", next);
      try { localStorage.setItem("theme", next); } catch (e) { /* ignorieren */ }
      update();
    });
    update();
  }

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

/*
 * i18n.js – kleines, wiederverwendbares Sprachmodul (DE / EN).
 * Diese Datei ist in allen Projekt-Websites identisch; nur die Übersetzungsdatei unterscheidet sich.
 *
 * Erwartet vorher geladen:
 *   window.I18N = { default: "de", languages: ["de", "en"], strings: { de: {…}, en: {…} } }
 *
 * Markup:
 *   data-i18n="schluessel"                  → ersetzt den Text des Elements
 *   data-i18n-html="schluessel"             → ersetzt den Inhalt als HTML (nur für eigene Texte aus der Übersetzungsdatei)
 *   data-i18n-attr="attr:schluessel; …"     → setzt Attribute, z. B. aria-label, title, alt, src, content
 *   data-set-lang="en"                      → Button, der die Sprache umschaltet
 *
 * Sprachwahl: gespeicherte Auswahl (localStorage "lang") → Browsersprache → Standard der Seite.
 * Nach jedem Wechsel wird auf document das Ereignis "i18n:change" ausgelöst.
 * API: window.i18n.lang, .t(schluessel), .pick({de, en}), .set("en"), .apply()
 */
(function () {
  "use strict";

  var config = window.I18N || {};
  var strings = config.strings || {};
  var languages = config.languages || Object.keys(strings);
  var fallback = config.default || languages[0];
  var STORAGE_KEY = "lang";

  function isSupported(lang) { return languages.indexOf(lang) !== -1; }

  function detect() {
    try {
      var saved = localStorage.getItem(STORAGE_KEY);
      if (isSupported(saved)) return saved;
    } catch (e) { /* localStorage nicht verfügbar */ }
    var list = navigator.languages || [navigator.language || ""];
    for (var i = 0; i < list.length; i++) {
      var code = String(list[i]).slice(0, 2).toLowerCase();
      if (isSupported(code)) return code;
    }
    return fallback;
  }

  var current = detect();

  function t(key) {
    var dict = strings[current] || {};
    if (Object.prototype.hasOwnProperty.call(dict, key)) return dict[key];
    var base = strings[fallback] || {};
    if (Object.prototype.hasOwnProperty.call(base, key)) return base[key];
    if (window.console) console.warn("i18n: fehlender Schlüssel", key);
    return key;
  }

  // Wählt aus einem Wert { de: …, en: … } die aktuelle Sprache; andere Werte bleiben unverändert.
  function pick(value) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      return value[current] !== undefined ? value[current] : value[fallback];
    }
    return value;
  }

  function each(selector, fn) {
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i++) fn(nodes[i]);
  }

  function apply() {
    document.documentElement.setAttribute("lang", current);
    each("[data-i18n]", function (node) { node.textContent = t(node.getAttribute("data-i18n")); });
    each("[data-i18n-html]", function (node) { node.innerHTML = t(node.getAttribute("data-i18n-html")); });
    each("[data-i18n-attr]", function (node) {
      node.getAttribute("data-i18n-attr").split(";").forEach(function (pair) {
        var parts = pair.split(":");
        if (parts.length === 2) node.setAttribute(parts[0].trim(), t(parts[1].trim()));
      });
    });
    each("[data-set-lang]", function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-set-lang") === current ? "true" : "false");
    });
  }

  function set(lang) {
    if (!isSupported(lang) || lang === current) return;
    current = lang;
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (e) { /* ignorieren */ }
    apply();
    document.dispatchEvent(new CustomEvent("i18n:change", { detail: { lang: lang } }));
  }

  document.addEventListener("click", function (event) {
    var btn = event.target.closest ? event.target.closest("[data-set-lang]") : null;
    if (btn) set(btn.getAttribute("data-set-lang"));
  });

  window.i18n = {
    get lang() { return current; },
    t: t,
    pick: pick,
    set: set,
    apply: apply
  };

  apply();
})();

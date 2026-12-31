/* FnxVM Mission Control CSP-safe color-scheme initializer and toggle */
(function () {
  "use strict";

  var STORAGE_KEY = "fnxvm_color_scheme";

  function readStoredTheme() {
    try {
      var raw = window.localStorage.getItem(STORAGE_KEY);
      return raw === "dark" || raw === "light" ? raw : null;
    } catch (_err) {
      return null;
    }
  }

  function applyTheme(stored) {
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (stored === "dark" || stored === "light") {
      if (meta) {
        meta.setAttribute("content", stored);
      }
      document.documentElement.setAttribute("data-theme", stored);
    } else {
      if (meta) {
        meta.setAttribute("content", "light dark");
      }
      document.documentElement.removeAttribute("data-theme");
    }
  }

  // Apply synchronously in <head> before paint to prevent theme flash.
  applyTheme(readStoredTheme());

  function bindThemeToggle() {
    var mediaDark = window.matchMedia("(prefers-color-scheme: dark)");
    var themeBtn = document.getElementById("theme-toggle");

    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var stored = readStoredTheme();
        var systemDark = mediaDark.matches;
        var renderedDark = stored ? stored === "dark" : systemDark;
        var target = renderedDark ? "light" : "dark";
        var matchesSystem = (target === "dark") === systemDark;
        try {
          if (matchesSystem) {
            window.localStorage.removeItem(STORAGE_KEY);
          } else {
            window.localStorage.setItem(STORAGE_KEY, target);
          }
        } catch (_err) {
          // Apply visually even when storage is blocked.
        }
        applyTheme(matchesSystem ? null : target);
      });
    }

    window.addEventListener("storage", function (ev) {
      if (ev.key === STORAGE_KEY) {
        applyTheme(readStoredTheme());
      }
    });

    if (typeof mediaDark.addEventListener === "function") {
      mediaDark.addEventListener("change", function () {
        if (!readStoredTheme()) {
          applyTheme(null);
        }
      });
    }
  }

  if (document.readyState === "loading") {
    window.addEventListener("DOMContentLoaded", bindThemeToggle);
  } else {
    bindThemeToggle();
  }
})();

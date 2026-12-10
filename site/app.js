(function () {
  "use strict";

  // Soft migration for legacy ?lang=ru or ?lang=en links while preserving #hash
  try {
    var params = new URLSearchParams(window.location.search);
    var reqLang = params.get("lang");
    var pageLang = document.documentElement.getAttribute("lang") || "en";
    var rawHash = window.location.hash || "";
    var safeHash = /^#[A-Za-z0-9_-]{1,64}$/.test(rawHash) ? rawHash : "";
    if (reqLang === "ru" && pageLang !== "ru") {
      window.location.replace("ru/" + safeHash);
      return;
    }
    if (reqLang === "en" && pageLang === "ru") {
      window.location.replace("../" + safeHash);
      return;
    }
  } catch (e) {
    // Ignore URLSearchParams errors in restricted environments
  }

  // Theme controls (system / light / dark)
  function applyTheme(pref) {
    var dark = pref === "dark" ||
      (pref === "system" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    var resolved = dark ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.setAttribute("data-theme-pref", pref);
    document.documentElement.style.colorScheme = resolved;
    var meta = document.getElementById("meta-theme-color");
    if (meta) {
      meta.setAttribute("content", dark ? "#141122" : "#f4ede0");
    }
    try {
      localStorage.setItem("throne-sentinel-theme", pref);
    } catch (e) {
      // Storage unavailable
    }
    var themeBtns = document.querySelectorAll("[data-theme-choice]");
    themeBtns.forEach(function (btn) {
      var active = btn.getAttribute("data-theme-choice") === pref;
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
  }

  var initialPref = document.documentElement.getAttribute("data-theme-pref") || "system";
  applyTheme(initialPref);

  document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var choice = btn.getAttribute("data-theme-choice");
      if (choice === "system" || choice === "light" || choice === "dark") {
        applyTheme(choice);
      }
    });
  });

  if (window.matchMedia) {
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    if (mq && typeof mq.addEventListener === "function") {
      mq.addEventListener("change", function () {
        if ((document.documentElement.getAttribute("data-theme-pref") || "system") === "system") {
          applyTheme("system");
        }
      });
    }
  }

  // Accessible tablists (ArrowLeft, ArrowRight, Home, End)
  document.querySelectorAll('[role="tablist"]').forEach(function (tablist) {
    var tabs = Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]'));
    function activate(tab, moveFocus) {
      tabs.forEach(function (t) {
        var selected = t === tab;
        t.setAttribute("aria-selected", selected ? "true" : "false");
        t.setAttribute("tabindex", selected ? "0" : "-1");
        var panelId = t.getAttribute("aria-controls");
        if (panelId) {
          var panel = document.getElementById(panelId);
          if (panel) {
            panel.hidden = !selected;
          }
        }
      });
      if (moveFocus) {
        tab.focus();
      }
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        activate(tab, false);
      });
      tab.addEventListener("keydown", function (ev) {
        var nextIdx = idx;
        if (ev.key === "ArrowRight") {
          nextIdx = (idx + 1) % tabs.length;
        } else if (ev.key === "ArrowLeft") {
          nextIdx = (idx - 1 + tabs.length) % tabs.length;
        } else if (ev.key === "Home") {
          nextIdx = 0;
        } else if (ev.key === "End") {
          nextIdx = tabs.length - 1;
        } else {
          return;
        }
        ev.preventDefault();
        activate(tabs[nextIdx], true);
      });
    });

    if (tabs.length) {
      activate(tabs[0], false);
      tablist.hidden = false;
    }
  });

  // Copy buttons for code blocks
  var isRu = document.documentElement.getAttribute("lang") === "ru";
  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    var defaultLabel = btn.textContent;
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var el = targetId ? document.getElementById(targetId) : null;
      if (!el || !navigator.clipboard) return;
      navigator.clipboard.writeText(el.textContent || "").then(function () {
        btn.textContent = isRu ? "Скопировано" : "Copied";
        window.setTimeout(function () {
          btn.textContent = defaultLabel;
        }, 1600);
      }).catch(function () {
        // Ignore clipboard errors in non-secure contexts
      });
    });
  });
})();

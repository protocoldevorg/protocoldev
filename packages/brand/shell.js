// Shared platform shell behaviour.
// Loaded on every page (site + protocol workbenches) from /brand/shell.js.
// Kept dependency-free and CSP-safe: no inline scripts anywhere.

(function () {
  "use strict";

  function focusSearch() {
    var input = document.querySelector(".pd-global-search-input");
    if (!input) return false;
    input.focus();
    if (typeof input.select === "function") input.select();
    return true;
  }

  // Cmd/Ctrl+K focuses the single site-wide search box.
  document.addEventListener("keydown", function (event) {
    if (!(event.metaKey || event.ctrlKey)) return;
    if (event.key.toLowerCase() !== "k") return;
    if (!focusSearch()) return;
    event.preventDefault();
  });

  // "/" focuses search unless the user is already typing somewhere.
  document.addEventListener("keydown", function (event) {
    if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
    var active = document.activeElement;
    if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.isContentEditable)) return;
    if (!focusSearch()) return;
    event.preventDefault();
  });

  // Mark the current section in the shared navigation.
  var path = window.location.pathname || "/";
  var links = document.querySelectorAll(".pd-global-header-nav .pd-global-header-link");
  for (var i = 0; i < links.length; i += 1) {
    var href = links[i].getAttribute("href") || "";
    if (!href) continue;
    var target;
    try {
      target = new URL(href, window.location.href);
    } catch (error) {
      continue;
    }
    var targetPath = target.pathname.replace(/\/+$/, "");
    if (targetPath === "/discussions" && path.indexOf("/discussions") === 0) {
      links[i].setAttribute("aria-current", "page");
    } else if (targetPath === "" && (path === "/" || path === "") && target.host === window.location.host) {
      links[i].setAttribute("aria-current", "page");
    }
  }
})();

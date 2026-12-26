// Pre-paint theme init: runs before the stylesheet/app bundle so a saved
// light theme does not flash dark (and vice versa). External file because
// the CSP is script-src 'self' (no inline scripts). Mirrors App.tsx
// readInitialTheme(): saved value wins, default is dark.
(function () {
  var theme = "dark";
  try {
    var saved = localStorage.getItem("dns-test:theme:v1");
    if (saved === "light" || saved === "dark") theme = saved;
  } catch (e) {
    /* storage unavailable: keep default */
  }
  document.documentElement.dataset.theme = theme;
})();

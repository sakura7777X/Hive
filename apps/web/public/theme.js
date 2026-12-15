// Before the first paint: the theme chosen last time (see lib/theme.tsx). A file of its own
// because the web entry's CSP allows no inline script.
try {
  if (localStorage.getItem("hive.theme") === "light") document.documentElement.dataset.theme = "light";
} catch {
  /* no storage: stay dark */
}

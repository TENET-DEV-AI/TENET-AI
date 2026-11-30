/* Colour scheme before first paint.
   External rather than inline so the Content-Security-Policy can forbid inline
   script outright (see public/_headers). */
(function () {
  try {
    var stored = localStorage.getItem('tenet-theme');
    var theme = stored === 'dark' || stored === 'light'
      ? stored
      : (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme', theme);
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'light');
  }
})();

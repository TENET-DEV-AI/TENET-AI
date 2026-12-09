/* Colour scheme before first paint.
   External rather than inline so the Content-Security-Policy can forbid inline
   script outright (see public/_headers). */
(function () {
  var theme = null;
  try {
    var stored = localStorage.getItem('tenet-theme');
    if (stored === 'dark' || stored === 'light') theme = stored;
  } catch (e) {
    /* storage blocked — fall through to the system preference */
  }

  if (!theme) {
    // matchMedia is guarded too: this runs before first paint and must not throw.
    try {
      theme = window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
    } catch (e) {
      theme = 'light';
    }
  }

  document.documentElement.setAttribute('data-theme', theme);
})();

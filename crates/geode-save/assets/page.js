(() => {
  const select = document.getElementById('provider');
  const frame = document.getElementById('secure-save-frame');
  const tokens = window.__GEODE_TOKENS__ || {};
  const origin = window.__GEODE_EMBED_ORIGIN__ || '';
  function load() {
    const provider = select.value;
    const token = tokens[provider] || '';
    frame.src = origin + '/embed#token=' + encodeURIComponent(token) +
      '&provider=' + encodeURIComponent(provider);
  }
  select.addEventListener('change', load);
  load();
})();

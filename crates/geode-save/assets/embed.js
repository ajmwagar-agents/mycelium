(() => {
  const ancestors = (document.body.dataset.ancestors || '').split(/\s+/).filter(Boolean);
  const hashParams = new URLSearchParams(location.hash.slice(1));
  const token = hashParams.get('token') || '';
  const wantedProvider = hashParams.get('provider') || '';
  const form = document.getElementById('save-form');
  const secretInput = document.getElementById('secret');
  const providerInput = document.getElementById('provider');
  const labelInput = document.getElementById('label');
  const submit = document.getElementById('submit');
  const status = document.getElementById('status');
  let parentOrigin = null;
  if (wantedProvider && [...providerInput.options].some((o) => o.value === wantedProvider)) {
    providerInput.value = wantedProvider;
    labelInput.value = providerInput.selectedOptions[0].textContent;
  }
  providerInput.addEventListener('change', () => {
    labelInput.value = providerInput.selectedOptions[0].textContent;
  });

  function setStatus(text, tone) {
    status.textContent = text;
    status.className = 'status' + (tone ? ' ' + tone : '');
  }

  function sendToParent(payload) {
    if (window.parent === window) return false;
    if (!parentOrigin) return false;
    window.parent.postMessage(payload, parentOrigin);
    return true;
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    if (!event.data || event.data.type !== 'geode-secure-save:hello') return;
    if (!ancestors.includes(event.origin)) return;
    parentOrigin = event.origin;
    window.parent.postMessage({ type: 'geode-secure-save:ready' }, parentOrigin);
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!token) {
      setStatus('Missing secure-save capability token. Reopen the widget from the host page.', 'error');
      return;
    }
    const secret = secretInput.value;
    secretInput.value = '';
    if (!secret) {
      setStatus('Enter the secret key first.', 'error');
      return;
    }
    submit.disabled = true;
    setStatus('Saving to Geode…', '');
    try {
      const response = await fetch('/api/save', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token,
          provider: providerInput.value,
          label: labelInput.value,
          secret,
        }),
      });
      const data = await response.json().catch(() => ({ ok: false, error: 'unreadable response' }));
      if (!response.ok || !data.ok) {
        const message = data.error || 'Save failed';
        setStatus(message, 'error');
        sendToParent({ type: 'geode-secure-save:result', ok: false, error: message });
        return;
      }
      const meta = data.metadata || {};
      const detail = `${meta.action || 'saved'} · ${data.handle}${meta.loki_credential_present === true ? ' · Loki credential_present=true' : ''}`;
      setStatus('Saved. ' + detail, 'ok');
      sendToParent({ type: 'geode-secure-save:result', ok: true, handle: data.handle, metadata: meta });
    } catch (_) {
      setStatus('Save failed: the Geode save service is unreachable.', 'error');
      sendToParent({ type: 'geode-secure-save:result', ok: false, error: 'Geode save service unreachable' });
    } finally {
      submit.disabled = false;
    }
  });
})();

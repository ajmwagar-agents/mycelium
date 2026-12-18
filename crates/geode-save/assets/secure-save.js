// Host-side bridge for the Mu secure_save component. It only carries handle +
// metadata between the isolated Geode iframe and the host status line.
(() => {
  function bind() {
    document.querySelectorAll('iframe[data-secure-save]').forEach((frame) => {
      if (frame.dataset.secureSaveBound === '1') return;
      frame.dataset.secureSaveBound = '1';
      const expectedOrigin = frame.dataset.origin;
      const status = document.getElementById('mu-secure-status');
      const setStatus = (text, tone) => {
        if (!status) return;
        status.textContent = text;
        status.dataset.tone = tone || '';
      };
      window.addEventListener('message', (event) => {
        if (event.origin !== expectedOrigin || event.source !== frame.contentWindow) return;
        const data = event.data || {};
        if (data.type !== 'geode-secure-save:result') return;
        if (data.ok) {
          const meta = data.metadata || {};
          const loki = meta.loki_credential_present === true ? ' · Loki credential_present=true' : '';
          setStatus(`Saved ${data.handle} (${meta.action || 'saved'})${loki}`, 'ok');
        } else {
          setStatus(`Save failed: ${data.error || 'unknown error'}`, 'error');
        }
      });
      const handshake = () => {
        try {
          frame.contentWindow.postMessage({ type: 'geode-secure-save:hello' }, expectedOrigin);
        } catch (_) {}
      };
      frame.addEventListener('load', handshake);
      setTimeout(handshake, 80);
      setTimeout(handshake, 400);
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
  addEventListener('pageshow', bind);
})();

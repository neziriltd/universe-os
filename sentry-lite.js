/* Error reporting to Sentry (EU servers) – errors only, no personal data.
   Emails, passwords, codes and tokens are removed before anything leaves the device.
   <script src="/sentry-lite.js" data-dsn="…" data-app="name"></script>   © 2026 Saimir Neziri. All rights reserved. */
(function () {
  var me = document.currentScript; var DSN = me && me.getAttribute('data-dsn'); var APP = (me && me.getAttribute('data-app')) || '';
  if (!DSN || /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname)) return;
  var m = DSN.match(/^https:\/\/([^@]+)@([^/]+)\/(\d+)$/); if (!m) return;
  var URL_ = 'https://' + m[2] + '/api/' + m[3] + '/envelope/?sentry_key=' + m[1] + '&sentry_version=7&sentry_client=os-lite%2F1.0';
  var sent = 0, seen = {};
  function clean(s) { return String(s == null ? '' : s).replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, '[email]').replace(/\b(token|key|secret|password|pass|code|otp|sid)=([^&\s"']+)/gi, '$1=[x]').replace(/eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}/g, '[token]').slice(0, 2000); }
  function frames(st) {
    return String(st || '').split('\n').map(function (l) {
      var r = l.match(/at\s+(?:(.*?)\s+\()?((?:https?|blob):[^\s)]+?):(\d+):(\d+)\)?\s*$/) || l.match(/^\s*(.*?)@((?:https?|blob):.*?):(\d+):(\d+)\s*$/);
      if (!r) return null; var f = r[2].split('?')[0];
      return { 'function': r[1] || '?', filename: f.indexOf(location.origin) === 0 ? f.slice(location.origin.length) : f, abs_path: f, lineno: +r[3], colno: +r[4], in_app: f.indexOf(location.origin) === 0 };
    }).filter(Boolean).reverse().slice(-50);
  }
  function id32() { var a = new Uint8Array(16); crypto.getRandomValues(a); return Array.prototype.map.call(a, function (x) { return ('0' + x.toString(16)).slice(-2); }).join(''); }
  function send(type, value, stack, extra) {
    value = clean(value); if (!value || value === 'Script error.' || sent >= 20) return; var k = type + '|' + value; if (seen[k]) return; seen[k] = 1; sent++;
    var id = id32();
    var ev = { event_id: id, timestamp: Date.now() / 1000, platform: 'javascript', level: 'error', environment: 'production', tags: { app: APP, side: 'browser' },
      request: { url: location.origin + location.pathname, headers: { 'User-Agent': navigator.userAgent } },
      exception: { values: [{ type: String(type || 'Error').slice(0, 100), value: value, stacktrace: { frames: frames(stack) } }] }, extra: extra || undefined };
    var body = JSON.stringify({ event_id: id, sent_at: new Date().toISOString() }) + '\n' + JSON.stringify({ type: 'event' }) + '\n' + JSON.stringify(ev);
    try { fetch(URL_, { method: 'POST', body: body, keepalive: true, mode: 'no-cors', credentials: 'omit' }).catch(function () {}); } catch (e) {}
  }
  window.addEventListener('error', function (e) { if (!e || (!e.error && !e.message)) return; var er = e.error || {}; send(er.name || 'Error', e.message || er.message, er.stack || (e.filename ? e.filename + ':' + e.lineno + ':' + e.colno : '')); });
  window.addEventListener('unhandledrejection', function (e) { var r = e.reason; if (!r || r.name === 'AbortError') return; send(r.name || 'UnhandledRejection', r.message || String(r), r.stack); });
  /* for code that catches an error but still wants it reported */
  window.osReportError = function (err, ctx) { send(err && err.name || 'Error', err && err.message || String(err), err && err.stack, ctx); };
})();

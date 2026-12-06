/* Cast / wireless screen button — © 2026 Saimir Neziri. All rights reserved.
   One round "cast" button. Sends the platform to a TV, monitor or projector over Wi-Fi:
   Chromecast / Google TV / Android TV (one tap in Chrome & Edge), Apple TV / AirPlay, Windows wireless
   display (Miracast), a second monitor, or the TV's own browser (then sign in on the TV with the QR code).
   Colour & name: <script src="/cast.js" data-accent="#e10600" data-name="App"> */
(function () {
  if (window.__osCast) return; window.__osCast = 1;
  var me = document.currentScript || document.querySelector('script[src*="cast.js"]');
  var ACCENT = (me && me.getAttribute('data-accent')) || '#2563eb';
  var QR = !(me && me.getAttribute('data-qr') === '0');
  var NAME = (me && me.getAttribute('data-name')) || document.title.split(/[–—|-]/)[0].trim() || 'this app';
  var LS = { get: function (k) { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) {} }, del: function (k) { try { localStorage.removeItem(k); } catch (e) {} } };
  var ua = navigator.userAgent || '';
  var iOS = /iPad|iPhone|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  var android = /Android/i.test(ua), win = /Windows/i.test(ua), mac = /Macintosh/.test(ua) && !iOS;
  var isTV = /SMART-TV|SmartTV|Tizen|Web0S|webOS|BRAVIA|AFT|CrKey|GoogleTV|Android TV|HbbTV/i.test(ua) || /[?&]tv=1/.test(location.search);
  var canPresent = typeof window.PresentationRequest === 'function' && window.isSecureContext;
  var conn = null, lastMedia = null;
  // Remember the video/radio the person last played, and allow AirPlay on it.
  function prep(m) { try { m.setAttribute('x-webkit-airplay', 'allow'); m.removeAttribute('disableremoteplayback'); m.disableRemotePlayback = false; } catch (e) {} }
  document.addEventListener('play', function (e) { var m = e.target; if (m && /^(VIDEO|AUDIO)$/.test(m.tagName)) { prep(m); lastMedia = m; } }, true);
  function media() {
    var all = [].slice.call(document.querySelectorAll('video,audio'));
    var on = all.filter(function (m) { return !m.paused && !m.ended && m.readyState > 1; })[0];
    if (on) return on;
    if (lastMedia && document.contains(lastMedia) && (lastMedia.currentSrc || lastMedia.src)) return lastMedia;
    return null;
  }
  function castMedia(m) {
    prep(m);
    if (typeof m.webkitShowPlaybackTargetPicker === 'function') { m.webkitShowPlaybackTargetPicker(); return true; } // Safari: AirPlay list
    if (m.remote && typeof m.remote.prompt === 'function') { m.remote.prompt().catch(function (e) { if (e && e.name !== 'AbortError' && e.name !== 'NotAllowedError') open(true); }); return true; } // Chrome: Cast list
    return false;
  }
  window.osCastMedia = function (m) { return castMedia(m || media()); };
  if (/[?&]cast=1/.test(location.search)) LS.del('osCastHidden');

  var ICON = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 8V6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-6"/><path d="M2 12a9 9 0 0 1 8 8"/><path d="M2 16a5 5 0 0 1 4 4"/><line x1="2" y1="20" x2="2.01" y2="20"/></svg>';
  var css = document.createElement('style');
  css.textContent =
    'html.os-tv{font-size:125%}html.os-tv body{cursor:default}' +
    '#ocBtn{position:fixed;right:12px;bottom:calc(84px + env(safe-area-inset-bottom));z-index:2147483600;width:50px;height:50px;border-radius:50%;border:0;display:flex;align-items:center;justify-content:center;background:' + ACCENT + ';color:#fff;box-shadow:0 8px 24px rgba(0,0,0,.35);cursor:pointer}' +
    '#ocBtn.on{box-shadow:0 0 0 4px #fff,0 0 0 7px ' + ACCENT + ',0 8px 24px rgba(0,0,0,.35)}' +
    '#ocBg{position:fixed;inset:0;z-index:2147483601;background:rgba(0,0,0,.55);display:flex;align-items:flex-end;justify-content:center;padding:12px;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}' +
    '#ocBox{background:#fff;color:#111;border-radius:18px;max-width:480px;width:100%;max-height:88vh;overflow:auto;padding:20px;box-shadow:0 20px 60px rgba(0,0,0,.45)}' +
    '#ocBox h3{margin:0 0 4px;font-size:20px;display:flex;align-items:center;gap:8px}#ocBox h3 span{color:' + ACCENT + ';display:flex}#ocBox>p{margin:0 0 12px;color:#555;font-size:14px}' +
    '#ocBox .d{border:1.5px solid #e5e7eb;border-radius:12px;padding:10px 12px;margin:8px 0;font-size:14px;line-height:1.45}#ocBox .d .h{display:block;font-weight:800;margin-bottom:3px}' +
    '#ocBox .d.me{border-color:' + ACCENT + '}#ocBox .tag{font-size:11px;font-weight:800;color:' + ACCENT + ';margin-left:6px}' +
    '#ocBox .link{font:800 16px ui-monospace,Menlo,Consolas,monospace;background:#f3f4f6;border-radius:8px;padding:8px;margin:6px 0;word-break:break-all;text-align:center}' +
    '#ocBox button{border:0;border-radius:12px;padding:11px 12px;font:700 15px system-ui,sans-serif;cursor:pointer;margin-top:8px;width:100%}' +
    '#ocBox .p{background:' + ACCENT + ';color:#fff}#ocBox .g{background:#f3f4f6;color:#111}#ocBox .sm{background:none;color:#777;font-weight:600;font-size:13px;padding:6px}' +
    '@media (min-width:700px){#ocBg{align-items:center}#ocBtn{bottom:20px}}';
  document.head.appendChild(css);

  // Big-screen (TV) mode: larger text; on a TV it switches on by itself.
  function tvMode(on) { document.documentElement.classList.toggle('os-tv', !!on); if (on) LS.set('osTv', '1'); else LS.del('osTv'); }
  if (isTV || LS.get('osTv')) tvMode(true);

  var btn = document.createElement('button');
  btn.id = 'ocBtn'; btn.type = 'button'; btn.title = 'Cast to TV or screen'; btn.setAttribute('aria-label', 'Cast to TV or screen');
  btn.innerHTML = ICON;
  btn.onclick = function () {
    if (conn) return open();
    var m = media(); if (m && castMedia(m)) return;           // something playing: straight to the TV list (like YouTube)
    if (canPresent) return startCast(true);                    // Chrome / Edge: straight to the TV list
    open();                                                    // otherwise: the ways to connect on this device
  };
  function show() { if (!LS.get('osCastHidden') && !isTV && !document.getElementById('ocBtn')) document.body.appendChild(btn); }
  if (document.body) show(); else document.addEventListener('DOMContentLoaded', show);

  function tvLink() { return location.origin + '/?tv=1'; }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  function close() { var b = document.getElementById('ocBg'); if (b) b.remove(); }

  function startCast(fromBtn) {
    try {
      var req = new PresentationRequest([tvLink()]);
      req.start().then(function (c) {
        conn = c; btn.classList.add('on'); close();
        c.onclose = c.onterminate = function () { conn = null; btn.classList.remove('on'); };
      }).catch(function (e) { if (e && e.name === 'NotFoundError') { if (fromBtn) open(); else alert('No TV found on this Wi-Fi. Make sure the TV and this device are on the same Wi-Fi network, then try again.'); } });
    } catch (e) { if (fromBtn) open(); else alert('This browser cannot cast directly. Use the steps below instead.'); }
  }
  function stopCast() { try { conn && conn.terminate(); } catch (e) {} conn = null; btn.classList.remove('on'); close(); }

  function secondScreen() {
    if (!window.getScreenDetails) { window.open(tvLink(), '_blank'); return; }
    window.getScreenDetails().then(function (d) {
      var other = d.screens.filter(function (s) { return s !== d.currentScreen; })[0];
      if (!other) { alert('Only one screen found. Plug in or wirelessly connect the monitor/projector first.'); return; }
      window.open(tvLink(), '_blank', 'left=' + other.availLeft + ',top=' + other.availTop + ',width=' + other.availWidth + ',height=' + other.availHeight);
    }).catch(function () { window.open(tvLink(), '_blank'); });
  }

  function fullScreen() {
    var el = document.documentElement;
    if (document.fullscreenElement) document.exitFullscreen && document.exitFullscreen();
    else if (el.requestFullscreen) el.requestFullscreen().catch(function () {});
    else if (el.webkitRequestFullscreen) el.webkitRequestFullscreen();
    close();
  }

  function open() {
    close();
    var bg = document.createElement('div'); bg.id = 'ocBg';
    bg.onclick = function (e) { if (e.target === bg) close(); };
    var h = '<div id="ocBox" role="dialog" aria-label="Cast to TV or screen"><h3><span>' + ICON + '</span>Show ' + esc(NAME) + ' on a big screen</h3>' +
      '<p>Wireless, over Wi-Fi – TV, monitor or projector. Your phone or laptop and the screen must be on the same Wi-Fi.</p>';
    if (conn) h += '<button class="p" data-a="stop">Stop casting</button>';
    var mm = media();
    if (mm) h += '<button class="p" data-a="media">📺 Send what\'s playing to the TV</button>';
    else h += '<div class="d me"><span class="h">▶️ Videos, TV channels and radio</span>Start a video or radio first, then tap the cast button – your TV list opens straight away' + (iOS || mac ? ' (AirPlay)' : '') + ', just like YouTube.</div>';
    // 1. Chromecast / Google TV / Android TV
    h += '<div class="d' + (canPresent ? ' me' : '') + '"><span class="h">📺 Chromecast · Google TV · Android TV' + (canPresent ? '<span class="tag">ONE TAP</span>' : '') + '</span>' +
      (canPresent ? 'Pick your TV from the list. ' + esc(NAME) + ' opens on the TV.' + '<button class="p" data-a="cast">Choose a TV</button>'
                  : 'Open this page in <b>Chrome</b> or <b>Edge</b>, then tap this button again – or use the browser menu <b>⋮ → Cast…</b>') + '</div>';
    // 2. Apple
    h += '<div class="d' + (iOS || mac ? ' me' : '') + '"><span class="h">🍏 The whole app on Apple TV · AirPlay TVs (Samsung, LG, Sony…)' + (iOS || mac ? '<span class="tag">THIS DEVICE</span>' : '') + '</span>' +
      (mac ? 'Click <b>Control Centre</b> (top-right of the screen) → <b>Screen Mirroring</b> → choose your TV.'
           : 'Swipe down from the top-right corner to open <b>Control Centre</b> → tap <b>Screen Mirroring</b> → choose your TV.') + '</div>';
    // 3. Windows / monitors / projectors
    h += '<div class="d' + (win ? ' me' : '') + '"><span class="h">🖥 Monitor · Projector · Windows wireless display' + (win ? '<span class="tag">THIS DEVICE</span>' : '') + '</span>' +
      'On Windows press <b>⊞ Win + K</b> and pick the TV, projector or monitor. With a second screen already connected:' +
      '<button class="g" data-a="second">Open on the other screen</button></div>';
    // 4. Android phone mirroring
    if (android) h += '<div class="d me"><span class="h">🤖 Android phone<span class="tag">THIS DEVICE</span></span>Swipe down twice from the top → <b>Smart View</b> (Samsung) or <b>Screen cast</b> / <b>Cast</b> → choose your TV.</div>';
    // 5. TV browser + QR sign-in (no casting, the TV runs it itself)
    h += '<div class="d"><span class="h">🌐 Any smart TV with a web browser</span>Open the TV\'s browser and go to:<div class="link">' + esc(location.host) + '</div>' +
      (QR ? 'On the TV choose <b>Sign in with QR code</b> and scan it with your phone – you\'re signed in on the TV with no typing. ' : '') + 'Big-screen mode switches on by itself.</div>';
    h += '<button class="g" data-a="full">⛶ Full screen on this device</button>' +
      '<button class="g" data-a="tv">' + (document.documentElement.classList.contains('os-tv') ? 'Big-screen mode: ON – turn off' : 'Big-screen mode (larger text)') + '</button>' +
      '<button class="sm" data-a="hide">Hide this button (bring it back with ?cast=1)</button>' +
      '<button class="p" data-a="close">Done</button></div>';
    bg.innerHTML = h;
    bg.addEventListener('click', function (e) {
      var a = e.target.closest && e.target.closest('[data-a]'); if (!a) return;
      var k = a.getAttribute('data-a');
      if (k === 'media') { if (!castMedia(media())) alert('This browser cannot send it – use the steps below.'); else close(); } else if (k === 'cast') startCast(); else if (k === 'stop') stopCast(); else if (k === 'second') secondScreen();
      else if (k === 'full') fullScreen(); else if (k === 'tv') { tvMode(!document.documentElement.classList.contains('os-tv')); close(); }
      else if (k === 'hide') { LS.set('osCastHidden', '1'); btn.remove(); close(); } else if (k === 'close') close();
    });
    document.body.appendChild(bg);
  }

  // Keep the screen awake while showing on a TV.
  if (isTV && navigator.wakeLock) { var lock = function () { navigator.wakeLock.request('screen').catch(function () {}); }; lock(); document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'visible') lock(); }); }
})();

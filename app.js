/* Shell of an encrypted static site. Everything is fetched relative to this page, decrypted with WebCrypto and
   rendered in place. Routes look like  #/dir/page.html  or  #/dir/page.html#anchor . */
(function () {
  'use strict';
  var LS = 'pa.key.';
  var PIXEL = 'data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==';
  /* an empty picture of the final size keeps the layout still while the real one is fetched */
  function holder(img) {
    var w = parseInt(img.getAttribute('width'), 10), h = parseInt(img.getAttribute('height'), 10);
    return w > 0 && h > 0 ? 'data:image/svg+xml,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" width="' + w + '" height="' + h + '"/>') : PIXEL;
  }
  var enc = new TextEncoder(), dec = new TextDecoder();
  var M = null, key = null, index = null, cur = null, seq = 0;
  var blobUrls = new Map(), texts = new Map(), tracked = [], styleKeys = '', observer = null, saveTimer = 0;
  var $ = function (id) { return document.getElementById(id); };

  function hex(b) { var s = ''; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; }
  function unhex(s) { var b = new Uint8Array(s.length / 2); for (var i = 0; i < b.length; i++) b[i] = parseInt(s.substr(2 * i, 2), 16); return b; }
  function lsGet(k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } }
  function lsSet(k, v) { try { window.localStorage.setItem(k, v); } catch (e) { /* private mode: ask again next time */ } }
  function lsClear() {
    try { var ls = window.localStorage, del = [], i; for (i = 0; i < ls.length; i++) if (ls.key(i).indexOf(LS) === 0) del.push(ls.key(i)); del.forEach(function (k) { ls.removeItem(k); }); } catch (e) { /* nothing stored */ }
  }

  /* ---------- key derivation ----------
     secret_0 = UTF-8(NFKC(trimmed passphrase))
     secret_(i+1) = PBKDF2-HMAC-SHA256(password = secret_i, salt = salt || uint32_be(i), iterations, 32 bytes), i = 0 .. rounds-1
     key = secret_rounds (AES-256-GCM). The same chain is in tools/encrypt_site.py. */
  /*KDF-BEGIN*/
  async function deriveKey(pass, salt, rounds, iterations, onRound) {
    var secret = new TextEncoder().encode(pass.trim().normalize('NFKC'));
    for (var i = 0; i < rounds; i++) {
      var s = new Uint8Array(salt.length + 4);
      s.set(salt); new DataView(s.buffer).setUint32(salt.length, i);
      var k = await crypto.subtle.importKey('raw', secret, 'PBKDF2', false, ['deriveBits']);
      secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: s, iterations: iterations }, k, 256));
      if (onRound) onRound(i + 1, rounds);
    }
    return secret;
  }
  /*KDF-END*/

  /* blob = nonce (12 bytes) || AES-256-GCM ciphertext and tag; the additional data is the blob's name */
  async function open(k, buf, aad) {
    var b = new Uint8Array(buf);
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: enc.encode(aad) }, k, b.subarray(12));
  }
  function inflate(buf) { return new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('deflate'))).arrayBuffer(); }
  function blobPath(name) { return 'd/' + name.slice(0, 2) + '/' + name.slice(2) + '.bin'; }
  async function fetchBlob(name) {
    var r = await fetch(blobPath(name));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.arrayBuffer();
  }
  async function getBytes(path) {
    var e = index.files[path];
    if (!e) throw new Error('not found');
    var buf = await open(key, await fetchBlob(e[0]), e[0]);
    return e[1] ? inflate(buf) : buf;
  }
  function getText(path) {
    if (!texts.has(path)) texts.set(path, getBytes(path).then(function (b) { return dec.decode(b); }));
    return texts.get(path);
  }
  var MIME = { html: 'text/html', css: 'text/css', js: 'text/javascript', csv: 'text/csv', json: 'application/json', txt: 'text/plain', svg: 'image/svg+xml',
    jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', ico: 'image/x-icon', pdf: 'application/pdf' };
  function ext(path) { var m = /\.([a-z0-9]+)$/i.exec(path); return m ? m[1].toLowerCase() : ''; }
  function blobUrl(path) {
    if (!blobUrls.has(path)) blobUrls.set(path, getBytes(path).then(function (b) {
      return URL.createObjectURL(new Blob([b], { type: MIME[ext(path)] || 'application/octet-stream' }));
    }));
    return blobUrls.get(path);
  }
  function revokeAll() { blobUrls.forEach(function (p) { p.then(function (u) { URL.revokeObjectURL(u); }, function () {}); }); blobUrls.clear(); }

  /* ---------- paths and routes ---------- */
  function isExternal(raw) { return /^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.charAt(0) === '/'; }
  function resolve(base, rel) {
    var u = new URL(rel, 'http://x/' + base.split('/').map(encodeURIComponent).join('/'));
    var p = decodeURIComponent(u.pathname.slice(1));
    if (p === '' || p.slice(-1) === '/') p += 'index.html';
    return { path: p, frag: u.hash.slice(1) };
  }
  function makeHash(path, frag) { return '#/' + path.split('/').map(encodeURIComponent).join('/') + (frag ? '#' + frag : ''); }
  function parseHash(h) {
    if (h.indexOf('#/') !== 0) return { path: index.home, frag: h.slice(1) };
    var s = h.slice(2), i = s.indexOf('#'), p = i < 0 ? s : s.slice(0, i);
    try { p = decodeURIComponent(p); } catch (e) { /* keep as typed */ }
    if (p === '' || p.slice(-1) === '/') p += 'index.html';
    return { path: p, frag: i < 0 ? '' : s.slice(i + 1) };
  }
  /* where a link leads: null for an external link, else {path, frag} */
  function linkTarget(raw, base) {
    if (raw == null) return null;
    raw = raw.trim();
    if (raw.indexOf('#/') === 0) return parseHash(raw);
    if (raw.charAt(0) === '#') return { path: base, frag: raw.slice(1) };
    if (raw === '' || isExternal(raw)) return null;
    return resolve(base, raw);
  }
  function assetPath(raw, base) {
    if (!raw || /^(data|blob):/i.test(raw) || raw.charAt(0) === '#' || isExternal(raw)) return null;
    var p = resolve(base, raw).path;
    return index.files[p] ? p : null;
  }

  /* ---------- rewriting a decrypted page ---------- */
  function rewriteLinks(root, base) {
    root.querySelectorAll('a[href], area[href]').forEach(function (a) {
      var raw = a.getAttribute('href');
      if (raw.indexOf('#/') === 0) return;
      var t = linkTarget(raw, base);
      if (t) a.setAttribute('href', makeHash(t.path, t.frag));
    });
  }
  async function cssUrls(css, base) {
    var re = /url\(\s*(['"]?)([^'")]+)\1\s*\)/g, m, jobs = [];
    while ((m = re.exec(css))) { var p = assetPath(m[2], base); if (p) jobs.push(blobUrl(p).then((function (full) { return function (u) { return [full, 'url("' + u + '")']; }; })(m[0]))); }
    (await Promise.all(jobs)).forEach(function (j) { css = css.split(j[0]).join(j[1]); });
    return css;
  }
  /* :target cannot match inside a route, so the anchor element gets a class instead */
  async function sheet(path) { return cssUrls((await getText(path)).replace(/:target\b/g, ':is(:target,.pa-target)'), path); }
  function prepMedia(root, base) {
    root.querySelectorAll('img[src], img[srcset], source[srcset], source[src], video[poster], image').forEach(function (el) {
      var p;
      if (el.localName === 'image') { p = assetPath(el.getAttribute('href') || el.getAttribute('xlink:href'), base); if (p) { el.removeAttribute('xlink:href'); el.removeAttribute('href'); el.setAttribute('data-pa-href', p); } return; }
      if (el.hasAttribute('poster') && (p = assetPath(el.getAttribute('poster'), base))) { el.removeAttribute('poster'); el.setAttribute('data-pa-poster', p); }
      if (el.hasAttribute('src') && (p = assetPath(el.getAttribute('src'), base))) {
        el.setAttribute('data-pa-src', p);
        if (el.localName === 'img') el.setAttribute('src', holder(el)); else el.removeAttribute('src');
      }
      if (el.hasAttribute('srcset')) {
        var parts = el.getAttribute('srcset').split(',').map(function (c) {
          var t = c.trim().split(/\s+/), q = assetPath(t[0], base); return q ? [q, t.slice(1).join(' ')] : null;
        }).filter(Boolean);
        el.removeAttribute('srcset');
        if (parts.length) el.setAttribute('data-pa-srcset', JSON.stringify(parts));
      }
    });
  }
  function loadMedia(el) {
    var none = function () {}, v;
    if ((v = el.getAttribute('data-pa-src'))) { el.removeAttribute('data-pa-src'); el.removeAttribute('loading'); blobUrl(v).then(function (u) { el.src = u; }, none); }
    if ((v = el.getAttribute('data-pa-poster'))) { el.removeAttribute('data-pa-poster'); blobUrl(v).then(function (u) { el.poster = u; }, none); }
    if ((v = el.getAttribute('data-pa-href'))) { el.removeAttribute('data-pa-href'); blobUrl(v).then(function (u) { el.setAttribute('href', u); }, none); }
    if ((v = el.getAttribute('data-pa-srcset'))) {
      el.removeAttribute('data-pa-srcset');
      var parts = JSON.parse(v);
      Promise.all(parts.map(function (p) { return blobUrl(p[0]); })).then(function (us) {
        el.setAttribute('srcset', us.map(function (u, i) { return u + (parts[i][1] ? ' ' + parts[i][1] : ''); }).join(', '));
      }, none);
    }
  }
  var PENDING = '[data-pa-src], [data-pa-srcset], [data-pa-poster], [data-pa-href]';
  function watchMedia(root) {
    if (observer) observer.disconnect();
    observer = 'IntersectionObserver' in window ? new IntersectionObserver(function (es) {
      es.forEach(function (e) { if (e.isIntersecting) { observer.unobserve(e.target); loadMedia(e.target); } });
    }, { rootMargin: '700px 0px' }) : null;
    root.querySelectorAll(PENDING).forEach(function (el) {
      /* pictures marked lazy wait until they come near the viewport; the rest load at once */
      if (observer && el.getAttribute('loading') === 'lazy') observer.observe(el); else loadMedia(el);
    });
  }
  function loadAllMedia() { document.querySelectorAll(PENDING).forEach(loadMedia); }

  /* ---------- running the page's own scripts ---------- */
  function forget() { tracked.forEach(function (t) { t[0].removeEventListener(t[1], t[2], t[3]); }); tracked = []; }
  function runScript(code, label) {
    /* listeners that a script puts on window, document or <html> outlive the page body; note them so the next render can remove them */
    var add = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (t, f, o) {
      if (this === window || this === document || this === document.documentElement) tracked.push([this, t, f, o]);
      return add.call(this, t, f, o);
    };
    try { (0, eval)(code + '\n//# sourceURL=pa-script-' + label + '.js'); }
    catch (e) { console.error(e); }
    finally { EventTarget.prototype.addEventListener = add; }
  }

  /* ---------- rendering ---------- */
  function setStyles(list) {
    var k = JSON.stringify(list.map(function (s) { return s[0]; }));
    if (k === styleKeys) return;
    var old = document.head.querySelectorAll('style[data-pa-page]');
    list.forEach(function (s) { var e = document.createElement('style'); e.setAttribute('data-pa-page', ''); e.textContent = s[1]; document.head.appendChild(e); });
    old.forEach(function (e) { e.remove(); });
    styleKeys = k;
  }
  function chrome() {
    var gate = $('pa-css'); if (gate) gate.disabled = true;
    if (!$('pa-style')) {
      var s = document.createElement('style'); s.id = 'pa-style';
      s.textContent = '#pa-lock{position:fixed;right:8px;bottom:8px;z-index:2147483000;margin:0;padding:5px 9px;font:12px/1.2 system-ui,sans-serif;color:#333;background:rgba(255,255,255,.9);' +
        'border:1px solid rgba(120,120,120,.6);border-radius:4px;text-decoration:underline;cursor:pointer;opacity:.65}#pa-lock:hover,#pa-lock:focus{opacity:1}' +
        '@media (prefers-color-scheme:dark){#pa-lock{color:#ddd;background:rgba(30,30,30,.9)}}@media print{#pa-lock{display:none}}' +
        '.pa-note{max-width:40em;margin:3em auto;padding:0 1em;font:16px/1.5 system-ui,sans-serif}.pa-view{margin:0;padding:1em;font:14px/1.5 system-ui,sans-serif}.pa-view img{max-width:100%;height:auto}';
      document.head.appendChild(s);
    }
    var b = document.createElement('button'); b.type = 'button'; b.id = 'pa-lock'; b.textContent = 'Lock'; b.title = 'Forget the key on this device';
    document.body.appendChild(b);
  }
  function plainBody(cls, title) {
    forget(); setStyles([]);
    var b = document.createElement('body'); b.className = cls;
    document.documentElement.className = ''; document.title = title; document.body = b; chrome();
    return b;
  }
  function note(text) {
    var b = plainBody('pa-note', 'Private archive'), p = document.createElement('p'), q = document.createElement('p'), a = document.createElement('a');
    p.textContent = text; a.href = makeHash(index ? index.home : 'index.html', ''); a.textContent = 'Start page'; q.appendChild(a);
    b.insertBefore(q, b.firstChild); b.insertBefore(p, b.firstChild);
  }
  async function renderAsset(path, my) {
    var e = ext(path), el;
    if (/^(jpe?g|png|gif|webp|avif|svg)$/.test(e)) { el = document.createElement('img'); el.alt = ''; el.src = await blobUrl(path); }
    else if (/^(csv|txt|json|css|js)$/.test(e)) { el = document.createElement('pre'); el.textContent = await getText(path); }
    else { el = document.createElement('a'); el.href = await blobUrl(path); el.download = path.split('/').pop(); el.textContent = 'Download'; }
    if (my !== seq) return;
    plainBody('pa-view', path.split('/').pop()).insertBefore(el, document.body.firstChild);
  }
  async function renderPage(path, my) {
    var doc = new DOMParser().parseFromString(await getText(path), 'text/html');
    var styles = [], scripts = [], jobs = [];
    doc.querySelectorAll('link[rel~="stylesheet"][href], head style').forEach(function (el) {
      if (el.localName === 'style') { jobs.push(cssUrls(el.textContent, path).then(function (c) { return ['inline:' + el.textContent, c]; })); return; }
      var p = assetPath(el.getAttribute('href'), path);
      if (p) jobs.push(sheet(p).then(function (c) { return ['file:' + p, c]; }));
    });
    doc.querySelectorAll('script').forEach(function (el) {
      var type = (el.getAttribute('type') || '').toLowerCase();
      if (type && type !== 'module' && !/(java|ecma)script/.test(type)) return;   /* data blocks stay in the page */
      if (el.hasAttribute('src')) { var p = assetPath(el.getAttribute('src'), path); if (p) scripts.push(getText(p)); }
      else scripts.push(Promise.resolve(el.textContent));
      el.remove();
    });
    doc.querySelectorAll('[style*="url("]').forEach(function (el) {
      jobs.push(cssUrls(el.getAttribute('style'), path).then(function (c) { el.setAttribute('style', c); return null; }));
    });
    styles = (await Promise.all(jobs)).filter(Boolean);
    scripts = await Promise.all(scripts);
    if (my !== seq) return;
    rewriteLinks(doc, path); prepMedia(doc, path);
    forget();
    var root = document.documentElement, src = doc.documentElement;
    root.className = src.className; root.lang = src.lang || '';
    document.title = doc.title;
    setStyles(styles);
    document.body = document.adoptNode(doc.body);
    chrome();
    scripts.forEach(function (code, i) { runScript(code, i); });
    rewriteLinks(document.body, path);   /* links that the scripts wrote */
    watchMedia(document.body);
  }
  function mark(frag) {
    document.querySelectorAll('.pa-target').forEach(function (e) { e.classList.remove('pa-target'); });
    if (!frag) return null;
    var id = frag; try { id = decodeURIComponent(frag); } catch (e) { /* keep */ }
    var el = document.getElementById(id) || document.getElementsByName(id)[0] || null;
    if (el) el.classList.add('pa-target');
    return el;
  }
  function saveScroll() {
    if (!cur) return;
    try { history.replaceState({ pa: 1, x: window.scrollX, y: window.scrollY }, ''); } catch (e) { /* rate limit */ }
  }
  async function route(state) {
    var t = parseHash(location.hash), my = ++seq, fresh = !cur || cur.path !== t.path;
    if (fresh) {
      document.documentElement.classList.add('pa-busy');
      try {
        if (!index.files[t.path]) note('Page not found.');
        else if (ext(t.path) === 'html' || ext(t.path) === 'htm') await renderPage(t.path, my);
        else await renderAsset(t.path, my);
      } catch (e) { console.error(e); if (my === seq) note('This page could not be loaded. Check the connection and try again.'); }
      if (my !== seq) return;
      document.documentElement.classList.remove('pa-busy');
      cur = { path: t.path };
    }
    /* a new page and a restored position appear at once; a jump inside the page scrolls as the page's own CSS says */
    var el = mark(t.frag), how = fresh || (state && state.pa) ? 'instant' : 'auto';
    if (state && state.pa) window.scrollTo({ left: state.x || 0, top: state.y || 0, behavior: how });
    else if (el) el.scrollIntoView({ behavior: how });
    else window.scrollTo({ left: 0, top: 0, behavior: how });
    saveScroll();
  }
  function go(path, frag) { saveScroll(); history.pushState(null, '', makeHash(path, frag)); route(null); }
  async function download(path, name) {
    var a = document.createElement('a'); a.href = await blobUrl(path); a.download = name || path.split('/').pop();
    document.body.appendChild(a); a.click(); a.remove();
  }

  function listen() {
    try { history.scrollRestoration = 'manual'; } catch (e) { /* old browser */ }
    window.addEventListener('popstate', function (e) { if (key) route(e.state); });
    window.addEventListener('scroll', function () { clearTimeout(saveTimer); saveTimer = setTimeout(saveScroll, 150); }, { passive: true });
    window.addEventListener('beforeprint', loadAllMedia);
    window.addEventListener('pagehide', function (e) { if (!e.persisted) revokeAll(); });
    document.addEventListener('click', function (e) {
      if (!key || !cur || !e.target.closest) return;
      if (e.target.closest('#pa-lock')) { lsClear(); revokeAll(); location.reload(); return; }
      var a = e.target.closest('a[href]');
      if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      if (a.target && a.target !== '_self') return;
      var t = linkTarget(a.getAttribute('href'), cur.path);
      if (!t) return;
      e.preventDefault();
      if (a.hasAttribute('download') && index.files[t.path]) download(t.path, a.getAttribute('download'));
      else go(t.path, t.frag);
    });
  }

  /* ---------- the gate ---------- */
  async function tryKey(raw) {
    var k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    await open(k, unhex(M.check), 'check');   /* throws on a wrong key */
    return k;
  }
  async function start(k) {
    key = k;
    index = JSON.parse(dec.decode(await inflate(await open(key, await fetchBlob(M.index), M.index))));
    await route(history.state);
  }
  function fail(text) { var e = $('pa-error'); e.textContent = text; e.hidden = false; }
  function showGate() {
    var form = $('pa-form'), input = $('pa-pass'), bar = $('pa-bar'), prog = $('pa-progress');
    form.hidden = false; input.focus();
    form.addEventListener('submit', async function (ev) {
      ev.preventDefault();
      if (input.disabled || !input.value) return;
      input.disabled = true; $('pa-go').disabled = true; $('pa-error').hidden = true;
      prog.hidden = false; bar.style.width = '0';
      try {
        var raw = await deriveKey(input.value, unhex(M.kdf.salt), M.kdf.rounds, M.kdf.iterations, function (i, n) {
          bar.style.width = (100 * i / n) + '%'; prog.setAttribute('aria-valuenow', String(Math.round(100 * i / n)));
        });
        var k;
        try { k = await tryKey(raw); } catch (e) { k = null; }
        if (!k) { fail('Wrong passphrase'); input.value = ''; }
        else { lsClear(); lsSet(LS + M.kdf.salt, hex(raw)); await start(k); return; }
      } catch (e) { console.error(e); fail('Could not open the archive. Check the connection and try again.'); }
      prog.hidden = true; input.disabled = false; $('pa-go').disabled = false; input.focus();
    });
  }
  async function boot() {
    listen();
    if (!window.crypto || !crypto.subtle || !window.DecompressionStream) {
      $('pa-form').hidden = true;
      fail(window.isSecureContext === false ? 'This page works only over https (or on localhost).' : 'This browser is too old to open the archive.');
      return;
    }
    try {
      var r = await fetch('manifest.json', { cache: 'no-cache' });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      M = await r.json();
    } catch (e) { fail('Could not load the archive. Check the connection and reload.'); return; }
    var stored = lsGet(LS + M.kdf.salt), k = null;
    if (stored) { try { k = await tryKey(unhex(stored)); } catch (e) { lsClear(); } }
    if (k) { try { await start(k); return; } catch (e) { console.error(e); key = null; fail('Could not open the archive. Check the connection and reload.'); return; } }
    showGate();
  }
  boot();
})();

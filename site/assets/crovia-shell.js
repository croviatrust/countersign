/* ============================================================
   CROVIA · shared shell behaviors
   - nav burger toggle, dropdown close-on-outside-click
   - hourly polling of /api/registry/stats for the status pill
   - tiny copy-to-clipboard helper (window.cvCopy)
   - tiny toast helper          (window.cvToast)

   Pages opt-in by including a `.cv-nav-status` element with
   `<span class="dot"></span><span data-cv-status></span>`.
   Pages without a status pill silently skip the polling.
   ============================================================ */
(function () {
  "use strict";

  var ORIGIN_REGISTRY = "https://registry.croviatrust.com";
  var ORIGIN_PUBLIC   = "https://croviatrust.com";

  var IS_CROVIA_ROOT = (location.hostname === "croviatrust.com" || location.hostname === "www.croviatrust.com");
  var STATS_URL      = IS_CROVIA_ROOT ? "/api/registry/stats" : ORIGIN_PUBLIC + "/api/registry/stats";

  // ---- toast ----
  function ensureToast() {
    var t = document.getElementById("cv-toast");
    if (!t) {
      t = document.createElement("div");
      t.id = "cv-toast";
      t.className = "cv-toast";
      document.body.appendChild(t);
    }
    return t;
  }
  function toast(msg) {
    var t = ensureToast();
    t.textContent = msg;
    t.classList.add("is-on");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.classList.remove("is-on"); }, 1400);
  }
  window.cvToast = toast;

  // ---- copy ----
  async function copy(text, label) {
    if (!text) return;
    try { await navigator.clipboard.writeText(text); toast((label || "copied") + " ✓"); }
    catch { toast("copy failed"); }
  }
  window.cvCopy = copy;

  // ---- nav: burger ----
  document.addEventListener("click", function (e) {
    var burger = e.target.closest("[data-cv-burger]");
    if (burger) {
      var links = document.getElementById("cv-nav-links");
      if (links) {var open=links.classList.toggle("is-open");burger.setAttribute("aria-expanded",String(open));burger.setAttribute("aria-controls","cv-nav-links");}
      return;
    }
    // close 'More' dropdown when clicking outside
    var more = document.querySelector(".cv-nav-more.is-open");
    if (more && !more.contains(e.target)){more.classList.remove("is-open");var control=more.querySelector("[data-cv-more]");if(control)control.setAttribute("aria-expanded","false");}
  });

  // ---- nav: more dropdown ----
  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-cv-more]");
    if (!btn) return;
    var p = btn.parentElement;
    if (p) {var open=p.classList.toggle("is-open");btn.setAttribute("aria-expanded",String(open));}
  });

  // ---- status pill ----
  function setPill(state, text) {
    var pill = document.getElementById("cv-nav-status");
    if (!pill) return;
    pill.classList.remove("is-ok", "is-warn", "is-down");
    if (state) pill.classList.add("is-" + state);
    var label = pill.querySelector("[data-cv-status]");
    if (label && text) label.textContent = text;
  }

  // ---- Read-only presentation health. HTTP success is not a valid data object. ----
  var Health = (function () {
    function object(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
    function number(v) { return typeof v === "number" && Number.isFinite(v) && v >= 0; }
    function time(v) { return typeof v === "string" && v !== "" ? Date.parse(v) : NaN; }
    function iso(v) { return Number.isFinite(time(v)) ? new Date(time(v)).toISOString().replace("T", " ").replace(".000Z", " UTC") : "Unavailable"; }
    function age(v, now) { var t = time(v); return Number.isFinite(t) && t <= now + 5*60000 ? Math.max(0, Math.floor((now-t)/60000)) : null; }
    function format(v) { return number(v) ? v.toLocaleString("en-US") : "Unavailable"; }
    function validLatest(v) {
      var s = object(v) && v.latest_sheet;
      return object(s) && Number.isSafeInteger(v.latest_epoch) && v.latest_epoch >= 0 && s.epoch === v.latest_epoch &&
        Number.isSafeInteger(s.snapshots) && s.snapshots >= 0 && Number.isSafeInteger(s.negative) && s.negative >= 0 && s.negative <= s.snapshots &&
        number(v.epochs) && number(v.anchored_epochs) && v.anchored_epochs <= v.epochs && number(v.negative_snapshots_total) &&
        Number.isFinite(time(s.epoch_start)) && Number.isFinite(time(s.epoch_end)) && time(s.epoch_end) > time(s.epoch_start);
    }
    function classify(v, now) {
      now = now == null ? Date.now() : now;
      var empty = {state: "unavailable", label: "Data unavailable", reason: "The latest summary could not be read as a valid object.", observed: "Unavailable", epoch: "Unavailable", generated: "Unavailable"};
      if (!validLatest(v)) return empty;
      var s=v.latest_sheet, st=object(v.status)?v.status:null, o=st&&object(st.observation)?st.observation:null;
      var fresh=[age(s.epoch_end,now),age(v.generated_at,now),age(st&&st.as_of,now),age(o&&o.last_observed_at,now)];
      var state="unknown", reason="Freshness cannot be established; a missing timestamp or operator status is not a live check.";
      if (fresh.some(function(a){return a!==null&&a>=120;}) || (st&&st.state==="stale")) {state="stale";reason="Observation or publication is overdue. Unobserved hours contribute no silence.";}
      else if (fresh.some(function(a){return a===null;})) { /* unknown */ }
      else if (st.state==="degraded" || s.snapshots===0) {state="degraded";reason=s.snapshots===0?"The latest epoch has no observations. No additional silence is established by an empty epoch.":"The operator reports reduced coverage or pending work.";}
      else if (st.state==="ok" && s.snapshots>0) {state="ok";reason="Recent observations and publication timestamps; independent verification is separate.";}
      var labels={ok:"Recent observations",stale:"Observation delayed",degraded:"Observation degraded",unknown:"Freshness unknown"};
      return {state:state,label:labels[state],reason:reason,observed:iso(o&&o.last_observed_at),epoch:"#"+v.latest_epoch+" · "+iso(s.epoch_end),generated:iso(v.generated_at)};
    }
    async function read(response) {
      if(!response.ok) throw new Error("HTTP "+response.status);
      var body=await response.text();
      if(!body.trim()) throw new Error("Empty response");
      var v; try{v=JSON.parse(body);}catch(e){throw new Error("Invalid JSON response");}
      if(!object(v)) throw new Error("Expected a JSON object");
      return v;
    }
    function pulseValid(v) { return object(v) && object(v.ledger) && object(v.silence) && object(v.anchors) && [v.ledger.n_envelopes_total,v.silence.n_targets,v.silence.total_days,v.silence.median_silence_days,v.anchors.distinct_roots].every(number); }
    function text(id,value) { var el=document.getElementById(id);if(el)el.textContent=value; }
    function paint(id,h) { var el=document.getElementById(id);if(!el)return;el.dataset.state=h.state;el.textContent=h.label; }
    return {read:read,object:object,number:number,format:format,iso:iso,age:age,validLatest:validLatest,classify:classify,pulseValid:pulseValid,text:text,paint:paint};
  })();
  window.CroviaHealth=Health;

  var TACET_URL = IS_CROVIA_ROOT ? "/registry/data/tacet/latest.json" : ORIGIN_PUBLIC + "/registry/data/tacet/latest.json";
  async function probe() {
    var pill=document.getElementById("cv-nav-status");if(!pill)return;
    pill.setAttribute("role","status");
    try {
      var response=await fetch(TACET_URL,{cache:"no-store",headers:{Accept:"application/json"}});
      var t=await Health.read(response), h=Health.classify(t);
      setPill(h.state==="ok"?"ok":h.state==="unavailable"?"down":"warn",h.label+(Health.validLatest(t)?" · #"+t.latest_epoch:""));
      pill.title=h.reason+" Last observed: "+h.observed+". Latest epoch: "+h.epoch+".";
    } catch (e) {
      setPill("down","TACET data unavailable");pill.title="The summary could not be retrieved or parsed. No live status claimed.";
    }
  }

  probe();
  setInterval(probe, 60 * 1000);

  // ===== CroviaProof — reusable "every claim is provable" popover =====
  var Proof = (function () {
    var back = null, card = null, lastFocus = null;
    function esc(s) {
      return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
        return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
      });
    }
    function onKey(e) {
      if (!back || !back.classList.contains("is-on")) return;
      if (e.key === "Escape") { e.preventDefault(); close(); return; }
      if (e.key !== "Tab") return;
      var items = Array.from(card.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]),[tabindex]:not([tabindex="-1"])')).filter(function(el){return el.getClientRects().length > 0;});
      if (!items.length) { e.preventDefault(); card.focus(); return; }
      var first=items[0],last=items[items.length-1],active=document.activeElement;
      if (e.shiftKey && (active===first || !card.contains(active))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (active===last || !card.contains(active))) { e.preventDefault(); first.focus(); }
    }
    function ensure() {
      if (back) return;
      back = document.createElement("div");
      back.className = "cv-proof-backdrop";
      card = document.createElement("div");
      card.className = "cv-proof";
      card.setAttribute("role", "dialog");
      card.setAttribute("aria-modal", "true");
      card.setAttribute("aria-labelledby", "cv-proof-dialog-title");
      card.setAttribute("tabindex", "-1");
      back.appendChild(card);
      document.body.appendChild(back);
      back.addEventListener("click", function (e) { if (e.target === back) close(); });
      card.addEventListener("click", function (e) {
        var cp = e.target.closest("[data-proof-copy]");
        if (cp) { copy(cp.getAttribute("data-proof-copy"), "copied"); return; }
        if (e.target.closest("[data-proof-close]")) close();
      });
    }
    function rowHtml(r) {
      var k = r[0], v = r[1], o = r[2] || {};
      var cls = "cv-proof-v" + (o.mono ? " is-mono" : "") + (o.accent ? " is-accent" : "");
      var copyBtn = o.copy ? '<button class="cv-proof-copy" data-proof-copy="' + esc(o.copy === true ? v : o.copy) + '">copy</button>' : "";
      return '<div class="cv-proof-row"><div class="cv-proof-k">' + esc(k) + '</div>' +
             '<div class="' + cls + '">' + esc(v) + copyBtn + '</div></div>';
    }
    function open(data) {
      ensure();
      data = data || {};
      var rows = (data.rows || []).map(rowHtml).join("");
      var acts = (data.actions || []).map(function (a) {
        var c = "cv-proof-btn" + (a.primary ? " is-primary" : "");
        if (a.href) return '<a class="' + c + '" href="' + esc(a.href) + '"' + (a.external ? ' target="_blank" rel="noopener"' : "") + '>' + esc(a.label) + '</a>';
        return '<button class="' + c + '" data-proof-act>' + esc(a.label) + '</button>';
      }).join("");
      card.innerHTML =
        '<div class="cv-proof-head"><div><div class="cv-proof-eyebrow">Cryptographic proof</div>' +
        '<div class="cv-proof-title" id="cv-proof-dialog-title">' + esc(data.title || "Signed observation") + '</div>' +
        (data.subtitle ? '<div class="cv-proof-sub">' + esc(data.subtitle) + '</div>' : "") + '</div>' +
        '<button class="cv-proof-x" data-proof-close aria-label="Close">&times;</button></div>' +
        '<div class="cv-proof-rows">' + rows + '</div>' +
        (acts ? '<div class="cv-proof-actions">' + acts + '</div>' : "");
      // wire button-style actions (onClick)
      (data.actions || []).forEach(function (a, i) {
        if (a.onClick && !a.href) {
          var btns = card.querySelectorAll("[data-proof-act]");
          if (btns[i]) btns[i].addEventListener("click", a.onClick);
        }
      });
      lastFocus = document.activeElement;
      back.classList.add("is-on");
      document.addEventListener("keydown", onKey);
      var x = card.querySelector("[data-proof-close]"); if (x) x.focus();
    }
    function close() {
      if (!back) return;
      back.classList.remove("is-on");
      document.removeEventListener("keydown", onKey);
      if (lastFocus && lastFocus.focus) lastFocus.focus();
    }
    return { open: open, close: close };
  })();
  window.CroviaProof = Proof;

  // ---- nav v2: unify registry pages with homepage verbs ----
  (function injectNavV2() {
    var el = document.getElementById('cv-nav-links');
    if (!el || el.getAttribute('data-nav-v2') === '1') return;
    // The mirror host serves the registry at its root: normalise so both hosts light up the same item.
    var p = location.pathname;
    if (location.hostname === 'registry.croviatrust.com' && p.indexOf('/registry/') !== 0) p = '/registry' + (p === '/' ? '/' : p);
    function isActive(href) {
      if (href === 'https://croviatrust.com/') return p === '/' || p === '/index.html';
      if (href === '/registry/seal/verify/') return p.indexOf('/registry/seal/verify') === 0;
      if (href === '/registry/seal/log/') return p.indexOf('/registry/seal/log') === 0;
      if (href === '/registry/seal/') return p.indexOf('/registry/seal') === 0 && p.indexOf('/registry/seal/verify') !== 0 && p.indexOf('/registry/seal/log') !== 0;
      if (href === '/registry/lacuna/') return p.indexOf('/registry/lacuna') === 0;
      if (href === '/registry/tacet/') return p.indexOf('/registry/tacet') === 0;
      if (href === '/registry/') return p === '/registry/' || p === '/registry/index.html';
      if (href === '/registry/embed/') return p.indexOf('/registry/embed') === 0;
      if (href === '/m/') return p.indexOf('/m/') === 0;
      if (href === '/agents/') return p.indexOf('/agents') === 0;
      return false;
    }
    function a(href, label, ext) {
      var cls = isActive(href) ? ' class="is-active"' : '';
      var extAttr = ext ? ' target="_blank" rel="noopener"' : '';
      return '<a href="' + href + '"' + cls + extAttr + '>' + label + '</a>';
    }
    el.innerHTML =
      a('/registry/tacet/', 'TACET') +
      a('/registry/lacuna/', 'LACUNA') +
      a('/registry/seal/', 'Seal') +
      a('/registry/seal/verify/', 'Verify') +
      a('/registry/', 'Registry') +
      a('/agents/', 'For agents') +
      a('https://causari.dev', 'Causari &#8599;', true) +
      '<div class="cv-nav-more">' +
      '<button class="cv-nav-more-btn" data-cv-more aria-expanded="false">More' +
      '<svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 4.5l3 3 3-3"/></svg></button>' +
      '<div class="cv-nav-dropdown">' +
      '<a href="https://croviatrust.com/#ecosystem">Crovia ecosystem</a>' +
      '<a href="https://croviatrust.com/m/">Model records &#8599;</a>' +
      '<a href="https://croviatrust.com/report/">Silence Report &#8599;</a>' +
      '<a href="/registry/explore/">Evidence Explorer</a>' +
      '<a href="/registry/compliance/">Compliance Hub</a>' +
      '<a href="/registry/api/">Data &amp; API</a>' +
      '<a href="/registry/embed/hf.html">Hugging Face overlay</a>' +
      '<a href="/registry/embed/silence.html">Silence Index embed</a>' +
      '<a href="https://croviatrust.com/#ledger">How it works</a>' +
      '<a href="https://croviatrust.com/#archive">2026 archive</a>' +
      '<a href="https://croviatrust.com/whitepaper.html">Whitepaper</a>' +
      '<a href="https://croviatrust.com/#about">Forensic &amp; EU AI Act</a>' +
      '<a href="https://croviatrust.com/#sustain">Sustain</a>' +
      '<div class="sep"></div>' +
      '<a href="https://croviatrust.com/proof.html">Archive ledger seal</a>' +
      '<a href="/registry/seal/log/">Seal Transparency Log</a>' +
      '<a href="/registry/seal/spec/">Seal spec</a>' +
      '<a href="/registry/tacet/spec/">TACET spec &amp; PNX</a>' +
      '<a href="https://datatracker.ietf.org/doc/draft-crovia-tacet/" target="_blank" rel="noopener">IETF drafts &#8599;</a>' +
      '<a href="/press/">Press kit</a>' +
      '<a href="https://github.com/croviatrust" target="_blank" rel="noopener">GitHub &#8599;</a>' +
      '<a href="mailto:info@croviatrust.com">Contact &#9993;</a>' +
      '</div></div>';
    el.setAttribute('data-nav-v2', '1');
  })();
})();

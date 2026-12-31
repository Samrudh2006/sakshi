/* system.js - shared motion for the twelve pages. No library.
   The served HTML is the source of truth: every figure is in the DOM at its real
   value, and every section is visible, before this file does anything.
   Hiding is opt-in: this script arms the page, and a safety timer reveals what is on
   screen when it fires, so a stalled frame never shows a half-faded block. What is below
   the fold is left to the observers, so its stagger still plays when a reader reaches it. */
(function () {
  document.documentElement.classList.add('js');
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduce || !('IntersectionObserver' in window)) return;

  var root = document.documentElement;
  root.classList.add('mo-armed');

  var EASE = 'cubic-bezier(.2,.6,.2,1)';
  var armed = [];        /* elements that hide until revealed */
  var bars = [];         /* {el, width} */
  var terminals = [];    /* {el, full, height} */
  var rules = [];        /* rules that draw themselves */

  function reveal(el) { if (el) el.classList.add('in'); }
  function watch(el, fn) {
    var io = new IntersectionObserver(function (es) {
      es.forEach(function (e) {
        if (!e.isIntersecting) return;
        io.unobserve(e.target);
        fn(e.target);
      });
    }, { rootMargin: '0px 0px -8% 0px', threshold: 0.06 });
    io.observe(el);
  }
  function fmt(v, dec, group) {
    var s = dec ? v.toFixed(dec) : String(Math.round(v));
    if (group) s = s.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    return s;
  }

  /* 1. hero headline, word by word */
  var h1 = document.querySelector('h1');
  if (h1 && h1.innerHTML.indexOf('<') < 0) {
    var words = h1.textContent.split(/(\s+)/), out = '', n = 0;
    for (var i = 0; i < words.length; i++) {
      if (/^\s+$/.test(words[i]) || !words[i]) { out += words[i]; continue; }
      out += '<span class="mo-w" style="transition-delay:' + Math.min(n * 24, 240) + 'ms">' + words[i] + '</span>';
      n++;
    }
    h1.innerHTML = out;
    var ws = h1.querySelectorAll('.mo-w');
    for (var w = 0; w < ws.length; w++) armed.push(ws[w]);
    requestAnimationFrame(function () { for (var j = 0; j < ws.length; j++) reveal(ws[j]); });
  }

  /* 2. hero rows stagger after the headline */
  var heroRows = document.querySelector('[data-mo="hero-rows"]');
  if (heroRows) {
    var kids = heroRows.children;
    for (var k = 0; k < kids.length; k++) {
      kids[k].classList.add('mo-row');
      kids[k].style.transitionDelay = (200 + k * 55) + 'ms';
      armed.push(kids[k]);
    }
    setTimeout(function () { for (var k2 = 0; k2 < kids.length; k2++) reveal(kids[k2]); }, 60);
  }

  /* 3. figures: they settle, they are never rewritten.
     A digit-by-digit replay was tried and removed: in a screenshot, a print, or
     any stalled frame it can leave a wrong number on screen, and a wrong figure
     is worse than a still one. The served value is the only value. */
  /* figures are never hidden and never faded: a number that is only legible
     once an animation has finished is a number a screenshot can lose. */
  var cs = document.querySelectorAll('[data-count]');
  for (var c2 = 0; c2 < cs.length; c2++) cs[c2].classList.add('mo-fig-static');

  /* 4. bars grow to their measured width */
  var bs = document.querySelectorAll('[data-bar]');
  for (var b2 = 0; b2 < bs.length; b2++) {
    (function (el) {
      var width = el.getAttribute('data-bar') + '%';
      bars.push({ el: el, width: width });
      watch(el, function () {
        el.style.transition = 'none';
        el.style.width = '0%';
        requestAnimationFrame(function () {
          el.style.transition = 'width .45s ' + EASE;
          el.style.width = width;
        });
      });
    })(bs[b2]);
  }

  /* 5. evidence rows in sequence, source column last */
  var rowBlocks = document.querySelectorAll('[data-mo="rows"]');
  for (var r = 0; r < rowBlocks.length; r++) {
    (function (tbl) {
      var rows = tbl.querySelectorAll('tbody tr');
      for (var i2 = 0; i2 < rows.length; i2++) {
        rows[i2].classList.add('mo-row');
        rows[i2].style.transitionDelay = (i2 * 45) + 'ms';
        armed.push(rows[i2]);
      }
      var src = tbl.querySelectorAll('tbody td:last-child');
      for (var s2 = 0; s2 < src.length; s2++) {
        src[s2].classList.add('mo-row');
        src[s2].style.transitionDelay = (rows.length * 45 + 80) + 'ms';
        armed.push(src[s2]);
      }
      watch(tbl, function () {
        var all = tbl.querySelectorAll('.mo-row');
        for (var a = 0; a < all.length; a++) reveal(all[a]);
      });
    })(rowBlocks[r]);
  }

  /* 6. numbered steps, left to right */
  var steps = document.querySelector('[data-mo="steps"]');
  if (steps) {
    var li = steps.children;
    for (var s = 0; s < li.length; s++) {
      li[s].classList.add('mo-row');
      li[s].style.transitionDelay = (s * 90) + 'ms';
      armed.push(li[s]);
    }
    watch(steps, function () { for (var s3 = 0; s3 < li.length; s3++) reveal(li[s3]); });
  }

  /* 7. terminal types its own output, height reserved first */
  var ts = document.querySelectorAll('[data-mo="type"]');
  for (var t2 = 0; t2 < ts.length; t2++) {
    (function (pre) {
      var full = pre.textContent;
      terminals.push({ el: pre, full: full });
      watch(pre, function () {
        /* fractional, not offsetHeight: rounding to a whole pixel here is what
           shifts everything below the terminal by 1px once typing starts. */
        var h = pre.getBoundingClientRect().height;
        pre.style.minHeight = h + 'px';
        var i3 = 0, STEP = 9;
        pre.textContent = '';
        (function tick() {
          if (i3 >= full.length) { pre.textContent = full; return; }
          i3 = Math.min(full.length, i3 + 3);
          pre.textContent = full.slice(0, i3);
          setTimeout(tick, STEP);
        })();
      });
    })(ts[t2]);
  }

  /* 8. comparison sweep on our own column */
  var sw = document.querySelectorAll('[data-mo="sweep"]');
  for (var w2 = 0; w2 < sw.length; w2++) {
    (function (cell) {
      cell.classList.add('mo-sweep');
      watch(cell, function () { cell.classList.add('in'); });
    })(sw[w2]);
  }

  /* 9. any other section: one reveal, once */
  var secs = document.querySelectorAll('section');
  for (var q = 0; q < secs.length; q++) {
    var sec = secs[q];
    if (sec.classList.contains('hero')) continue;
    if (sec.querySelector('[data-mo="rows"],[data-mo="steps"],[data-mo="type"],[data-count],[data-bar],[data-mo="sweep"]')) continue;
    sec.classList.add('mo');
    armed.push(sec);
    watch(sec, function (el) { reveal(el); });
  }


  /* 12. rules draw themselves once, in place */
  var rl = document.querySelectorAll('hr.sys-rule');
  for (var ri = 0; ri < rl.length; ri++) {
    (function (hr) {
      hr.classList.add('mo-rule');
      rules.push(hr);
      watch(hr, function () { hr.classList.add('in'); });
    })(rl[ri]);
  }


  /* The safety net: what is on screen when it fires is revealed, so a capture or a stalled
     frame never shows a half-faded block. What is below the fold is left to the observers,
     so its stagger still plays when a reader reaches it. The delay is declared here and used
     here, and no other line in this file names it. */
  var NET_DELAY = 1200;
  function onScreen(el) {
    var box = el.getBoundingClientRect();
    return box.bottom > 0 && box.top < (window.innerHeight || root.clientHeight);
  }
  function finishVisible() {
    for (var i = 0; i < armed.length; i++) if (onScreen(armed[i])) reveal(armed[i]);
    for (var b = 0; b < bars.length; b++) {
      if (!onScreen(bars[b].el)) continue;
      bars[b].el.style.transition = 'none';
      bars[b].el.style.width = bars[b].width;
    }
    for (var t = 0; t < terminals.length; t++) {
      if (onScreen(terminals[t].el)) terminals[t].el.textContent = terminals[t].full;
    }
    for (var g = 0; g < rules.length; g++) if (onScreen(rules[g])) rules[g].classList.add('in');
  }
  setTimeout(finishVisible, NET_DELAY);
})();

/* ---------------------------------------------------------------------------
   The interactive layer. It is deliberately outside the motion gate: a reader
   who has asked for less motion still gets the tabs, the sort, the filter and
   the carousel controls, they just move without animation.
   --------------------------------------------------------------------------- */
(function () {
  /* 10. carousel: native scroll, auto-advance every 5.5 s, dots for position.
     No arrow buttons. It pauses on hover and on keyboard focus, never runs under
     prefers-reduced-motion, and the first card is in place before anything moves. */
  var cars = document.querySelectorAll('[data-car]');
  var reduceQ = window.matchMedia('(prefers-reduced-motion: reduce)');
  for (var ci = 0; ci < cars.length; ci++) {
    (function (car) {
      var track = car.querySelector('.track');
      var dotwrap = car.querySelector('.dots');
      if (!track) return;
      function step() {
        var first = track.firstElementChild;
        if (!first) return track.clientWidth;
        var gap = parseFloat(getComputedStyle(track).columnGap || '16') || 16;
        return first.getBoundingClientRect().width + gap;
      }
      var per = 1;
      var pages = 1;
      var dots = [];
      function build() {
        if (!dotwrap) return;
        var st = step();
        per = Math.max(1, Math.round((track.clientWidth + 1) / st));
        pages = Math.max(1, track.children.length - per + 1);
        dotwrap.innerHTML = '';
        dots = [];
        for (var i = 0; i < pages; i++) {
          var b = document.createElement('button');
          b.type = 'button';
          b.setAttribute('aria-label', 'position ' + (i + 1) + ' of ' + pages);
          b.addEventListener('click', (function (n) {
            return function () { go(n); hold(); };
          })(i));
          dotwrap.appendChild(b);
          dots.push(b);
        }
      }
      function at() {
        var st = step();
        return st > 0 ? Math.round(track.scrollLeft / st) : 0;
      }
      function sync() {
        var i = Math.min(at(), pages - 1);
        for (var k = 0; k < dots.length; k++) {
          dots[k].setAttribute('aria-current', k === i ? 'true' : 'false');
        }
      }
      function go(i) {
        var st = step();
        track.scrollTo({ left: Math.max(0, i) * st, behavior: reduceQ.matches ? 'auto' : 'smooth' });
      }
      var paused = false;
      var held = 0;
      function hold() { held = Date.now(); }
      function canRun() {
        return !reduceQ.matches && !paused && !document.hidden && (Date.now() - held > 9000);
      }
      var timer = setInterval(function () {
        if (!canRun()) return;
        var next = at() + 1;
        if (next > pages - 1) next = 0;
        go(next);
      }, 5500);
      car.addEventListener('pointerenter', function () { paused = true; });
      car.addEventListener('pointerleave', function () { paused = false; });
      car.addEventListener('focusin', function () { paused = true; });
      car.addEventListener('focusout', function () { paused = false; });
      track.addEventListener('scroll', sync, { passive: true });
      track.addEventListener('pointerdown', hold, { passive: true });
      window.addEventListener('resize', function () { build(); sync(); });
      if (reduceQ.addEventListener) {
        reduceQ.addEventListener('change', function () { if (reduceQ.matches) clearInterval(timer); });
      }
      build();
      sync();
    })(cars[ci]);
  }

  /* 13. tabs: two views of the same measurement. The panels are both in the
     document; with no JS the tab strip is hidden by CSS and both read in full. */
  var tabsets = document.querySelectorAll('[data-tabs]');
  for (var ti = 0; ti < tabsets.length; ti++) {
    (function (set) {
      var tabs = [].slice.call(set.querySelectorAll('[role="tab"]'));
      var panels = tabs.map(function (t) { return document.getElementById(t.getAttribute('aria-controls')); });
      function pick(i) {
        for (var k = 0; k < tabs.length; k++) {
          var on = k === i;
          tabs[k].setAttribute('aria-selected', on ? 'true' : 'false');
          tabs[k].tabIndex = on ? 0 : -1;
          if (panels[k]) panels[k].hidden = !on;
        }
      }
      tabs.forEach(function (t, i) {
        t.addEventListener('click', function () { pick(i); });
        t.addEventListener('keydown', function (e) {
          var n = null;
          if (e.key === 'ArrowRight') n = (i + 1) % tabs.length;
          else if (e.key === 'ArrowLeft') n = (i - 1 + tabs.length) % tabs.length;
          else if (e.key === 'Home') n = 0;
          else if (e.key === 'End') n = tabs.length - 1;
          if (n === null) return;
          e.preventDefault(); pick(n); tabs[n].focus();
        });
      });
      var narrow = window.matchMedia && window.matchMedia('(max-width:720px)').matches;
      var want = 0;
      if (narrow) {
        for (var q2 = 0; q2 < tabs.length; q2++) if (tabs[q2].hasAttribute('data-narrow-default')) want = q2;
      }
      pick(want);
    })(tabsets[ti]);
  }

  /* 14. filter chips: hide rows and bars, never a total. The count of what is
     shown is written into the chip's own label area by the page, not here. */
  var fsets = document.querySelectorAll('[data-filter]');
  for (var fi = 0; fi < fsets.length; fi++) {
    (function (box) {
      var chips = [].slice.call(box.querySelectorAll('[data-f]'));
      var scope = document.querySelector(box.getAttribute('data-filter'));
      if (!scope) return;
      var items = [].slice.call(scope.querySelectorAll('[data-tag]'));
      function apply(v) {
        items.forEach(function (el) {
          var tags = (el.getAttribute('data-tag') || '').split(/\s+/);
          var show = v === 'all' || tags.indexOf(v) > -1;
          el.hidden = !show;
          el.style.display = show ? '' : 'none';
        });
        chips.forEach(function (c) { c.setAttribute('aria-pressed', c.getAttribute('data-f') === v ? 'true' : 'false'); });
      }
      chips.forEach(function (c) { c.addEventListener('click', function () { apply(c.getAttribute('data-f')); }); });
      apply(chips.length ? chips[0].getAttribute('data-f') : 'all');
    })(fsets[fi]);
  }

  /* 15. sortable tables: the button is added here, so a reader with no JS gets
     the plain table and its original order. */
  var tables = document.querySelectorAll('[data-sortable]');
  for (var si = 0; si < tables.length; si++) {
    (function (table) {
      var body = table.tBodies[0];
      if (!body) return;
      var ths = [].slice.call(table.tHead.rows[0].cells);
      ths.forEach(function (th, col) {
        var kind = th.getAttribute('data-sort') || 'text';
        var btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'srt';
        btn.innerHTML = th.innerHTML;
        btn.setAttribute('aria-label', 'sort by ' + th.textContent.trim());
        th.textContent = '';
        th.appendChild(btn);
        btn.addEventListener('click', function () {
          var dir = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
          ths.forEach(function (o) { o.removeAttribute('aria-sort'); });
          th.setAttribute('aria-sort', dir === 1 ? 'ascending' : 'descending');
          var rows = [].slice.call(body.rows);
          rows.sort(function (a, b) {
            var av = a.cells[col].getAttribute('data-v') || a.cells[col].textContent.trim();
            var bv = b.cells[col].getAttribute('data-v') || b.cells[col].textContent.trim();
            if (kind === 'num') { return (parseFloat(av) - parseFloat(bv)) * dir; }
            return av.localeCompare(bv) * dir;
          });
          rows.forEach(function (r) { body.appendChild(r); });
        });
      });
    })(tables[si]);
  }


  /* 14. page furniture: scroll progress, back to top, and a skip target. */
  (function () {
    var bar = document.createElement('div');
    bar.className = 'sys-prog';
    document.body.appendChild(bar);
    var top = document.createElement('button');
    top.className = 'sys-top';
    top.type = 'button';
    top.setAttribute('aria-label', 'back to top');
    top.innerHTML = '\u2191';
    top.addEventListener('click', function () {
      window.scrollTo({ top: 0, behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
    });
    document.body.appendChild(top);
    /* The progress bar is scroll-linked motion, so it moves on the compositor: a scaleX
       transform in a rAF callback, not a width written straight from the scroll handler.
       A width change relayouts on every scroll event; a transform does not. */
    var queued = false;
    function paint() {
      queued = false;
      var max = document.documentElement.scrollHeight - window.innerHeight;
      var y = window.scrollY || document.documentElement.scrollTop;
      var progress = max > 0 ? Math.min(1, y / max) : 0;
      bar.style.transform = 'scaleX(' + progress.toFixed(4) + ')';
      top.setAttribute('data-show', y > 900 ? '1' : '0');
    }
    function sync() {
      if (queued) return;
      queued = true;
      (window.requestAnimationFrame || function (f) { return setTimeout(f, 16); })(paint);
    }
    window.addEventListener('scroll', sync, { passive: true });
    window.addEventListener('resize', sync);
    paint();
  })();


  /* 15. dark mode: a stored choice, applied before paint by the inline head script. */
  (function () {
    var root = document.documentElement;
    var bar = document.querySelector('.topbar .sys-wrap');
    if (!bar) return;
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sys-theme';
    function paint() {
      var dark = root.getAttribute('data-theme') === 'dark';
      btn.textContent = dark ? '\u2600' : '\u263e';
      btn.setAttribute('aria-pressed', dark ? 'true' : 'false');
      btn.setAttribute('aria-label', dark ? 'switch to light mode' : 'switch to dark mode');
      btn.title = btn.getAttribute('aria-label');
    }
    btn.addEventListener('click', function () {
      var dark = root.getAttribute('data-theme') === 'dark';
      if (dark) root.removeAttribute('data-theme'); else root.setAttribute('data-theme', 'dark');
      try { localStorage.setItem('theme', dark ? 'light' : 'dark'); } catch (e) {}
      paint();
    });
    bar.appendChild(btn);
    paint();
  })();

})();

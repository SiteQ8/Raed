// The page about Raed: a press on one of the codes changes that field of the record, and the site's own engine writes the summary and the score again.
// The time of the last reading and the thirty days are read from the data the site was built with, so they are as fresh as the site.
(function () {
  'use strict';
  var here = document.currentScript.src, ar = document.documentElement.lang === 'ar', $ = function (id) { return document.getElementById(id); };
  var at = function (f) { return new URL(f, here).href; }, json = function (f) { return fetch(at(f)).then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); }); };
  var TURN = { AV: 'NALP', AC: 'LH', PR: 'NLH', UI: 'NR', S: 'UC', C: 'HLN', I: 'HLN', A: 'HLN' };

  // the summary
  import(at('sentence.js')).then(function (H) {
    var copy = $('record'), first = copy.getAttribute('data-vec'), kind = 'CWE-22', m = {}, mixed = false;
    var keys = [].slice.call(copy.querySelectorAll('[data-m]')), type = copy.querySelector('[data-c]'), note = $('try');
    function read() { m = H.record(first, kind).m; }
    function write(changed) {
      var vec = Object.keys(TURN).map(function (k) { return k + ':' + m[k]; }).join('/'), it = H.record(vec, kind, mixed ? '' : copy.getAttribute('data-vendor'), mixed ? '' : copy.getAttribute('data-product')), c = H.cut(it);
      $('news').innerHTML = H.html(c.parts, changed);
      keys.forEach(function (b) { b.firstChild.textContent = b.getAttribute('data-m') + ':' + m[b.getAttribute('data-m')]; });
      type.firstChild.textContent = kind; $('score').textContent = it.s.toFixed(1); $('sev').textContent = it.sv;
      copy.classList.toggle('mix', mixed); [mixed, !mixed, !mixed].forEach(function (off, i) { note.children[i].hidden = off; });
      if (ar) $('said').textContent = changed ? c.text : ''; else $('gloss').textContent = H.english(it);
    }
    function next(list, now) { return list[(list.indexOf(now) + 1) % list.length]; }
    keys.forEach(function (b) { b.disabled = false; b.addEventListener('click', function () { var k = b.getAttribute('data-m'); m[k] = next(TURN[k], m[k]); mixed = true; write(k); }); });
    type.disabled = false; type.addEventListener('click', function () { kind = next(H.KINDS, kind); mixed = true; write(kind); });
    note.children[2].addEventListener('click', function () { kind = 'CWE-22'; mixed = false; read(); write(); keys[0].focus({ preventScroll: true }); });
    note.hidden = false; read();
  }).catch(function () { /* the summary stays as it was printed */ });

  // when the list was last read
  var MONTH = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  import(at('../assets/engine/arabic.js')).then(function (E) {
    json('../data/state.json').then(function (s) {
      var same = E.kwDay(new Date().toISOString()) === E.kwDay(s.lastFetch), k = E.kwDate(s.lastFetch), clock = k.toISOString().slice(11, 16);
      $('last').textContent = ar ? (same ? 'اليوم' : 'في ' + E.dateAr(s.lastFetch, { year: false })) + ' الساعة ' + clock : (same ? 'today' : k.getUTCDate() + ' ' + MONTH[k.getUTCMonth()]) + ' at ' + clock + ', Kuwait time';
    }).catch(function () { /* the printed words stay */ });
  });

  // thirty days by severity: every bar is measured against the longest, and each exploited one is a dot
  json('month.json').then(function (d) {
    var r = d.records, used = r.replace(/[a-z]/g, ''), n = { all: r.length, crit: r.replace(/[^cC]/g, '').length, used: used.length, late: used.replace(/C/g, '').length }, by = {}, most = 0;
    [].forEach.call(document.querySelectorAll('[data-n]'), function (b) { b.textContent = n[b.getAttribute('data-n')].toLocaleString('en-US'); });
    'chmln'.split('').forEach(function (k) { by[k] = r.split(k).length - 1 + r.split(k.toUpperCase()).length - 1; most = Math.max(most, by[k]); });
    [].forEach.call(document.querySelectorAll('[data-sev]'), function (li) {
      var k = li.getAttribute('data-sev'), bar = li.querySelector('.v'), w = Math.max(3, 1000 * by[k] / most), hit = r.split(k.toUpperCase()).length - 1, dots = li.querySelector('.dots');
      bar.setAttribute('width', w); if (ar) bar.setAttribute('x', 1000 - w);
      li.querySelector('.many').textContent = by[k].toLocaleString('en-US'); li.querySelector('.hit').textContent = hit; dots.textContent = '';
      for (var i = 0; i < hit; i++) dots.appendChild(document.createElement('i'));
    });
  }).catch(function () { /* the printed numbers stay */ });

  // the first name of a watch list
  var f = $('watch'); f.hidden = false;
  f.addEventListener('submit', function (e) { e.preventDefault(); var v = f.querySelector('input').value.trim(); if (v) location.href = at('../watch/') + '?t=' + encodeURIComponent(v); else f.querySelector('input').focus(); });
})();

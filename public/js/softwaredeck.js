/*
 * Softwaredeck plugin for GLPI - GPL-3.0-or-later
 *
 * 1. Quick filter for tables: <input data-sd-filter="#table-id">, rows carry data-sd-text;
 *    optional buttons data-sd-flag (rows carry data-sd-flags), two-tone rows (sd-table--zebra).
 * 2. Background download of the vulnerability data: <div id="sd-feed" data-url="...">.
 *    Calls the plugin's "Feed/Step" URL one request after the other; every call
 *    does at most one request to the NVD on the server (see FeedController).
 * 3. Collapsible card bodies: <button data-sd-collapse="element-id" hidden>. The button is
 *    only shown here, so without JavaScript everything stays open. The choice is kept
 *    in the browser (localStorage, only the value "1" = collapsed, nothing else).
 * 4. Content that GLPI adds later (the Softwaredeck tab on software and computers is
 *    loaded by AJAX): a MutationObserver binds 1. and 3. inside new .sd-page elements.
 *
 * Pure DOM, text is written with textContent only, no innerHTML: no XSS risk
 * from table content or from server answers.
 */
(function () {
   'use strict';

   // ---- 1. quick filter ------------------------------------------------------

   // Controls of one filter share data-sd-filter (a selector of the tables): one text field and
   // optionally buttons with data-sd-flag (rows carry data-sd-flags). With data-sd-filter-local the
   // selector is looked up inside the own .sd-page only (several tabs can be on one page).
   function filterRoot(control) {
      if (control.hasAttribute('data-sd-filter-local') && control.closest) {
         return control.closest('.sd-page') || document;
      }
      return document;
   }

   function sameFilter(root, sel, query) {
      return Array.prototype.filter.call(root.querySelectorAll(query), function (el) {
         return el.getAttribute('data-sd-filter') === sel || el.getAttribute('data-sd-filter-count') === sel;
      });
   }

   function applyFilter(control) {
      var sel = control.getAttribute('data-sd-filter');
      var root = filterRoot(control);
      var needle = '';
      var flag = '';
      sameFilter(root, sel, '[data-sd-filter]').forEach(function (c) {
         if (c.tagName === 'INPUT') {
            needle = c.value.trim().toLowerCase();
         } else if (c.getAttribute('aria-pressed') === 'true') {
            flag = c.getAttribute('data-sd-flag') || '';
         }
      });
      var active = needle !== '' || flag !== '';
      var shown = 0;
      var total = 0;
      var tables;
      try {
         tables = root.querySelectorAll(sel);
      } catch (e) {
         return;
      }
      Array.prototype.forEach.call(tables, function (table) {
         var any = false;
         table.querySelectorAll('tbody tr').forEach(function (row) {
            var text = row.getAttribute('data-sd-text') || '';
            var flags = ' ' + (row.getAttribute('data-sd-flags') || '') + ' ';
            var ok = (needle === '' || text.indexOf(needle) !== -1) && (flag === '' || flags.indexOf(' ' + flag + ' ') !== -1);
            row.hidden = !ok;
            total++;
            if (ok) {
               shown++;
               any = true;
            }
         });
         restripe(table);
         var section = table.closest ? table.closest('[data-sd-filter-section]') : null;
         if (section) {
            section.hidden = active && !any;
            if (active && any && section.tagName === 'DETAILS') {
               section.open = true;
            }
         }
      });
      sameFilter(root, sel, '[data-sd-filter-count]').forEach(function (c) {
         var t = c.getAttribute('data-sd-count-text') || '%1$s / %2$s';
         c.textContent = active ? t.replace('%1$s', String(shown)).replace('%2$s', String(total)) : '';
      });
   }

   function bind(control) {
      if (control.dataset.sdBound) {
         return;
      }
      control.dataset.sdBound = '1';
      if (control.tagName === 'INPUT') {
         control.addEventListener('input', function () { applyFilter(control); });
         control.addEventListener('keydown', function (ev) {
            if (ev.key === 'Escape' && control.value !== '') {
               control.value = '';
               applyFilter(control);
               ev.preventDefault();
            }
         });
         return;
      }
      control.addEventListener('click', function () {
         var sel = control.getAttribute('data-sd-filter');
         sameFilter(filterRoot(control), sel, 'button[data-sd-flag]').forEach(function (b) {
            b.setAttribute('aria-pressed', b === control ? 'true' : 'false');
         });
         applyFilter(control);
      });
   }

   // two-tone rows (class sd-table--zebra): only the visible rows count, so the stripes stay
   // regular after filtering and sorting. Without JavaScript the CSS stripes every second row.
   function restripe(table) {
      if (!table.classList || !table.classList.contains('sd-table--zebra')) {
         return;
      }
      table.setAttribute('data-sd-zebra', '1');
      var alt = false;
      table.querySelectorAll('tbody tr').forEach(function (row) {
         if (row.hidden) {
            return;
         }
         row.classList.toggle('sd-zebra-alt', alt);
         alt = !alt;
      });
   }

   // ---- 2. background download ----------------------------------------------

   var MAX_WAIT_SECONDS = 180;   // longer waits (server back-off) are left to the next page view
   var MAX_FAILURES = 3;

   function startFeed(box) {
      if (box.dataset.sdRunning || !window.fetch) {
         return;
      }
      box.dataset.sdRunning = '1';

      var url = box.getAttribute('data-url');
      var textEl = box.querySelector('.sd-feed__text');
      var reload = box.querySelector('.sd-feed__reload');
      var failures = 0;
      var worked = false;

      function say(text) {
         if (textEl) {
            textEl.textContent = text;
         }
      }

      function progressText(d) {
         var base = box.getAttribute('data-text-working') || '';
         if (d && Number(d.total) > 0) {
            var tpl = box.getAttribute('data-text-progress') || '';
            var step = tpl.replace('%1$d', String(Math.min(Number(d.done) + 1, Number(d.total)))).replace('%2$d', String(Number(d.total)));
            return base + ' (' + step + ')';
         }
         return base;
      }

      function finish(textAttr) {
         say(box.getAttribute(textAttr) || '');
         box.classList.remove('sd-feed--busy');
         if (worked && reload) {
            reload.hidden = false;
            reload.addEventListener('click', function (ev) {
               ev.preventDefault();
               window.location.reload();
            });
         }
      }

      function later(seconds) {
         window.setTimeout(tick, Math.max(1, seconds) * 1000);
      }

      function tick() {
         box.classList.add('sd-feed--busy');
         window.fetch(url, {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {'X-Softwaredeck-Step': '1', 'Accept': 'application/json'}
         }).then(function (response) {
            if (!response.ok) {
               throw new Error('HTTP ' + response.status);
            }
            return response.json();
         }).then(function (d) {
            if (!d || typeof d !== 'object') {
               throw new Error('bad answer');
            }
            failures = 0;
            worked = worked || d.did === true;
            if (d.pending !== true) {
               finish('data-text-done');
               return;
            }
            var wait = Number(d.wait) || 0;
            if (wait > MAX_WAIT_SECONDS) {
               finish('data-text-paused');
               return;
            }
            say(progressText(d));
            later(d.did === true ? Math.max(wait, 1) : Math.max(wait, 6));
         }).catch(function () {
            failures += 1;
            if (failures >= MAX_FAILURES) {
               finish('data-text-error');
               return;
            }
            later(15);
         });
      }

      tick();
   }

   // ---- 3. collapsible card bodies --------------------------------------------

   var COLLAPSE_KEY = 'softwaredeck.collapsed.';
   var ID_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

   function remembered(id) {
      try {
         return window.localStorage.getItem(COLLAPSE_KEY + id) === '1';
      } catch (e) {
         return false;   // storage blocked: simply start open
      }
   }

   function remember(id, collapsed) {
      try {
         if (collapsed) {
            window.localStorage.setItem(COLLAPSE_KEY + id, '1');
         } else {
            window.localStorage.removeItem(COLLAPSE_KEY + id);
         }
      } catch (e) {
         // storage blocked: the choice just is not kept
      }
   }

   function bindCollapse(button) {
      if (button.dataset.sdBound) {
         return;
      }
      var id = button.getAttribute('data-sd-collapse') || '';
      var target = ID_PATTERN.test(id) ? document.getElementById(id) : null;
      if (!target) {
         return;   // button stays hidden: nothing to fold
      }
      button.dataset.sdBound = '1';

      var textEl = button.querySelector('.sd-collapse__text');
      var iconEl = button.querySelector('.sd-collapse__icon');

      function apply(collapsed) {
         target.hidden = collapsed;
         button.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
         if (textEl) {
            textEl.textContent = button.getAttribute(collapsed ? 'data-text-expand' : 'data-text-collapse') || '';
         }
         if (iconEl) {
            iconEl.classList.toggle('ti-chevron-up', !collapsed);
            iconEl.classList.toggle('ti-chevron-down', collapsed);
         }
      }

      button.addEventListener('click', function () {
         var collapsed = !target.hidden;
         apply(collapsed);
         remember(id, collapsed);
      });

      apply(remembered(id));
      button.hidden = false;
   }

   function bindAll(root) {
      root.querySelectorAll('input[data-sd-filter], button[data-sd-flag]').forEach(bind);
      root.querySelectorAll('[data-sd-js-only]').forEach(function (el) { el.hidden = false; });
      root.querySelectorAll('.sd-page table.sd-table, table.sd-table').forEach(bindSort);
      root.querySelectorAll('table.sd-table--zebra').forEach(restripe);
      root.querySelectorAll('button[data-sd-collapse]').forEach(bindCollapse);
   }

   // ---- 4. content that comes later (GLPI loads tabs by AJAX) ----------

   function isOurs(node) {
      return node.nodeType === 1
         && ((node.classList && node.classList.contains('sd-page')) || node.getElementsByClassName('sd-page').length > 0);
   }

   function watch() {
      if (!window.MutationObserver || !document.body) {
         return;
      }
      new window.MutationObserver(function (records) {
         for (var i = 0; i < records.length; i++) {
            var added = records[i].addedNodes;
            for (var j = 0; j < added.length; j++) {
               if (isOurs(added[j])) {
                  bindAll(added[j]);
               }
            }
         }
      }).observe(document.body, {childList: true, subtree: true});
   }

   // sortable tables - a click on a column head sorts the rows (client side, nothing is loaded).
   // Value: data-sort of the cell if present, else its text; numbers and versions compare naturally,
   // empty cells and "–" always last. Tables with data-sd-nosort keep their order.
   var collator = window.Intl && Intl.Collator ? new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'}) : null;

   function cellValue(row, index) {
      var cell = row.cells[index];
      if (!cell) {
         return '';
      }
      var v = cell.getAttribute('data-sort');
      return (v !== null ? v : cell.textContent || '').replace(/\s+/g, ' ').trim();
   }

   function compareValues(a, b) {
      var ea = a === '' || a === '–' || a === '-';
      var eb = b === '' || b === '–' || b === '-';
      if (ea || eb) {
         return ea === eb ? 0 : (ea ? 1 : -1);
      }
      var na = /^-?\d+(\.\d+)?(\s*%)?$/.test(a) ? parseFloat(a) : NaN;
      var nb = /^-?\d+(\.\d+)?(\s*%)?$/.test(b) ? parseFloat(b) : NaN;
      if (!isNaN(na) && !isNaN(nb)) {
         return na - nb;
      }
      return collator ? collator.compare(a, b) : (a < b ? -1 : (a > b ? 1 : 0));
   }

   function bindSort(table) {
      if (table.getAttribute('data-sd-sort-bound') === '1' || table.hasAttribute('data-sd-nosort') || !table.tHead || table.tBodies.length !== 1) {
         return;
      }
      table.setAttribute('data-sd-sort-bound', '1');
      var headRow = table.tHead.rows[table.tHead.rows.length - 1];
      if (!headRow) {
         return;
      }
      Array.prototype.forEach.call(headRow.cells, function (th, index) {
         if (th.colSpan > 1 || th.textContent.trim() === '') {
            return;
         }
         var button = document.createElement('button');
         button.type = 'button';
         button.className = 'sd-sortbtn';
         while (th.firstChild) {
            button.appendChild(th.firstChild);
         }
         var mark = document.createElement('span');
         mark.className = 'sd-sortmark';
         mark.setAttribute('aria-hidden', 'true');
         button.appendChild(mark);
         th.appendChild(button);
         button.addEventListener('click', function () {
            var body = table.tBodies[0];
            var rows = Array.prototype.slice.call(body.rows);
            // first click: numbers / ratings high to low, text A to Z
            var current = th.getAttribute('aria-sort');
            var sample = rows.length ? cellValue(rows[0], index) : '';
            var numeric = /^-?\d/.test(sample);
            var dir = current === 'ascending' ? 'descending' : (current === 'descending' ? 'ascending' : (numeric ? 'descending' : 'ascending'));
            var factor = dir === 'ascending' ? 1 : -1;
            rows.forEach(function (r, i) { r.setAttribute('data-sd-pos', String(i)); });
            rows.sort(function (ra, rb) {
               var va = cellValue(ra, index);
               var vb = cellValue(rb, index);
               var ea = va === '' || va === '–' || va === '-';
               var eb = vb === '' || vb === '–' || vb === '-';
               if (ea || eb) {
                  return ea === eb ? 0 : (ea ? 1 : -1);
               }
               return compareValues(va, vb) * factor
                  || (parseInt(ra.getAttribute('data-sd-pos'), 10) - parseInt(rb.getAttribute('data-sd-pos'), 10));
            });
            rows.forEach(function (r) { body.appendChild(r); });
            restripe(table);
            Array.prototype.forEach.call(headRow.cells, function (other) { other.removeAttribute('aria-sort'); });
            th.setAttribute('aria-sort', dir);
         });
      });
   }

   // "/" jumps to the search field of the plugin page (like many web apps); not while typing
   function bindSlash() {
      document.addEventListener('keydown', function (ev) {
         if (ev.key !== '/' || ev.ctrlKey || ev.metaKey || ev.altKey) {
            return;
         }
         var t = ev.target;
         var tag = t && t.tagName ? t.tagName.toLowerCase() : '';
         if (tag === 'input' || tag === 'textarea' || tag === 'select' || (t && t.isContentEditable)) {
            return;
         }
         var field = document.querySelector('.sd-page input[name="search"], .sd-page input.sd-quickfilter');
         if (!field) {
            return;
         }
         var details = field.closest ? field.closest('details') : null;
         if (details && !details.open) {
            details.open = true;
         }
         ev.preventDefault();
         field.focus();
      });
   }

   function init() {
      bindAll(document);
      bindSlash();
      var feed = document.getElementById('sd-feed');
      if (feed) {
         startFeed(feed);
      }
      watch();
   }

   if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', init);
   } else {
      init();
   }
})();

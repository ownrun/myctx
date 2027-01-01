//! Small, self-contained JS helpers evaluated inside Chrome via CDP.

/// Locator query evaluator matching Playwright's role/label/placeholder/text/filter/visibility semantics.
pub(crate) const LOCATOR_RESOLVER_JS: &str = r#"
(function(spec) {
  function norm(s) {
    return String(s == null ? '' : s).replace(/\s+/g, ' ').trim();
  }
  function matchesText(candidate, matcher) {
    const c = norm(candidate);
    if (matcher.regex) {
      return new RegExp(matcher.regex, matcher.flags || '').test(c);
    }
    const target = norm(matcher.text);
    if (matcher.exact) {
      return c === target;
    }
    return c.toLowerCase().includes(target.toLowerCase());
  }
  function isVisible(el) {
    if (!el || !el.isConnected) return false;
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (style.display === 'none' || style.visibility === 'hidden') return false;
      if (cur.hasAttribute('hidden')) return false;
      cur = cur.parentElement;
    }
    const rects = el.getClientRects();
    if (!rects || rects.length === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 || rect.height > 0;
  }
  function getImplicitRole(el) {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit.trim().toLowerCase();
    const tag = el.tagName.toLowerCase();
    if (tag === 'a' && el.hasAttribute('href')) return 'link';
    if (tag === 'button') return 'button';
    if (tag === 'input') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (t === 'button' || t === 'submit' || t === 'reset') return 'button';
      if (t === 'checkbox') return 'checkbox';
      if (t === 'radio') return 'radio';
      if (t === 'hidden' || t === 'file') return '';
      return 'textbox';
    }
    if (tag === 'textarea') return 'textbox';
    if (tag === 'select') return 'combobox';
    if (tag === 'option') return 'option';
    if (/^h[1-6]$/.test(tag)) return 'heading';
    if (tag === 'nav') return 'navigation';
    if (tag === 'main') return 'main';
    if (tag === 'aside') return 'complementary';
    if (tag === 'img') return 'img';
    if (tag === 'ul' || tag === 'ol') return 'list';
    if (tag === 'li') return 'listitem';
    if (tag === 'table') return 'table';
    if (tag === 'tr') return 'row';
    if (tag === 'th') return 'columnheader';
    if (tag === 'dialog') return 'dialog';
    if (tag === 'section' && (el.hasAttribute('aria-label') || el.hasAttribute('aria-labelledby'))) {
      return 'region';
    }
    return '';
  }
  function labelTextForControl(el) {
    const labels = [];
    if (el.id) {
      for (const lbl of document.querySelectorAll('label[for]')) {
        if (lbl.getAttribute('for') === el.id) labels.push(norm(lbl.textContent));
      }
    }
    const parentLabel = el.closest('label');
    if (parentLabel) {
      const clone = parentLabel.cloneNode(true);
      for (const ctrl of clone.querySelectorAll('input, textarea, select')) {
        ctrl.remove();
      }
      labels.push(norm(clone.textContent));
    }
    return labels.filter(Boolean).join(' ');
  }
  function accessibleName(el) {
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const parts = labelledBy.trim().split(/\s+/)
        .map((id) => document.getElementById(id))
        .filter(Boolean)
        .map((node) => norm(node.textContent));
      if (parts.length > 0) return parts.join(' ');
    }
    const ariaLabel = el.getAttribute('aria-label');
    if (ariaLabel != null && ariaLabel.trim() !== '') return norm(ariaLabel);
    const tag = el.tagName.toLowerCase();
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      const lbl = labelTextForControl(el);
      if (lbl) return lbl;
      const t = (el.getAttribute('type') || '').toLowerCase();
      if (t === 'button' || t === 'submit' || t === 'reset') {
        if (el.value) return norm(el.value);
      }
    }
    if (tag === 'img') {
      const alt = el.getAttribute('alt');
      if (alt != null) return norm(alt);
    }
    const txt = norm(el.innerText != null ? el.innerText : el.textContent);
    if (txt) return txt;
    const title = el.getAttribute('title');
    if (title) return norm(title);
    return '';
  }
  function dedupe(nodes) {
    const seen = new Set();
    const out = [];
    for (const n of nodes) {
      if (n && n.nodeType === 1 && !seen.has(n)) {
        seen.add(n);
        out.push(n);
      }
    }
    return out;
  }
  function queryAllDeep(roots, selector) {
    const out = [];
    for (const r of roots) {
      if (r === document) {
        out.push(...document.querySelectorAll(selector));
      } else {
        out.push(...r.querySelectorAll(selector));
      }
    }
    return dedupe(out);
  }
  function evalSteps(roots, steps) {
    let cur = roots;
    for (const step of steps) {
      if (step.kind === 'css') {
        cur = queryAllDeep(cur, step.selector);
      } else if (step.kind === 'role') {
        const all = queryAllDeep(cur, '*');
        const targetRole = step.role.toLowerCase();
        cur = all.filter((el) => {
          if (getImplicitRole(el) !== targetRole) return false;
          if (!step.name) return true;
          return matchesText(accessibleName(el), step.name);
        });
      } else if (step.kind === 'label') {
        const all = queryAllDeep(cur, 'input, textarea, select, [role="textbox"], [role="checkbox"], [role="radio"], [role="switch"], [role="combobox"], button');
        cur = all.filter((el) => {
          const aria = el.getAttribute('aria-label');
          if (aria && matchesText(aria, step.matcher)) return true;
          const labelledBy = el.getAttribute('aria-labelledby');
          if (labelledBy) {
            const txt = labelledBy.trim().split(/\s+/)
              .map((id) => document.getElementById(id))
              .filter(Boolean)
              .map((n) => norm(n.textContent))
              .join(' ');
            if (txt && matchesText(txt, step.matcher)) return true;
          }
          const lbl = labelTextForControl(el);
          return Boolean(lbl && matchesText(lbl, step.matcher));
        });
      } else if (step.kind === 'placeholder') {
        const all = queryAllDeep(cur, 'input[placeholder], textarea[placeholder]');
        cur = all.filter((el) => matchesText(el.getAttribute('placeholder') || '', step.matcher));
      } else if (step.kind === 'text') {
        const selfAndDesc = [];
        for (const r of cur) {
          if (r !== document && r.nodeType === 1) selfAndDesc.push(r);
          selfAndDesc.push(...(r === document ? document.querySelectorAll('*') : r.querySelectorAll('*')));
        }
        const all = dedupe(selfAndDesc);
        const matched = all.filter((el) => {
          const tag = el.tagName.toLowerCase();
          if (tag === 'script' || tag === 'style' || tag === 'head' || tag === 'html' || tag === 'body') {
            return false;
          }
          return matchesText(el.textContent || '', step.matcher);
        });
        // Prefer deepest matching elements (like Playwright getByText)
        const set = new Set(matched);
        cur = matched.filter((el) => {
          for (const other of set) {
            if (other !== el && el.contains(other)) return false;
          }
          return true;
        });
      } else if (step.kind === 'filter_has_text') {
        cur = cur.filter((el) => matchesText(el.textContent || '', step.matcher));
      } else if (step.kind === 'first') {
        cur = cur.length > 0 ? [cur[0]] : [];
      } else if (step.kind === 'last') {
        cur = cur.length > 0 ? [cur[cur.length - 1]] : [];
      } else if (step.kind === 'nth') {
        const idx = step.index < 0 ? cur.length + step.index : step.index;
        cur = idx >= 0 && idx < cur.length ? [cur[idx]] : [];
      } else if (step.kind === 'or') {
        const left = evalSteps(cur, step.left);
        const right = evalSteps(cur, step.right);
        cur = dedupe([...left, ...right]);
      }
    }
    return cur;
  }
  const elements = evalSteps([document], spec.steps);
  if (spec.action === 'count') {
    return { count: elements.length };
  }
  if (spec.action === 'any_visible') {
    return { visible: elements.some(isVisible), count: elements.length };
  }
  if (spec.action === 'resolve_single') {
    const list = spec.visibleOnly ? elements.filter(isVisible) : elements;
    if (list.length === 0) return null;
    if (spec.strict && list.length > 1) {
      throw new Error('strict mode violation: locator resolved to ' + list.length + ' elements');
    }
    return list[0];
  }
  if (spec.action === 'info') {
    const list = spec.visibleOnly ? elements.filter(isVisible) : elements;
    if (list.length === 0) {
      return { found: false, count: 0, visible: false };
    }
    if (spec.strict && list.length > 1) {
      return {
        found: true,
        strictError: 'strict mode violation: locator resolved to ' + list.length + ' elements',
        count: list.length,
        visible: true,
      };
    }
    const el = list[0];
    const rect = el.getBoundingClientRect();
    const disabled = Boolean(el.disabled) || el.getAttribute('aria-disabled') === 'true' || Boolean(el.closest('fieldset[disabled]'));
    const checked = Boolean(el.checked) || el.getAttribute('aria-checked') === 'true';
    const attr = spec.attrName != null ? el.getAttribute(spec.attrName) : null;
    return {
      found: true,
      count: list.length,
      visible: isVisible(el),
      disabled,
      checked,
      textContent: el.textContent,
      innerText: el.innerText,
      inputValue: 'value' in el ? String(el.value) : '',
      attr,
      box: { x: rect.x, y: rect.y, width: rect.width, height: rect.height },
    };
  }
  if (spec.action === 'click') {
    const list = elements.filter(isVisible);
    if (list.length === 0) return { ok: false, reason: 'not_found' };
    if (spec.strict && list.length > 1) {
      return { ok: false, strictError: 'strict mode violation: locator resolved to ' + list.length + ' elements' };
    }
    const el = list[0];
    const disabled = Boolean(el.disabled) || el.getAttribute('aria-disabled') === 'true';
    if (disabled) return { ok: false, reason: 'disabled' };
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    const rect = el.getBoundingClientRect();
    // The page can move before the mouse arrives. Block a click on anything else, so it can be repeated.
    if (window.__myctxClick) window.__myctxClick.stop();
    const events = ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click'];
    const click = { hit: false, stop: () => events.forEach(name => window.removeEventListener(name, guard, true)) };
    function guard(event) {
      if (!event.isTrusted) return;
      const path = event.composedPath();
      const hit = path.includes(el) || path.some(node => node.localName === 'label' && node.control === el);
      if (!hit) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
      if (event.type === 'click') {
        click.hit = hit;
        click.stop();
      }
    }
    events.forEach(name => window.addEventListener(name, guard, true));
    window.__myctxClick = click;
    return {
      ok: true,
      x: rect.left + rect.width / 2,
      y: rect.top + rect.height / 2,
    };
  }
  if (spec.action === 'click_result') {
    const click = window.__myctxClick;
    // A page that the click opened knows nothing about it.
    if (!click) return { hit: true };
    click.stop();
    delete window.__myctxClick;
    return { hit: click.hit };
  }
  if (spec.action === 'fill') {
    const list = elements.filter(isVisible);
    if (list.length === 0) return { ok: false, reason: 'not_found' };
    if (spec.strict && list.length > 1) {
      return { ok: false, strictError: 'strict mode violation: locator resolved to ' + list.length + ' elements' };
    }
    const el = list[0];
    if (el.disabled) return { ok: false, reason: 'disabled' };
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    el.focus();
    const proto = el.tagName.toLowerCase() === 'textarea'
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (desc && desc.set) {
      desc.set.call(el, spec.value);
    } else {
      el.value = spec.value;
    }
    el.dispatchEvent(new Event('input', { bubbles: true, composed: true }));
    el.dispatchEvent(new Event('change', { bubbles: true, composed: true }));
    return { ok: true };
  }
  if (spec.action === 'focus') {
    const list = elements.filter(isVisible);
    if (list.length === 0) return { ok: false, reason: 'not_found' };
    if (spec.strict && list.length > 1) {
      return { ok: false, strictError: 'strict mode violation: locator resolved to ' + list.length + ' elements' };
    }
    const el = list[0];
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    el.focus();
    return { ok: true };
  }
  return null;
})
"#;

/// Synthetic browser clock shim matching Playwright's `page.clock` (`install`, `pauseAt`, `runFor`, `fastForward`),
/// including support for >32-bit timer IDs.
pub(crate) const FAKE_CLOCK_INIT_JS: &str = r#"
(function() {
  if (window.__myctxClock) return;
  const RealDate = window.Date;
  const realSetTimeout = window.setTimeout.bind(window);
  const realClearTimeout = window.clearTimeout.bind(window);
  const realSetInterval = window.setInterval.bind(window);
  const realClearInterval = window.clearInterval.bind(window);

  let installed = false;
  let nowMs = RealDate.now();
  let nextTimerId = 4294967297; // > i32::MAX (0x1_0000_0001) to catch i32 timer truncation bugs
  const timers = new Map();

  function FakeDate(...args) {
    if (!(this instanceof FakeDate)) {
      return new RealDate(nowMs).toString();
    }
    if (args.length === 0) {
      return new RealDate(nowMs);
    }
    return new RealDate(...args);
  }
  FakeDate.prototype = RealDate.prototype;
  FakeDate.now = () => nowMs;
  FakeDate.parse = RealDate.parse.bind(RealDate);
  FakeDate.UTC = RealDate.UTC.bind(RealDate);

  function addTimer(fn, delay, interval, args) {
    const id = nextTimerId++;
    const ms = Math.max(0, Number(delay) || 0);
    timers.set(id, { id, fn, due: nowMs + ms, interval: interval ? Math.max(1, ms) : null, args });
    return id;
  }

  function install(startMs) {
    if (typeof startMs === 'number' && Number.isFinite(startMs)) {
      nowMs = startMs;
    } else if (!installed) {
      nowMs = RealDate.now();
    }
    if (installed) return;
    installed = true;
    window.Date = FakeDate;
    window.setTimeout = (fn, delay, ...args) => addTimer(fn, delay, false, args);
    window.clearTimeout = (id) => { timers.delete(id); };
    window.setInterval = (fn, delay, ...args) => addTimer(fn, delay, true, args);
    window.clearInterval = (id) => { timers.delete(id); };
  }

  function invokeTimer(entry) {
    if (typeof entry.fn === 'function') {
      entry.fn(...entry.args);
    } else if (typeof entry.fn === 'string') {
      (0, eval)(entry.fn);
    }
  }

  async function flushMicrotasks() {
    await new Promise((r) => realSetTimeout(r, 0));
  }

  async function runFor(ms) {
    const target = nowMs + Math.max(0, Number(ms) || 0);
    while (true) {
      let earliest = null;
      for (const t of timers.values()) {
        if (t.due <= target && (!earliest || t.due < earliest.due || (t.due === earliest.due && t.id < earliest.id))) {
          earliest = t;
        }
      }
      if (!earliest) break;
      nowMs = earliest.due;
      if (earliest.interval != null) {
        earliest.due = nowMs + earliest.interval;
      } else {
        timers.delete(earliest.id);
      }
      invokeTimer(earliest);
      await flushMicrotasks();
    }
    nowMs = target;
    await flushMicrotasks();
  }

  async function fastForward(ms) {
    const target = nowMs + Math.max(0, Number(ms) || 0);
    nowMs = target;
    const due = [...timers.values()]
      .filter((t) => t.due <= target)
      .sort((a, b) => (a.due - b.due) || (a.id - b.id));
    for (const t of due) {
      if (!timers.has(t.id)) continue;
      if (t.interval != null) {
        t.due = nowMs + t.interval;
      } else {
        timers.delete(t.id);
      }
      invokeTimer(t);
      await flushMicrotasks();
    }
    await flushMicrotasks();
  }

  window.__myctxClock = {
    install,
    pauseAt(ms) {
      install(ms);
      nowMs = ms;
    },
    runFor,
    fastForward,
    hasTimerIn: (ms) => [...timers.values()].some((t) => t.due === nowMs + ms),
    restore() {
      if (!installed) return;
      installed = false;
      window.Date = RealDate;
      window.setTimeout = realSetTimeout;
      window.clearTimeout = realClearTimeout;
      window.setInterval = realSetInterval;
      window.clearInterval = realClearInterval;
      timers.clear();
    },
  };
})();
"#;

#[cfg(test)]
mod tests {
    use super::{FAKE_CLOCK_INIT_JS, LOCATOR_RESOLVER_JS};

    #[test]
    fn locator_resolver_js_supports_all_rust_query_kinds_and_actions() {
        let required_kinds = [
            "step.kind === 'css'",
            "step.kind === 'role'",
            "step.kind === 'label'",
            "step.kind === 'placeholder'",
            "step.kind === 'text'",
            "step.kind === 'filter_has_text'",
            "step.kind === 'first'",
            "step.kind === 'last'",
            "step.kind === 'nth'",
            "step.kind === 'or'",
        ];
        required_kinds.iter().for_each(|needle| {
            assert!(
                LOCATOR_RESOLVER_JS.contains(needle),
                "LOCATOR_RESOLVER_JS missing handler for {needle}"
            );
        });

        let required_actions = [
            "spec.action === 'count'",
            "spec.action === 'any_visible'",
            "spec.action === 'resolve_single'",
            "spec.action === 'info'",
            "spec.action === 'click'",
            "spec.action === 'fill'",
            "spec.action === 'focus'",
        ];
        required_actions.iter().for_each(|needle| {
            assert!(
                LOCATOR_RESOLVER_JS.contains(needle),
                "LOCATOR_RESOLVER_JS missing action {needle}"
            );
        });
    }

    #[test]
    fn fake_clock_init_js_exposes_clock_control_surface() {
        [
            "window.__myctxClock",
            "install",
            "pauseAt",
            "runFor",
            "fastForward",
            "hasTimerIn",
            "restore",
        ]
        .iter()
        .for_each(|symbol| {
            assert!(
                FAKE_CLOCK_INIT_JS.contains(symbol),
                "FAKE_CLOCK_INIT_JS missing symbol {symbol}"
            );
        });
    }
}

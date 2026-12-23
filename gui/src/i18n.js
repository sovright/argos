// Runtime UI localization.
//
// The markup in index.html and the strings built by main.js and
// address-search.js stay in English; they are the source text and the keys.
// When a non-English locale is active this script translates the rendered
// DOM in place and keeps translating whatever the app renders afterwards
// (a MutationObserver), so the wizard logic never has to know about locales.
//
// Three kinds of entry live in a locale dictionary (see i18n-zh-CN.js):
//   exact    English text (whitespace-collapsed) -> translation.
//   mixed    An element whose text is interleaved with inline elements
//            (<em>, <code>, <a>, ...) is translated as one sentence. The key
//            is its text with each inline child written as {0}, {1}, ...; the
//            translation places those same children, possibly reordered.
//   patterns Strings with runtime values. "{0}" in the key matches any text;
//            the matched value is itself translated when it is a known
//            string, otherwise it is kept verbatim (addresses, amounts,
//            error details from the backend).
//
// Values the user typed are never touched: input and textarea contents are
// not text nodes, and only exact or pattern matches are replaced.
(function () {
  "use strict";

  const STORAGE_KEY = "argos.locale";
  const DEFAULT_LOCALE = "en";
  const LOCALE_NAMES = { en: "English", "zh-CN": "简体中文" };
  const DICTIONARIES = { "zh-CN": window.ARGOS_I18N_ZH_CN };
  const ATTRIBUTES = ["placeholder", "title", "aria-label", "alt"];
  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "TEXTAREA", "INPUT", "NOSCRIPT"]);
  const INLINE_TAGS = new Set(["A", "B", "BR", "CODE", "EM", "I", "KBD", "SMALL", "SPAN", "STRONG"]);

  const normalize = (s) => s.replace(/\s+/g, " ").trim();

  function compile(dict) {
    if (!dict) return null;
    const patterns = (dict.patterns || []).map(([source, target]) => {
      const parts = normalize(source).split(/\{(\d+)\}/);
      let re = "^";
      const order = [];
      parts.forEach((part, i) => {
        if (i % 2) { re += "(.+?)"; order.push(Number(part)); }
        else re += part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      });
      return { re: new RegExp(re + "$", "s"), order, target };
    });
    return { exact: dict.exact || {}, mixed: dict.mixed || {}, patterns };
  }

  let locale = DEFAULT_LOCALE;
  let active = null; // compiled dictionary of the current locale, null for English

  function lookup(text, depth) {
    const key = normalize(text);
    if (!key || !active) return null;
    if (Object.prototype.hasOwnProperty.call(active.exact, key)) return active.exact[key];
    if (depth > 3) return null;
    for (const p of active.patterns) {
      const m = p.re.exec(key);
      if (!m) continue;
      const values = [];
      p.order.forEach((slot, i) => { values[slot] = m[i + 1]; });
      return p.target.replace(/\{(\d+)\}/g, (_, n) => {
        const v = values[Number(n)] ?? "";
        return lookup(v, depth + 1) ?? v;
      });
    }
    return null;
  }

  // Translates a whole message (a status line, a confirm() prompt, a
  // notification). Multi-paragraph messages fall back to per-paragraph and
  // then per-line lookup so one unknown paragraph does not hide the rest.
  function t(text) {
    if (!active || typeof text !== "string") return text;
    const whole = lookup(text, 0);
    if (whole != null) return whole;
    if (text.includes("\n")) {
      return text.split(/(\n+)/).map((part) => (/^\n+$/.test(part) ? part : (lookup(part, 0) ?? part))).join("");
    }
    return text;
  }

  // ── DOM translation state ────────────────────────────────────────────────
  // English originals are remembered so switching back to English restores
  // exactly what the app rendered, without a reload.
  const textOriginal = new WeakMap();   // Text -> English nodeValue
  const textWritten = new WeakMap();    // Text -> translated nodeValue we wrote
  const generated = new WeakSet();      // Text nodes created by a mixed translation
  const mixedOriginal = new WeakMap();  // Element -> original childNodes
  const attrOriginal = new WeakMap();   // Element -> { attr: English }
  const touchedText = new Set();
  const touchedMixed = new Set();
  const touchedAttr = new Set();

  function skipped(el) {
    for (let e = el; e; e = e.parentElement) {
      if (SKIP_TAGS.has(e.tagName) || e.getAttribute?.("translate") === "no") return true;
    }
    return false;
  }

  function mixedKey(el) {
    let key = "";
    let slot = 0;
    let hasText = false;
    let hasElement = false;
    for (const node of el.childNodes) {
      if (node.nodeType === Node.TEXT_NODE) {
        key += node.nodeValue;
        if (/\S/.test(node.nodeValue)) hasText = true;
      } else if (node.nodeType === Node.ELEMENT_NODE) {
        if (!INLINE_TAGS.has(node.tagName)) return null;
        key += `{${slot++}}`;
        hasElement = true;
      }
    }
    return hasText && hasElement ? normalize(key) : null;
  }

  function translateMixed(el) {
    if (!active || mixedOriginal.has(el) || skipped(el)) return;
    const key = mixedKey(el);
    if (!key || !Object.prototype.hasOwnProperty.call(active.mixed, key)) return;
    const original = [...el.childNodes];
    const elements = original.filter((n) => n.nodeType === Node.ELEMENT_NODE);
    const next = [];
    active.mixed[key].split(/\{(\d+)\}/).forEach((part, i) => {
      if (i % 2) {
        const child = elements[Number(part)];
        if (child) next.push(child);
      } else if (part) {
        const node = document.createTextNode(part);
        generated.add(node);
        next.push(node);
      }
    });
    mixedOriginal.set(el, original);
    touchedMixed.add(el);
    el.replaceChildren(...next);
  }

  function translateTextNode(node) {
    if (!active || generated.has(node) || !node.parentElement || skipped(node.parentElement)) return;
    const current = node.nodeValue;
    if (textWritten.get(node) === current) return;
    const translated = lookup(current, 0);
    if (translated == null) return;
    const lead = current.match(/^\s*/)[0];
    const trail = current.match(/\s*$/)[0];
    const value = lead + translated + trail;
    textOriginal.set(node, current);
    textWritten.set(node, value);
    touchedText.add(node);
    node.nodeValue = value;
  }

  function translateAttributes(el) {
    // Placeholders and labels on inputs are translated; their values are not.
    if (!active || el.closest?.("[translate=\"no\"]")) return;
    for (const name of ATTRIBUTES) {
      const current = el.getAttribute(name);
      if (!current) continue;
      const saved = attrOriginal.get(el) || {};
      if (saved[name] && saved[name].written === current) continue;
      const translated = lookup(current, 0);
      if (translated == null) continue;
      saved[name] = { english: current, written: translated };
      attrOriginal.set(el, saved);
      touchedAttr.add(el);
      el.setAttribute(name, translated);
    }
  }

  function translateTree(root) {
    if (!active || !root) return;
    if (root.nodeType === Node.TEXT_NODE) { translateTextNode(root); return; }
    if (root.nodeType !== Node.ELEMENT_NODE) return;
    if (root.closest("[translate=\"no\"]")) return;
    // Mixed sentences first, so their text is replaced as a unit before the
    // per-node pass would otherwise translate fragments of it.
    const elements = [root, ...root.querySelectorAll("*")];
    elements.forEach(translateMixed);
    elements.forEach(translateAttributes);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    const nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(translateTextNode);
  }

  function restoreEnglish() {
    for (const el of touchedMixed) {
      const original = mixedOriginal.get(el);
      if (original) el.replaceChildren(...original);
      mixedOriginal.delete(el);
    }
    touchedMixed.clear();
    for (const node of touchedText) {
      if (textWritten.get(node) === node.nodeValue) node.nodeValue = textOriginal.get(node);
      textWritten.delete(node);
      textOriginal.delete(node);
    }
    touchedText.clear();
    for (const el of touchedAttr) {
      const saved = attrOriginal.get(el) || {};
      for (const [name, { english, written }] of Object.entries(saved)) {
        if (el.getAttribute(name) === written) el.setAttribute(name, english);
      }
      attrOriginal.delete(el);
    }
    touchedAttr.clear();
  }

  const observer = new MutationObserver((records) => {
    for (const r of records) {
      if (r.type === "childList") {
        // The app replaced the content of an element we had translated as a
        // sentence: its saved English children are stale, so forget them.
        if (mixedOriginal.has(r.target)) {
          mixedOriginal.delete(r.target);
          touchedMixed.delete(r.target);
        }
        if (r.target.nodeType === Node.ELEMENT_NODE) translateMixed(r.target);
        r.addedNodes.forEach((n) => { if (n.isConnected) translateTree(n); });
        if (r.target.nodeType === Node.ELEMENT_NODE && r.removedNodes.length) {
          r.target.childNodes.forEach((n) => { if (n.nodeType === Node.TEXT_NODE) translateTextNode(n); });
        }
      } else if (r.type === "characterData") {
        translateTextNode(r.target);
      } else if (r.type === "attributes") {
        translateAttributes(r.target);
      }
    }
    // Drop the records our own edits just produced.
    observer.takeRecords();
  });

  function startObserving() {
    observer.observe(document.documentElement, {
      subtree: true, childList: true, characterData: true,
      attributes: true, attributeFilter: ATTRIBUTES,
    });
  }

  function storedLocale() {
    try { return window.localStorage.getItem(STORAGE_KEY); } catch { return null; }
  }

  function preferredLocale() {
    const stored = storedLocale();
    if (stored && LOCALE_NAMES[stored]) return stored;
    const langs = navigator.languages?.length ? navigator.languages : [navigator.language || ""];
    // Simplified Chinese is the only translation; offer it to any zh-* user
    // and let them switch back from the sidebar.
    return langs.some((l) => /^zh\b/i.test(l || "")) ? "zh-CN" : DEFAULT_LOCALE;
  }

  function setLocale(next, { persist = true } = {}) {
    if (!LOCALE_NAMES[next] || (next !== DEFAULT_LOCALE && !DICTIONARIES[next])) next = DEFAULT_LOCALE;
    observer.disconnect();
    restoreEnglish();
    locale = next;
    active = next === DEFAULT_LOCALE ? null : compile(DICTIONARIES[next]);
    document.documentElement.lang = next === DEFAULT_LOCALE ? "en" : next;
    if (persist) {
      try { window.localStorage.setItem(STORAGE_KEY, next); } catch { /* storage unavailable */ }
    }
    if (active) translateTree(document.documentElement);
    const titled = lookup("Argos", 0);
    if (titled) document.title = titled;
    const select = document.getElementById("language-select");
    if (select && select.value !== next) select.value = next;
    startObserving();
  }

  window.argosI18n = {
    t,
    get locale() { return locale; },
    setLocale,
    locales: { ...LOCALE_NAMES },
  };

  const select = document.getElementById("language-select");
  if (select) {
    select.addEventListener("change", () => setLocale(select.value));
  }
  setLocale(preferredLocale(), { persist: false });
})();

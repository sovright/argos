const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { chromium, webkit } = require("../../gui/node_modules/playwright");

// Run with: cd gui && npm ci && npx playwright install chromium && npm run test:layout
// Covers the runtime localization in gui/src/i18n.js and its zh-CN dictionary.
const root = path.resolve(__dirname, "../..");
let browser;
before(async () => {
  browser = await (process.env.LAYOUT_BROWSER === "webkit" ? webkit : chromium).launch();
});
after(async () => { await browser?.close(); });

// Names, addresses and technical tokens that read the same in Chinese.
const UNTRANSLATED = new Set([
  "Argos", "Sovright", "Least Authority", "ZecWallet Lite", "Sapling", "Orchard + Ironwood",
  "github.com/sovright/argos/discussions", "support@sovright.com", "zcashd",
  "operator-id=https://independent.example:443", "you@example.com", "t1… zs… or u1…",
]);

async function pageIn(locale, viewport = { width: 1320, height: 880 }) {
  const page = await browser.newPage({ viewport });
  const errors = [];
  page.on("pageerror", (err) => errors.push(err.message));
  await page.route("http://argos-i18n.test/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    // Localization must not depend on the wizard logic or Tauri.
    if (pathname === "/main.js") return route.fulfill({ body: "", contentType: "text/javascript" });
    const file = path.join(root, "gui/src", pathname === "/" ? "index.html" : pathname);
    const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".svg": "image/svg+xml" };
    try {
      await route.fulfill({ body: await fs.readFile(file), contentType: types[path.extname(file)] });
    } catch {
      await route.fulfill({ status: 404 });
    }
  });
  if (locale) await page.addInitScript((l) => localStorage.setItem("argos.locale", l), locale);
  await page.goto("http://argos-i18n.test/");
  page.errors = errors;
  return page;
}

function untranslated(page) {
  return page.evaluate(() => {
    const out = new Set();
    const norm = (s) => s.replace(/\s+/g, " ").trim();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      if (node.parentElement.closest('[translate="no"], textarea, pre, code')) continue;
      const text = norm(node.nodeValue);
      if (/[A-Za-z]{2,}/.test(text) && !/[\u4e00-\u9fff]/.test(text)) out.add(text);
    }
    for (const el of document.querySelectorAll("[placeholder], [title], [aria-label], [alt]")) {
      if (el.closest('[translate="no"]')) continue;
      for (const name of ["placeholder", "title", "aria-label", "alt"]) {
        const value = el.getAttribute(name);
        if (value && /[A-Za-z]{2,}/.test(value) && !/[\u4e00-\u9fff]/.test(value)) out.add(norm(value));
      }
    }
    return [...out];
  });
}

test("every static string in index.html has a Simplified Chinese translation", async () => {
  const page = await pageIn("zh-CN");
  try {
    assert.deepEqual(page.errors, []);
    assert.equal(await page.evaluate(() => document.documentElement.lang), "zh-CN");
    const missing = (await untranslated(page)).filter((text) => !UNTRANSLATED.has(text));
    assert.deepEqual(missing, [], "add these to gui/src/i18n-zh-CN.js");
  } finally {
    await page.close();
  }
});

test("every mixed-sentence key in the dictionary still exists in index.html", async () => {
  const page = await pageIn("en");
  try {
    const stale = await page.evaluate(() => {
      const INLINE = new Set(["A", "B", "BR", "CODE", "EM", "I", "KBD", "SMALL", "SPAN", "STRONG"]);
      const keys = new Set();
      for (const el of document.querySelectorAll("body *")) {
        let key = "";
        let slot = 0;
        let ok = true;
        for (const n of el.childNodes) {
          if (n.nodeType === Node.TEXT_NODE) key += n.nodeValue;
          else if (n.nodeType === Node.ELEMENT_NODE) {
            if (!INLINE.has(n.tagName)) { ok = false; break; }
            key += `{${slot++}}`;
          }
        }
        if (ok) keys.add(key.replace(/\s+/g, " ").trim());
      }
      return Object.keys(window.ARGOS_I18N_ZH_CN.mixed).filter((k) => !keys.has(k));
    });
    assert.deepEqual(stale, [], "these mixed keys no longer match index.html; update or remove them");
  } finally {
    await page.close();
  }
});

test("translations keep every placeholder and add none", async () => {
  const page = await pageIn("en");
  try {
    const bad = await page.evaluate(() => {
      const slots = (s) => (s.match(/\{\d+\}/g) || []).sort().join(",");
      const dict = window.ARGOS_I18N_ZH_CN;
      return [...Object.entries(dict.mixed), ...dict.patterns]
        .filter(([en, zh]) => slots(en) !== slots(zh))
        .map(([en]) => en);
    });
    assert.deepEqual(bad, []);
  } finally {
    await page.close();
  }
});

test("text the app renders later is translated, and unknown values pass through", async () => {
  const page = await pageIn("zh-CN");
  try {
    const seen = await page.evaluate(async () => {
      const el = document.getElementById("scan-message");
      const settle = () => new Promise((r) => setTimeout(r, 0));
      const out = [];
      el.textContent = "Starting scan…";
      await settle();
      out.push(el.textContent);
      el.textContent = "Found 1.50000000 ZEC on account 3 — Sapling (scanned through block 2,100,000). ";
      await settle();
      out.push(el.textContent);
      el.textContent = "✗ Auto-detect failed: transport error: connection refused";
      await settle();
      out.push(el.textContent);
      // Backend detail the dictionary does not know stays exactly as sent.
      el.textContent = "u1qqqqexampleaddress";
      await settle();
      out.push(el.textContent);
      out.push(window.argosI18n.t("Delete the recovery workspace?\n\nThis permanently removes the viewing keys and note cache for this seed from disk. Make sure you have verified the swept funds in your destination wallet first.\n\nNote: on SSDs this is not a cryptographic wipe — the data may persist at the block-device level until the cells are overwritten."));
      return out;
    });
    assert.equal(seen[0], "正在开始扫描…");
    assert.equal(seen[1], "在账户 3 中发现 1.50000000 ZEC — Sapling（已扫描至区块 2,100,000）。 ");
    assert.equal(seen[2], "✗ 自动检测失败：transport error: connection refused");
    assert.equal(seen[3], "u1qqqqexampleaddress");
    assert.match(seen[4], /^删除恢复工作区？\n\n这将从磁盘永久删除.*\n\n注意：/s);
  } finally {
    await page.close();
  }
});

test("switching back to English restores the original markup exactly", async () => {
  const page = await pageIn("en");
  try {
    const result = await page.evaluate(async () => {
      const settle = () => new Promise((r) => setTimeout(r, 0));
      const english = document.body.innerHTML;
      const select = document.getElementById("language-select");
      select.value = "zh-CN";
      select.dispatchEvent(new Event("change"));
      await settle();
      const chinese = document.body.innerHTML;
      // The app keeps writing English while Chinese is shown.
      document.getElementById("scan-message").textContent = "Starting scan…";
      await settle();
      const translatedLive = document.getElementById("scan-message").textContent;
      document.getElementById("scan-message").textContent = "";
      await settle();
      select.value = "en";
      select.dispatchEvent(new Event("change"));
      await settle();
      return {
        changed: chinese !== english,
        translatedLive,
        restored: document.body.innerHTML === english,
        stored: localStorage.getItem("argos.locale"),
        lang: document.documentElement.lang,
      };
    });
    assert.equal(result.changed, true);
    assert.equal(result.translatedLive, "正在开始扫描…");
    assert.equal(result.restored, true);
    assert.equal(result.stored, "en");
    assert.equal(result.lang, "en");
  } finally {
    await page.close();
  }
});

test("typed values are never rewritten", async () => {
  const page = await pageIn("zh-CN");
  try {
    const value = await page.evaluate(async () => {
      const seed = document.getElementById("seed-input");
      seed.value = "Continue Cancel Accept";
      await new Promise((r) => setTimeout(r, 0));
      return seed.value;
    });
    assert.equal(value, "Continue Cancel Accept");
  } finally {
    await page.close();
  }
});

for (const viewport of [{ width: 1320, height: 880 }, { width: 780, height: 640 }]) {
  test(`Chinese sidebar fits at ${viewport.width}x${viewport.height}`, async () => {
    const page = await pageIn("zh-CN", viewport);
    try {
      const overflow = await page.evaluate(() => {
        document.querySelectorAll(".guide-overlay").forEach((el) => { el.style.display = "none"; });
        const sidebar = document.querySelector(".sidebar");
        return [...sidebar.querySelectorAll("li, button, select, p")]
          .filter((el) => el.scrollWidth > el.clientWidth + 1)
          .map((el) => el.textContent.trim());
      });
      assert.deepEqual(overflow, []);
    } finally {
      await page.close();
    }
  });
}

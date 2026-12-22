#!/usr/bin/env node
// SPDX-License-Identifier: BUSL-1.1
//
// Use of this source code is governed by the Business Source License 1.1
// in the LICENSE file at the root of this repository; on its Change Date
// each version converts to the Mozilla Public License 2.0.

// Renders one page of a LIVE control plane in a real Chromium for the
// real-stack integration receipts (the rendered-UI legs of capabilities.yaml
// real_stack_proof cells). Unlike scripts/web_rendered_a11y.mjs, which renders
// the bundle against fixtures, this drives the real single-page app the control
// plane serves at /ui/ against its real API, as a signed-in user.
//
// Input (stdin, JSON):
//   { "url": "http://127.0.0.1:PORT/ui/...",
//     "cookies": [{"name": "probectl_session", "value": "..."}],
//     "expect": ["text that must render", ...],
//     "absent": ["text that must NOT render", ...],
//     "steps": [{"click": "accessible name", "role": "button",
//                "expect": ["text that must render after the click"],
//                "gone": true, "vanish": "another control's name"},
//               {"fill": "#css-selector", "value": "typed text"},
//               {"select": "css-selector of a <select>", "value": "option value"},
//               {"upload": "css-selector of a file input", "value": "/path/to/file"},
//               {"click": "Export", "role": "link", "download": "/path/to/save"},
//               {"click": "Erase", "within": "[role=dialog]"}],
//     "controls": [{"role": "button", "name": "accessible name"}],
//     "screenshot": "/path/to/receipt.png", "screenshotAt": "#css-selector",
//     "trustCertFiles": ["/path/to/server-leaf.pem"],
//     "timeoutMs": 30000 }
// A step clicks the ONE element with that role and exact accessible name — an
// ambiguous or missing control fails the step rather than clicking a guess —
// then waits for its expected text and, with "gone", for that control to leave
// the page — the UI re-rendered from the server's answer, so the action took
// effect; "vanish" waits the same way for another control (say, the row
// action a confirm dialog completes). A "fill" step types into the ONE
// element its CSS selector matches (a
// third-party form such as an IdP login page); a "select" step chooses the
// option with that value in the ONE <select> its selector matches; an
// "upload" step gives the ONE file input its selector matches a file. A click
// step with "download" expects the click to start a download and saves the
// file at that path; "within" looks for the control only inside the ONE
// element its CSS selector matches (a dialog whose submit button shares the
// name of the control that opened it). "controls" must be visible by
// role and exact accessible name after the last step. The absent texts are
// checked on the first render and again after the last step.
// "trustCertFiles" are the leaf certificates of HTTPS servers under a
// throwaway test CA (an HTTPS control plane, an IdP): the browser trusts their
// public keys outright (--ignore-certificate-errors-spki-list), so every
// handshake verifies on its first attempt. (Ignoring certificate errors
// instead makes Chromium fail and retry each new connection, which under load
// ends in ERR_TOO_MANY_RETRIES.) It never changes what the control plane
// itself verifies.
// Output (stdout, JSON): { missing, present, title, url, errors, text, cookies }.
// The Go side (internal/testsupport.RenderUI) asserts on it.
//
// Playwright comes from browser-worker's pinned dependency, as in the a11y
// gate. PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH selects a local Chromium when the
// pinned browser is not installed (CI installs it).

import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { navigateInitialPage } from "./realstack_navigation.mjs";

const repoRoot = dirname(dirname(fileURLToPath(import.meta.url)));
const bwRequire = createRequire(join(repoRoot, "browser-worker", "package.json"));

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  const spec = JSON.parse(await readStdin());
  if (spec.theme && !["light", "dark"].includes(spec.theme)) {
    throw new Error("unknown served render theme");
  }
  const timeout = spec.timeoutMs ?? 30000;
  const { chromium } = bwRequire("playwright");
  const pinned = (spec.trustCertFiles ?? []).map((file) =>
    createHash("sha256")
      .update(new X509Certificate(readFileSync(file)).publicKey.export({ type: "spki", format: "der" }))
      .digest("base64"),
  );
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || undefined,
    args: pinned.length > 0 ? [`--ignore-certificate-errors-spki-list=${pinned.join(",")}`] : [],
  });
  const result = { missing: [], present: [], title: "", url: "", errors: [], text: "", cookies: [] };
  try {
    // Audit the settled colors in each theme using the browser's supported
    // reduced-motion preference. Async updates can start another transition
    // after the animation wait and before axe reads the computed colors.
    const context = await browser.newContext({
      reducedMotion: spec.accessibility ? "reduce" : undefined,
    });
    if (spec.accessibility) {
      // Existing hash-locked web dev dependency, injected by the browser
      // driver before navigation. Product CSP and listeners stay unchanged.
      await context.addInitScript({ path: join(repoRoot, "web/node_modules/axe-core/axe.min.js") });
    }
    const origin = new URL(spec.url).origin;
    await context.addCookies((spec.cookies ?? []).map((c) => ({ name: c.name, value: c.value, url: origin })));
    const page = await context.newPage();
    page.on("pageerror", (err) => result.errors.push(String(err)));
    page.on("requestfailed", (req) => result.errors.push(`request failed: ${req.url()} ${req.failure()?.errorText ?? ""}`));
    page.on("response", (resp) => {
      if (resp.status() >= 400) result.errors.push(`HTTP ${resp.status()}: ${resp.url()}`);
    });
    await navigateInitialPage(page, spec.url, timeout, spec.absent ?? []);
    const deadline = Date.now() + timeout;
    const remaining = () => Math.max(1000, deadline - Date.now());
    const awaitTexts = async (texts, within) => {
      const scope = within ? page.locator(within) : page;
      for (const want of texts ?? []) {
        try {
          // Any visible match counts: the first in DOM order may be hidden
          // (a closed <select>'s option), which is not a missing text.
          await scope.getByText(want, { exact: false }).filter({ visible: true }).first()
            .waitFor({ state: "visible", timeout: remaining() });
        } catch {
          result.missing.push(want);
        }
      }
    };
    // A login lands through redirects and client-side routing, so a read can
    // race a navigation ("execution context was destroyed"): retry it briefly.
    // A read that still fails is recorded and yields the fallback, so the
    // result (and why it failed) is always reported.
    const settled = async (read, fallback) => {
      for (let attempt = 0; ; attempt++) {
        try {
          return await read();
        } catch (err) {
          if (attempt >= 10 || page.isClosed()) {
            result.errors.push(`page read failed: ${String(err).split("\n")[0]}`);
            return fallback;
          }
          await new Promise((resolve) => setTimeout(resolve, 250));
        }
      }
    };
    const absentNow = async (texts = spec.absent, within = "body") => {
      const text = await settled(() => page.locator(within).innerText({ timeout: remaining() }), "");
      for (const t of texts ?? []) {
        if (text.includes(t) && !result.present.includes(t)) result.present.push(t);
      }
      return text;
    };
    await awaitTexts(spec.expect);
    if (spec.theme) {
      const toggle = page.getByRole("button", { name: /^Switch theme \(current: (light|dark)\)$/ });
      await toggle.waitFor({ state: "visible", timeout: remaining() });
      if (await page.locator("html").getAttribute("data-theme") !== spec.theme) {
        await toggle.click({ timeout: remaining() });
      }
      await page.waitForFunction((theme) =>
        document.documentElement.dataset.theme === theme &&
        document.documentElement.classList.contains("dark") === (theme === "dark"),
      spec.theme, { timeout: remaining() });
    }
    let body = await absentNow();
    for (const step of spec.steps ?? []) {
      if (result.missing.length > 0) break;
      if (step.fill) {
        try {
          await page.locator(step.fill).fill(step.value ?? "", { timeout: remaining() });
        } catch (err) {
          result.missing.push(`fill "${step.fill}": ${String(err).split("\n")[0]}`);
          break;
        }
        continue;
      }
      if (step.upload) {
        try {
          await page.locator(step.upload).setInputFiles(step.value, { timeout: remaining() });
        } catch (err) {
          result.missing.push(`upload "${step.upload}": ${String(err).split("\n")[0]}`);
          break;
        }
        continue;
      }
      if (step.select) {
        try {
          await page.locator(step.select).selectOption(step.value ?? "", { timeout: remaining() });
        } catch (err) {
          result.missing.push(`select "${step.select}": ${String(err).split("\n")[0]}`);
          break;
        }
        continue;
      }
      const scope = step.within ? page.locator(step.within) : page;
      const control = step.summary
        ? scope.locator("summary").filter({ hasText: new RegExp(`^${step.click.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) })
        : scope.getByRole(step.role ?? "button", { name: step.click, exact: true });
      try {
        if (step.download) {
          const [download] = await Promise.all([
            page.waitForEvent("download", { timeout: remaining() }),
            control.click({ timeout: remaining() }),
          ]);
          await download.saveAs(step.download);
          const failure = await download.failure();
          if (failure) throw new Error(`download failed: ${failure}`);
        } else {
          await control.click({ timeout: remaining() });
        }
      } catch (err) {
        result.missing.push(`click ${step.summary ? "summary" : step.role ?? "button"} "${step.click}": ${String(err).split("\n")[0]}`);
        break;
      }
      await awaitTexts(step.expect, step.expectWithin);
      if (step.absent?.length) await absentNow(step.absent, step.expectWithin);
      if (step.gone) {
        try {
          await control.waitFor({ state: "detached", timeout: remaining() });
        } catch {
          result.missing.push(`"${step.click}" was still offered after the click`);
        }
      }
      if (step.vanish) {
        try {
          await page
            .getByRole(step.role ?? "button", { name: step.vanish, exact: true })
            .waitFor({ state: "detached", timeout: remaining() });
        } catch {
          result.missing.push(`"${step.vanish}" was still offered after clicking "${step.click}"`);
        }
      }
    }
    for (const c of spec.controls ?? []) {
      if (result.missing.length > 0) break;
      try {
        const scope = c.within ? page.locator(c.within) : page;
        const controls = scope.getByRole(c.role, { name: c.name, exact: true });
        await controls.first().waitFor({ state: "visible", timeout: remaining() });
        if (c.count !== undefined) {
          const actual = await controls.count();
          if (actual !== c.count) result.missing.push(`${c.role} "${c.name ?? ""}" count ${actual}, expected ${c.count}`);
        }
      } catch {
        result.missing.push(`${c.role} "${c.name ?? ""}"`);
      }
    }
    if ((spec.steps ?? []).length > 0 || (spec.controls ?? []).length > 0) body = await absentNow();
    result.theme = await page.locator("html").getAttribute("data-theme") ?? "";
    if (spec.screenshot && spec.screenshotAt) {
      // Opt-in receipt of a section below the fold: the console scrolls in
      // its own pane, so scroll the ONE matching element to the pane's top
      // and capture what the user then sees.
      await page.locator(spec.screenshotAt).evaluate((element) => element.scrollIntoView({ block: "start" }));
      await page.screenshot({ path: spec.screenshot });
    } else if (spec.screenshot) {
      // Opt-in receipt: the whole rendered page after the steps, captured
      // from the top so sticky headers sit where the user sees them.
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.screenshot({ path: spec.screenshot, fullPage: true });
    }
    if (spec.theme && (result.theme !== spec.theme ||
        await page.locator("html").evaluate((root) => root.classList.contains("dark")) !== (spec.theme === "dark"))) {
      result.missing.push("requested served theme selectors");
    }
    if (spec.accessibility) {
      // Theme transitions and entering dialogs can blend their colors until
      // finite motion settles. Recurring indicators can remain animated.
      await page.waitForFunction(() => !document.getAnimations().some(
        (animation) => (animation.pending || animation.playState === "running") &&
          Number.isFinite(animation.effect?.getComputedTiming().endTime),
      ), undefined, { timeout: remaining() });
      result.accessibility = await page.evaluate(async () => {
        const report = await globalThis.axe.run(
          { include: [["body"]], exclude: [["svg[aria-hidden='true']"]] },
          { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] } },
        );
        return {
          executed: true,
          passes: report.passes.length,
          incomplete: report.incomplete.length,
          violations: report.violations.map((rule) => ({
            id: rule.id, impact: rule.impact,
            targets: rule.nodes.map((node) => node.target),
            contrast: rule.id === "color-contrast" ? rule.nodes.map((node) => {
              const data = node.any.find((check) => check.id === "color-contrast")?.data;
              const opacities = [];
              let selected = null;
              try { selected = document.querySelector(node.target.join(" ")); } catch { /* Shadow/frame selectors may not address this document. */ }
              for (let element = selected; element; element = element.parentElement) {
                const opacity = getComputedStyle(element).opacity;
                if (opacity !== "1") opacities.push(opacity);
              }
              return {
                foreground: data?.fgColor ?? "",
                background: data?.bgColor ?? "",
                ratio: data?.contrastRatio ?? 0,
                expected: data?.expectedContrastRatio ?? "",
                opacities,
              };
            }) : undefined,
          })),
        };
      });
    }
    result.title = await settled(() => page.title(), "");
    result.url = page.url();
    result.text = body.slice(0, 6000);
    result.cookies = (await settled(() => context.cookies(), [])).map(({ name, value, domain, path }) => ({ name, value, domain, path }));
  } finally {
    await browser.close();
  }
  process.stdout.write(JSON.stringify(result));
}

main().catch((err) => {
  process.stderr.write(String(err?.stack ?? err));
  process.exit(2);
});

// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// The extension against a relay core and agents: the fragment read
// once and cleared, session bytes end to end, each close code of the relay
// path mapped to the CLI's class and exit, retries only where no byte was
// sent, a relay restart mid-session reopened without re-sending, the direct
// path first and "relay only". The first open's control session (the direct
// path's) is a WebSocket of its own: an agent without b1 refuses it and the
// stream takes another; a refusal or close at its open is the stream's
// answer, no second WebSocket.

import { expect, type Frame, type Page } from "@playwright/test";
import { count, fault, restart, state, test, type Ext, type World } from "./world";

// open returns the extension page's frame (page below; the tab is tab).
const open = (tab: Page, ext: Ext, address: string, query = "") => ext(tab, `/open.html${query}#${encodeURIComponent(address)}`);
const statusEl = (page: Frame) => page.locator("#status");

async function send(page: Frame, line: string) {
  await page.locator("#send").fill(line);
  await page.locator("#send").press("Enter");
}

test("an address in the fragment is read once and cleared; the session's bytes come back", async ({ page: tab, ext, world }) => {
  const { echo } = await state(world);
  await count(world);
  const page = await open(tab, ext, echo);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  expect(page.url()).not.toContain("#");
  expect(page.url()).not.toContain(echo);
  await expect(page.locator("#path")).toHaveText("relay");
  await send(page, "hello over nf1");
  await expect(page.locator("#out")).toHaveText("hello over nf1\n");
  expect(await count(world)).toBe(2); // the control session (no b1) and the stream
});

test("an unknown address: not served (close 4003, exit 3), not retried", async ({ page: tab, ext, world }) => {
  const { unknown } = await state(world);
  await count(world);
  const page = await open(tab, ext, unknown);
  await expect(statusEl(page)).toHaveAttribute("data-error", "not_served");
  await expect(statusEl(page)).toHaveAttribute("data-exit", "3");
  await expect(statusEl(page)).toHaveAttribute("data-code", "4003");
  expect(await count(world)).toBe(1);
});

test("not an address: refused before any connection", async ({ page: tab, ext, world }) => {
  await count(world);
  const page = await open(tab, ext, "nf1notanaddress");
  await expect(statusEl(page)).toHaveAttribute("data-error", "address");
  expect(await count(world)).toBe(0);
});

// Each refusal the relay gives at the open: its class and exit, and one
// attempt only (a refusal is an answer, not an outage).
for (const [code, kind, exit] of [
  [4004, "refused", 4],
  [4009, "balance", 9],
  [1011, "reset", 0],
  [1001, "idle", 0],
  [1003, "protocol", 0],
  [1000, "closed", 0],
] as const) {
  test(`close ${code} at the open: ${kind}, exit ${exit}, not retried`, async ({ page: tab, ext, world }) => {
    const { echo } = await state(world);
    await count(world);
    await fault(world, code, 1);
    const page = await open(tab, ext, echo);
    await expect(statusEl(page)).toHaveAttribute("data-error", kind);
    await expect(statusEl(page)).toHaveAttribute("data-exit", String(exit));
    await expect(statusEl(page)).toHaveAttribute("data-code", String(code));
    expect(await count(world)).toBe(1);
    await fault(world, 0, 0);
  });
}

// An unreachable relay path (1013 no route now, 1006 dropped) is retried:
// no byte of the stream was sent. Past the retries: unreachable, exit 5.
for (const code of [1013, 1006]) {
  test(`close ${code} at the open: retried, then unreachable (exit 5)`, async ({ page: tab, ext, world }) => {
    const { echo } = await state(world);
    await count(world);
    await fault(world, code, 100);
    const page = await open(tab, ext, echo);
    await expect(statusEl(page)).toHaveAttribute("data-error", "unreachable");
    await expect(statusEl(page)).toHaveAttribute("data-exit", "5");
    await expect(statusEl(page)).toHaveAttribute("data-code", String(code));
    expect(await count(world)).toBe(5); // the open and its 4 retries
    await fault(world, 0, 0);
  });
}

test("a relay path unreachable twice opens on the third attempt", async ({ page: tab, ext, world }) => {
  const { echo } = await state(world);
  await count(world);
  await fault(world, 1013, 2);
  const page = await open(tab, ext, echo);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  expect(await count(world)).toBe(4); // the control session's third attempt (no b1), then the stream
  await send(page, "third time");
  await expect(page.locator("#out")).toHaveText("third time\n");
});

test("a relay restart mid-session: the stream fails, the page reopens, nothing is sent twice", async ({ page: tab, ext, world }) => {
  const { echo } = await state(world);
  const page = await open(tab, ext, echo);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  await send(page, "before");
  await expect(page.locator("#out")).toHaveText("before\n");
  const states: string[] = [];
  tab.on("console", (m) => states.push(m.text()));
  await tab.exposeFunction("seen", (s: string) => states.push(s));
  await page.evaluate(() => {
    const el = document.getElementById("status")!;
    new MutationObserver(() => (window as unknown as { seen(s: string): void }).seen(el.dataset.state ?? "")).observe(el, { attributes: true });
  });
  await restart(world);
  await expect.poll(() => states.includes("reopening")).toBe(true);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open", { timeout: 60_000 });
  await send(page, "after");
  await expect(page.locator("#out")).toHaveText("before\nafter\n");
});

test("the direct path first: the first stream takes a data channel, the next too; relay only never does", async ({ page: tab, ext, world }) => {
  const { direct } = await state(world);
  await count(world);
  let page = await open(tab, ext, direct);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  await expect(page.locator("#path")).toHaveText("direct");
  await send(page, "over a data channel");
  await expect(page.locator("#out")).toContainText("over a data channel\n");
  await page.locator("#again").click();
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  await expect(page.locator("#path")).toHaveText("direct");
  expect(await count(world)).toBe(1); // the control session only

  await count(world);
  page = await open(tab, ext, direct, "?relay=only");
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  for (let i = 0; i < 3; i++) {
    await page.locator("#again").click();
    await expect(statusEl(page)).toHaveAttribute("data-state", "open");
    await expect(page.locator("#path")).toHaveText("relay");
  }
  expect(await count(world)).toBe(4); // the streams only, no control session
});

test("no direct path forms: the first stream takes the relay path after the 5 s wait", async ({ page: tab, ext, world, browserName }) => {
  // Firefox counted 4 front connections, not 2, in 2 of 5 runs (load 1.3
  // and 9.9 on 16 CPUs: not load). Both times right after the direct-path
  // test in the same worker, with "direct path: error" logged; not seen in
  // 30 runs of this test alone on a VM nor in 4 local full runs. The cause
  // is open: a known fault.
  test.fixme(browserName === "firefox", "front connection count after the direct-path test: cause open (limit 2026-12-23)");
  const { blocked } = await state(world);
  await count(world);
  const start = Date.now();
  const page = await open(tab, ext, blocked);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  expect(Date.now() - start).toBeGreaterThanOrEqual(5000);
  await expect(page.locator("#path")).toHaveText("relay");
  await send(page, "after the wait");
  await expect(page.locator("#out")).toHaveText("after the wait\n");
  expect(await count(world)).toBe(2); // the control session and the stream
});

export type { World };

test("an HTTP service's page renders without its script; other types download", async ({ page: tab, ext, world }) => {
  const { web } = await state(world);
  const page = await open(tab, ext, web);
  await expect(statusEl(page)).toHaveAttribute("data-state", "open");
  await page.locator("#http-form button").click();
  await expect(page.locator("#http-status")).toHaveText("200 text/html; charset=utf-8");
  await expect(page.locator("#view")).toHaveAttribute("sandbox", "");
  await expect(page.frameLocator("#view").locator("#t")).toHaveText("served over nf1");
  await page.locator("#http-path").fill("/file");
  await page.locator("#http-form button").click();
  await expect(page.locator("#view")).toBeHidden();
  const download = tab.waitForEvent("download");
  await page.locator("#http-status a").click();
  const d = await download;
  const chunks: Buffer[] = [];
  for await (const c of await d.createReadStream()) chunks.push(c as Buffer);
  expect(Buffer.concat(chunks).toString()).toBe("file bytes");
});

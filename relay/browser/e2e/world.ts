// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// The e2e world: the harness (e2e/harness: a relay core with nf1 over
// WebSocket, two agents, the TLS front relay.test) and Chromium or Firefox
// with the unpacked extension, relay.test mapped to the front.

import { test as base, chromium, firefox, type BrowserContext, type Frame, type Page } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import { createInterface } from "node:readline";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export interface World {
  front: string;
  ctrl: string;
  spki: string;
  child: ChildProcess;
}

const dist = path.resolve(__dirname, "../dist");
const harness = process.env.NF1_HARNESS ?? path.resolve(__dirname, ".harness/harness");

async function startHarness(): Promise<World> {
  const child = spawn(harness, [], { stdio: ["pipe", "pipe", "inherit"] });
  const line = await new Promise<string>((resolve, reject) => {
    child.once("exit", (code) => reject(new Error(`harness exited ${code}`)));
    createInterface({ input: child.stdout! }).once("line", resolve);
  });
  return { ...(JSON.parse(line) as Omit<World, "child">), child };
}

const geckoId = "nf1@nfltr.xyz";
const geckoOrigin = "moz-extension://0e7d5b6a-3c1f-4a8e-9b2d-6f4c8a1e5d30"; // its UUID set by pref

const listen = (s: net.Server) => new Promise<number>((r) => s.listen(0, "127.0.0.1", () => r((s.address() as net.AddressInfo).port)));

// relay.test in Firefox: no host-resolver-rules, so an HTTP proxy whose every
// CONNECT goes to the front.
async function frontProxy(front: string): Promise<{ port: number; server: net.Server }> {
  const [host, port] = [front.slice(0, front.lastIndexOf(":")), Number(front.slice(front.lastIndexOf(":") + 1))];
  const server = createServer().on("connect", (_req, sock, head) => {
    const up = net.connect(port, host, () => {
      sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      up.write(head);
      up.pipe(sock).pipe(up);
    });
    up.on("error", () => sock.destroy());
    sock.on("error", () => up.destroy());
  });
  return { port: await listen(server), server };
}

// installTemporaryAddon over Firefox's remote debugging protocol (packets
// "<length>:<json>"): what about:debugging's "Load Temporary Add-on" does.
async function installAddon(port: number, dir: string): Promise<void> {
  const sock = net.connect(port, "127.0.0.1");
  await new Promise<void>((resolve, reject) => sock.once("connect", resolve).once("error", reject));
  const packets: Record<string, unknown>[] = [];
  let waiting: (() => void) | undefined;
  let buf = Buffer.alloc(0);
  sock.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    for (let i; (i = buf.indexOf(":")) > 0 && buf.length >= i + 1 + Number(buf.subarray(0, i)); ) {
      const n = Number(buf.subarray(0, i));
      packets.push(JSON.parse(buf.subarray(i + 1, i + 1 + n).toString()));
      buf = buf.subarray(i + 1 + n);
    }
    waiting?.();
  });
  const next = async () => {
    while (!packets.length) await new Promise<void>((r) => (waiting = r));
    const p = packets.shift()!;
    if (p.error) throw new Error(`firefox rdp: ${p.error} ${p.message}`);
    return p;
  };
  const request = (p: object) => {
    const s = JSON.stringify(p);
    sock.write(`${Buffer.byteLength(s)}:${s}`);
    return next();
  };
  try {
    await next(); // the root's greeting
    const root = await request({ to: "root", type: "getRoot" });
    await request({ to: root.addonsActor, type: "installTemporaryAddon", addonPath: dir });
  } finally {
    sock.destroy();
  }
}

async function launchFirefox(world: World): Promise<BrowserContext> {
  const free = net.createServer();
  const rdp = await listen(free);
  await new Promise((r) => free.close(r));
  const proxy = await frontProxy(world.front);
  const ctx = await firefox.launchPersistentContext("", {
    headless: true,
    ignoreHTTPSErrors: true,
    proxy: { server: `http://127.0.0.1:${proxy.port}`, bypass: "127.0.0.1" },
    args: ["-start-debugger-server", String(rdp)],
    firefoxUserPrefs: {
      "devtools.debugger.remote-enabled": true,
      "devtools.debugger.prompt-connection": false,
      "extensions.webextensions.uuids": JSON.stringify({ [geckoId]: geckoOrigin.slice("moz-extension://".length) }),
      // the agents' loopback candidates, as Chromium's WebRtcHideLocalIpsWithMdns off
      "media.peerconnection.ice.loopback": true,
      "media.peerconnection.ice.obfuscate_host_addresses": false,
    },
  });
  // Playwright's Firefox (Juggler) drives no moz-extension:// top-level
  // document, only a frame: the e2e copy of the extension lets a loopback
  // page frame its pages (web_accessible_resources, not in the shipped one).
  const copy = mkdtempSync(path.join(os.tmpdir(), "nf1-ext-"));
  cpSync(dist, copy, { recursive: true });
  const manifest = JSON.parse(readFileSync(path.join(copy, "manifest.json"), "utf8"));
  manifest.web_accessible_resources = [{ resources: ["*.html"], matches: ["http://127.0.0.1/*"] }];
  writeFileSync(path.join(copy, "manifest.json"), JSON.stringify(manifest));
  ctx.once("close", () => {
    proxy.server.close();
    rmSync(copy, { recursive: true, force: true });
  });
  await installAddon(rdp, copy);
  return ctx;
}

// ext opens the extension's page at a path (open.html#...) in a page and
// returns the frame it is in: the page's own in Chromium, a loopback page's
// frame in Firefox.
export type Ext = (page: Page, path: string) => Promise<Frame>;

export const test = base.extend<{ page: Page }, { world: World; ctx: BrowserContext; ext: Ext }>({
  world: [
    async ({}, use) => {
      const w = await startHarness();
      await use(w);
      w.child.stdin!.end();
      await new Promise((r) => w.child.once("exit", r));
    },
    { scope: "worker" },
  ],
  ctx: [
    async ({ world, browserName }, use) => {
      if (browserName === "firefox") {
        const ctx = await launchFirefox(world);
        await use(ctx);
        await ctx.close();
        return;
      }
      // Chromium's profile lock is a unix socket under TMPDIR, refused past
      // sun_path's 108 bytes (FATAL "Socket path too long", the launch
      // aborts): a CI job's TMPDIR is long, so a short one of its own.
      const tmp = mkdtempSync("/tmp/nf1-");
      try {
        const ctx = await chromium.launchPersistentContext("", {
          channel: "chromium",
          headless: true,
          env: { ...process.env, TMPDIR: tmp },
          args: [
            `--disable-extensions-except=${dist}`,
            `--load-extension=${dist}`,
            `--host-resolver-rules=MAP relay.test ${world.front}`,
            `--ignore-certificate-errors-spki-list=${world.spki}`,
            "--disable-features=WebRtcHideLocalIpsWithMdns",
          ],
        });
        await use(ctx);
        await ctx.close();
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    },
    { scope: "worker" },
  ],
  ext: [
    async ({ ctx, browserName }, use) => {
      if (browserName === "firefox") {
        const host = createServer((req, res) => {
          const src = geckoOrigin + decodeURIComponent(req.url!.slice(2));
          res.setHeader("content-type", "text/html").end(`<!doctype html><style>body{margin:0}</style><iframe src="${src}" style="border:0;width:100vw;height:100vh"></iframe>`);
        });
        const port = await listen(host);
        await use(async (page, p) => {
          await page.goto(`http://127.0.0.1:${port}/?${encodeURIComponent(p)}`);
          return page.frame({ url: (u) => u.href.startsWith(geckoOrigin) })!;
        });
        host.close();
        return;
      }
      const sw = ctx.serviceWorkers()[0] ?? (await ctx.waitForEvent("serviceworker"));
      const origin = `chrome-extension://${new URL(sw.url()).host}`;
      await use(async (page, p) => {
        await page.goto(origin + p);
        return page.mainFrame();
      });
    },
    { scope: "worker" },
  ],
  page: async ({ ctx }, use) => {
    const p = await ctx.newPage();
    p.on("console", (m) => console.log(`page: ${m.text()}`));
    await use(p);
    await p.close();
  },
});

async function ctrl(w: World, method: string, p: string): Promise<string> {
  const res = await fetch(`http://${w.ctrl}${p}`, { method });
  const body = await res.text();
  if (!res.ok) throw new Error(`${method} ${p}: ${res.status} ${body}`);
  return body;
}

export const state = async (w: World) => JSON.parse(await ctrl(w, "GET", "/state")) as { echo: string; direct: string; blocked: string; web: string; unknown: string };
export const fault = (w: World, code: number, n: number) => ctrl(w, "POST", `/fault?code=${code}&n=${n}`);
export const count = async (w: World) => Number(await ctrl(w, "GET", "/count"));
export const restart = (w: World) => ctrl(w, "POST", "/restart");

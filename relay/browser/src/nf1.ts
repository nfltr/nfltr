// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// The page's side of an nf1 address: NF1Socket, one stream to the address's service, and NF1Client,
// which picks its path. The handshake is client/nf1, the CLI's own code, in
// nf1.wasm (client/nf1/internal/extension: globalThis.nf1go); this file owns
// the policy: which transport, retries, the direct path's control session.
//
// Paths (section 2): the relay path is a WebSocket to wss://R/nf1/v1
// (subprotocol nf1.v1), R the address's own relay. The direct path, when the
// agent's signed hints say b1 and the visitor did not choose "relay only", is
// a data channel per stream of one RTCPeerConnection whose SDP travels inside
// a control session (an nf1 session over the WebSocket). Direct first: the
// first open starts the direct path and every stream waits for it up to
// directWaitMs (5 s, the receiver end's BrowserDirectWait) from that open,
// then takes the relay path. A stream keeps its
// path: when it fails it fails to the app, never re-sent elsewhere
// (BrowserPeer.tla AtMostOnce).

declare const Go: new () => { importObject: WebAssembly.Imports; run(i: WebAssembly.Instance): Promise<void> };

interface GoSession { id: number; hints: string }
interface NF1Go {
  parse(address: string): { relay?: string; error?: string };
  open(t: WebSocket | RTCDataChannel, address: string, o: { relayed: boolean; control: boolean; max: number }): Promise<GoSession>;
  read(id: number): Promise<Uint8Array | null>;
  write(id: number, b: Uint8Array): Promise<void>;
  closeWrite(id: number): Promise<void>;
  close(id: number): void;
  sendSignal(id: number, msg: string): Promise<void>;
  readSignal(id: number): Promise<string>;
}

// Error classes: the CLI's for the same answer (client/nf1/internal/jsconn
// Classify): not_served (exit 3, close 4003), refused (4, 4004), unreachable
// (5: 1013, 1006, no relay), balance (9, 4009), pin (7), proof (10), reset
// (1011), idle (1001), protocol (1003), timeout, address, kind, answer.
export class NF1Error extends Error {
  constructor(
    readonly kind: string,
    message: string,
    readonly exit = 0,
    readonly code?: number,
    readonly reason?: string,
  ) {
    super(message);
    this.name = "NF1Error";
  }
}

function asNF1Error(e: unknown): NF1Error {
  if (e instanceof NF1Error) return e;
  const x = e as { name?: string; message?: string; exit?: number; code?: number; reason?: string };
  return new NF1Error(x.name ?? "error", x.message ?? String(e), x.exit ?? 0, x.code, x.reason);
}

let loaded: Promise<NF1Go> | undefined;

// load starts nf1.wasm once (wasm_exec.js, the toolchain's, is a script of
// the page).
export function load(url = "nf1.wasm"): Promise<NF1Go> {
  loaded ??= (async () => {
    const go = new Go();
    const { instance } = await WebAssembly.instantiateStreaming(fetch(url), go.importObject);
    void go.run(instance);
    return (globalThis as unknown as { nf1go: NF1Go }).nf1go;
  })();
  return loaded;
}

const wsMax = 1 << 20; // the relay's frame bound
const dcMax = 64 << 10; // the agent's a=max-message-size

// NF1Socket is one stream to the address's service: its bytes inside the
// nf1 session's TLS, on the path it opened on.
export class NF1Socket {
  constructor(
    private readonly go: NF1Go,
    readonly id: number,
    readonly path: "relay" | "direct",
    readonly hints: string,
  ) {}

  send(data: Uint8Array): Promise<void> {
    return this.go.write(this.id, data).catch((e) => Promise.reject(asNF1Error(e)));
  }
  // receive is the next bytes, null at the stream's clean end.
  receive(): Promise<Uint8Array | null> {
    return this.go.read(this.id).catch((e) => Promise.reject(asNF1Error(e)));
  }
  // halfClose ends the page's direction (TLS close_notify).
  halfClose(): Promise<void> {
    return this.go.closeWrite(this.id).catch((e) => Promise.reject(asNF1Error(e)));
  }
  close(): void {
    this.go.close(this.id);
  }
}

export interface ClientOptions {
  // relayOnly: never the direct path (the agent would learn the visitor's IP).
  relayOnly?: boolean;
  // retries of an unreachable relay path's open (1013, 1006, no relay): no
  // byte of the stream was sent, so a retry replays nothing.
  retries?: number;
  // retryDelayMs: the first retry's delay, doubled each time.
  retryDelayMs?: number;
  // directWaitMs: how long a stream waits for the direct path, from the
  // first open (default directWait).
  directWaitMs?: number;
  // log, for the page's status line.
  log?: (line: string) => void;
}

// directWait is the receiver end's wait for the direct path
// (internal/paths BrowserDirectWait; BrowserPeer.tla DirectFirst).
export const directWait = 5000;

// answers are the control session's failures that are the address's answer
// (the relay's or the agent's), so a stream on a new WebSocket would get the
// same: the open fails with it. Any other (the agent takes no direct path)
// leaves the relay path.
const answers = new Set(["not_served", "refused", "unreachable", "balance", "pin", "proof", "reset", "idle", "protocol", "timeout", "closed"]);

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// relayURL is the address's relay path: its own relay, never another
// (BIND:cap.rendezvous refuses another's answer).
export function relayURL(relay: string): string {
  return `wss://${relay}/nf1/v1`;
}

// askFirst fetches url (wss) once a page and leaves its answer: a relay asks
// every client for a certificate it need not have, and Chrome gives up a
// WebSocket on that (close 1006) unless the page already made a request to
// the host. A failure is the WebSocket's to report.
const asked = new Set<string>();
async function askFirst(url: string): Promise<void> {
  if (asked.has(url)) return;
  try {
    await fetch(url.replace(/^wss/, "https"), { mode: "no-cors", credentials: "omit", cache: "no-store", signal: AbortSignal.timeout(10_000) });
    asked.add(url);
  } catch {}
}

// NF1Client opens streams to one address.
export class NF1Client {
  private direct?: Direct;
  private deadline = 0;

  private constructor(
    private readonly go: NF1Go,
    readonly address: string,
    readonly relay: string,
    private readonly opts: ClientOptions,
  ) {}

  static async create(address: string, opts: ClientOptions = {}): Promise<NF1Client> {
    const go = await load();
    const p = go.parse(address.trim());
    if (p.error || !p.relay) throw new NF1Error("address", p.error ?? "not an nf1 address");
    return new NF1Client(go, address.trim(), p.relay, opts);
  }

  // open is a new stream: on the direct path when its connection is up by
  // the deadline (the first open plus directWaitMs), else on the relay path,
  // retried while the relay is unreachable. reopening (a session just lost
  // to the relay) also retries not_served for as long: the agent
  // re-registers after a relay restart.
  async open(reopening = false): Promise<NF1Socket> {
    if (!this.opts.relayOnly && !this.direct) {
      this.deadline = Date.now() + (this.opts.directWaitMs ?? directWait);
      this.direct = new Direct(this, this.go, this.opts.log);
      void this.direct.start(reopening);
    }
    const d = this.direct;
    if (d) {
      await d.settled(this.deadline - Date.now());
      if (d.failed && answers.has(d.failed.kind)) throw d.failed;
      if (d.ready) {
        const s = await d.stream();
        if (s) return s; // else: the channel was refused before any byte (past MaxDC): the WebSocket
      }
    }
    return this.openRelay(false, reopening);
  }

  // openRelay is one nf1 session over a new WebSocket (a stream, or a
  // control session), with the retries of ClientOptions.
  async openRelay(control: boolean, reopening = false): Promise<NF1Socket> {
    const retries = this.opts.retries ?? 4;
    let delay = this.opts.retryDelayMs ?? 250;
    for (let attempt = 0; ; attempt++) {
      await askFirst(relayURL(this.relay));
      const ws = new WebSocket(relayURL(this.relay), "nf1.v1");
      try {
        const g = await this.go.open(ws, this.address, { relayed: true, control, max: wsMax });
        return new NF1Socket(this.go, g.id, "relay", g.hints);
      } catch (e) {
        const err = asNF1Error(e);
        const again = err.kind === "unreachable" || err.kind === "timeout" || (reopening && err.kind === "not_served");
        if (!again || attempt >= retries) throw err;
        this.opts.log?.(`retry ${attempt + 1}: ${err.kind} ${err.code ?? ""}`);
        await sleep(delay);
        delay *= 2;
      }
    }
  }

  close(): void {
    this.direct?.close();
    this.direct = undefined;
  }
}

// Direct is the direct path: one RTCPeerConnection set up over a control
// session, a data channel per stream (the browser path's wire).
class Direct {
  ready = false;
  // failed: the control session's open failed with this (no connection).
  failed?: NF1Error;
  private done = false;
  private wake: (() => void)[] = [];
  private pc?: RTCPeerConnection;
  private ctl?: NF1Socket;
  private keepalive?: ReturnType<typeof setInterval>;
  private first?: Promise<GoSession>;

  constructor(
    private readonly c: NF1Client,
    private readonly go: NF1Go,
    private readonly log?: (line: string) => void,
  ) {}

  // channel starts a stream's nf1 session on a new data channel at once:
  // the agent writes its answer when the channel opens, and a message
  // before the page listens would be lost.
  private channel(pc: RTCPeerConnection): Promise<GoSession> {
    const p = this.go.open(pc.createDataChannel("nf1"), this.c.address, { relayed: false, control: false, max: dcMax });
    p.catch(() => {}); // the first one may never be awaited
    return p;
  }

  // settled waits at most ms for the connection to be up or the path gone.
  settled(ms: number): Promise<void> {
    if (this.done || this.ready || ms <= 0) return Promise.resolve();
    return new Promise((resolve) => {
      const t = setTimeout(resolve, ms);
      this.wake.push(() => {
        clearTimeout(t);
        resolve();
      });
    });
  }

  private settle(): void {
    for (const w of this.wake.splice(0)) w();
  }

  async start(reopening = false): Promise<void> {
    let ctl: NF1Socket | undefined;
    try {
      // The first stream's channel exists before the offer, so the SDP has
      // the application section; it is used by the first stream opened.
      const pc = new RTCPeerConnection({ iceServers: [] });
      this.pc = pc;
      this.first = this.channel(pc);
      await pc.setLocalDescription(await pc.createOffer());
      await gathered(pc);
      try {
        ctl = await this.c.openRelay(true, reopening);
      } catch (e) {
        this.failed = asNF1Error(e);
        throw this.failed;
      }
      if (this.done) {
        ctl.close(); // closed while the control session opened
        return;
      }
      this.ctl = ctl;
      const id = ctl.id;
      await this.go.sendSignal(id, JSON.stringify(pc.localDescription));
      const answer = await this.go.readSignal(id);
      if (answer === "") throw new NF1Error("no_direct", "the agent has no direct connection to give now");
      await pc.setRemoteDescription(JSON.parse(answer) as RTCSessionDescriptionInit);
      this.keepalive = setInterval(() => void this.go.sendSignal(id, "").catch(() => this.close()), 60_000);
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === "connected") {
          this.ready = true;
          this.settle();
        }
        if (pc.connectionState === "failed" || pc.connectionState === "closed") this.close();
      };
      // The control session's end ends the connection (the agent reaps it).
      void this.go.readSignal(id).then(
        () => this.close(),
        () => this.close(),
      );
    } catch (e) {
      this.log?.(`direct path: ${asNF1Error(e).kind}`);
      this.close();
    }
  }

  // stream is a stream on a new data channel, or undefined when the agent
  // closed the channel before its answer (past its MaxDC): no byte was sent.
  async stream(): Promise<NF1Socket | undefined> {
    const pc = this.pc;
    if (!pc) return undefined;
    const p = this.first ?? this.channel(pc);
    this.first = undefined;
    try {
      const g = await p;
      return new NF1Socket(this.go, g.id, "direct", g.hints);
    } catch (e) {
      const err = asNF1Error(e);
      if (err.kind === "closed") return undefined;
      throw err; // its own handshake failed: to the app (BrowserPeer.tla Refuse)
    }
  }

  close(): void {
    this.ready = false;
    this.done = true;
    this.settle();
    if (this.keepalive) clearInterval(this.keepalive);
    this.ctl?.close();
    this.pc?.close();
    this.ctl = this.pc = this.first = undefined;
  }
}

// gathered waits for the offer's candidates (no trickle), at most 5 s.
function gathered(pc: RTCPeerConnection): Promise<void> {
  if (pc.iceGatheringState === "complete") return Promise.resolve();
  return new Promise((resolve) => {
    const t = setTimeout(resolve, 5000);
    pc.onicegatheringstatechange = () => {
      if (pc.iceGatheringState === "complete") {
        clearTimeout(t);
        resolve();
      }
    };
  });
}

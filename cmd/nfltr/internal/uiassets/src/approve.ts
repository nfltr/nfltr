// Approvals page: approve, deny and revoke grants with a passkey
// (spec/phoneapprove).
//
// TypeScript source — compiled to cmd/nfltr/internal/uiassets/approve.js by
// the site's build. nfltr up serves the page on the organisation's own origin
// (approvals:). The passkey signs grant acts and nothing else: the WebAuthn
// challenge is SHA-256("nfltr-org-grant-v1\0" || the act's JSON). The issuer
// and every serving machine verify the signature, the origin and the RP id;
// this page decides nothing and claims an act took effect only once the
// issuer answered.

'use strict';

// ── What the page signs ──

export interface OpenRequest {
  id: string;
  who: string;
  where: string;
  service: string;
  for_s: number;
  reason?: string;
  void: string;
  digest: string;
  vorg?: string;
  vid?: string;
}

export interface LiveGrant {
  serial: string;
  request: string;
  who: string;
  where: string;
  service: string;
  by: string;
  until: string;
  vorg?: string;
  vid?: string;
}

export interface Status {
  org_id: string;
  now: string;
  requests: OpenRequest[] | null;
  grants: LiveGrant[] | null;
}

export type Kind = 'approve' | 'deny' | 'revoke';

// How long an act stays valid on its way to the issuer.
const ACT_LIFE_MS = 60 * 60 * 1000;

const GRANT_ACT_PREFIX = 'nfltr-org-grant-v1\0';

// approvalOf, denialOf and revokeOf are the grant acts (relay client/orgid
// GrantAct) for exactly the request or grant given: every field of an
// approval is the request's own, its end the duration the requester asked
// for. now is the serving machine's clock, not the phone's. A request of
// another organisation (vorg) has no approval here: approveElsewhere.
export function approvalOf(orgID: string, r: OpenRequest, now: Date): Record<string, unknown> {
  return {
    org_id: orgID,
    act: 'approve',
    id: r.id,
    who: r.who,
    where: r.where,
    service: r.service,
    digest: r.digest,
    until: new Date(now.getTime() + r.for_s * 1000).toISOString(),
    not_after: new Date(now.getTime() + ACT_LIFE_MS).toISOString(),
  };
}

export function denialOf(orgID: string, r: OpenRequest, now: Date): Record<string, unknown> {
  return { org_id: orgID, act: 'deny', id: r.id, digest: r.digest, not_after: new Date(now.getTime() + ACT_LIFE_MS).toISOString() };
}

// A revoke names the grant's request: the issuer lists every grant carrying it.
export function revokeOf(orgID: string, g: LiveGrant, now: Date): Record<string, unknown> {
  return { org_id: orgID, act: 'revoke', id: g.request, not_after: new Date(now.getTime() + ACT_LIFE_MS).toISOString() };
}

// ── Bytes ──

export function utf8(s: string): Uint8Array {
  return new TextEncoder().encode(s);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function base64(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

// unbase64 reads standard or URL-safe base64.
export function unbase64(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

export function hex(b: Uint8Array): string {
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}

async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource));
}

// challengeOf is the WebAuthn challenge of an act's body (relay client/orgid
// PasskeyChallenge).
export function challengeOf(body: Uint8Array): Promise<Uint8Array> {
  return sha256(concat(utf8(GRANT_ACT_PREFIX), body));
}

// keyIDOf is the member log's id of a key: the SHA-256 of its SPKI, hex
// (relay client/orglog KeyID).
export async function keyIDOf(spki: Uint8Array): Promise<string> {
  return hex(await sha256(spki));
}

// fingerprintOf is what the phone shows and nfltr access approvers --enrol
// asks the owner to compare: the key id's first 16 hex digits in fours.
export function fingerprintOf(keyID: string): string {
  return (keyID.slice(0, 16).match(/.{4}/g) ?? []).join(' ');
}

// offerIDOf and offerMACOf bind a new passkey to the enrol link's secret
// (relay org/orgpki KeyOfferID, KeyOfferMAC: HMAC-SHA256, RFC 2104).
export async function offerIDOf(secret: Uint8Array): Promise<string> {
  return 'offer-' + hex((await sha256(concat(utf8('nfltr-approver-enrol-id-v1\0'), secret))).slice(0, 16));
}

export async function offerMACOf(secret: Uint8Array, key: string, rpID: string, origin: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey('raw', secret as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const msg = utf8(['nfltr-approver-enrol-v1', key, rpID, origin].map(f => f + '\0').join(''));
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, msg as BufferSource));
}

// ── What the page may say (the design's "may claim, and must not") ──

export function doneText(kind: Kind, who: string, what: string, until: string): string {
  switch (kind) {
    case 'approve':
      return `Approved: ${who} may use ${what} until ${until} once the serving machine verifies your passkey signature.`;
    case 'deny':
      return 'Denied: no approval can grant it now.';
    case 'revoke':
      return 'Revoked: serving machines end its sessions when they take the issuer’s next list.';
  }
}

// approveElsewhere is how a request of another organisation (a vendor's
// engineer) is approved, '' for a member's: the serving machines take only
// a machine key's approval of it (relay client/orgid crossSigner), so the
// page offers no Approve that they would refuse.
export function approveElsewhere(r: OpenRequest): string {
  return r.vorg ? `This request is from another organisation, which a passkey cannot approve. To approve it, run on your own machine: nfltr access approve ${r.id}` : '';
}

export const WAITING = 'Waiting for your issuer. Nothing has changed yet; reload to see where it stands.';

// ── The page ──

// What this browser keeps of its approver passkey: its key id in the
// member log, its credential id (neither is secret) and the read token the
// serving machine gave it at enrolment, which reads the list (and nothing
// else) while the key is an approver key.
const STORE = 'nfltr-approver-key';

function enrolled(): { key: string; cred: string; read: string } | null {
  try {
    const v = JSON.parse(localStorage.getItem(STORE) ?? 'null') as { key?: unknown; cred?: unknown; read?: unknown } | null;
    return v && typeof v.key === 'string' && typeof v.cred === 'string' ? { key: v.key, cred: v.cred, read: typeof v.read === 'string' ? v.read : '' } : null;
  } catch {
    return null;
  }
}

interface Row {
  kind: Kind;
  act: Record<string, unknown>;
  who: string;
  what: string;
}

async function call(path: string, body?: unknown, token?: string): Promise<{ code: number; doc: Record<string, unknown> }> {
  const res = await fetch(
    path,
    body === undefined
      ? { headers: token ? { Authorization: `Bearer ${token}` } : {} }
      : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) },
  );
  let doc: Record<string, unknown> = {};
  try {
    doc = (await res.json()) as Record<string, unknown>;
  } catch {
    // an answer that is no JSON: its status code says what happened
  }
  return { code: res.status, doc };
}

function el(tag: string, text: string, cls?: string): HTMLElement {
  const e = document.createElement(tag);
  e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

// sign has the passkey sign row's act, and posts it. The act is built from
// the row the person tapped and nothing else.
async function sign(row: Row, note: HTMLElement): Promise<void> {
  const body = utf8(JSON.stringify(row.act));
  note.className = 'note';
  note.textContent = 'Confirm with your passkey…';
  const mine = enrolled();
  if (!mine) {
    note.className = 'note bad';
    note.textContent = 'Nothing was signed: this browser holds no approver passkey. Ask the owner for an enrol link (nfltr access approvers --enrol).';
    return;
  }
  let cred: PublicKeyCredential;
  try {
    cred = (await navigator.credentials.get({
      publicKey: {
        challenge: (await challengeOf(body)) as BufferSource,
        rpId: location.hostname,
        userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: unbase64(mine.cred) as BufferSource }],
      },
    })) as PublicKeyCredential;
  } catch (err) {
    note.className = 'note bad';
    note.textContent = `Nothing was signed: ${(err as Error).message}`;
    return;
  }
  const r = cred.response as AuthenticatorAssertionResponse;
  note.textContent = 'Waiting for your issuer\u2026';
  const { code, doc } = await call('/api/act', {
    body: base64(body),
    passkey: {
      key: mine.key,
      auth_data: base64(new Uint8Array(r.authenticatorData)),
      client_data: base64(new Uint8Array(r.clientDataJSON)),
      sig: base64(new Uint8Array(r.signature)),
    },
  });
  if (code === 200) {
    const ans = (doc.answer ?? {}) as { until?: string };
    note.className = 'note ok';
    note.textContent = doneText(row.kind, row.who, row.what, ans.until ?? String(row.act.until ?? ''));
  } else if (code === 409) {
    note.className = 'note bad';
    note.textContent = `Refused: ${String(doc.refused ?? '')}`;
  } else {
    note.className = 'note';
    note.textContent = WAITING;
  }
}

function item(title: string, detail: string, rows: Row[]): HTMLElement {
  const li = el('li', '');
  li.append(el('div', title, 'title'), el('div', detail, 'detail'));
  const note = el('div', '', 'note');
  const bar = el('div', '', 'bar');
  for (const row of rows) {
    const b = el('button', row.kind[0]!.toUpperCase() + row.kind.slice(1), row.kind) as HTMLButtonElement;
    b.addEventListener('click', () => {
      bar.querySelectorAll('button').forEach(x => ((x as HTMLButtonElement).disabled = true));
      void sign(row, note);
    });
    bar.append(b);
  }
  li.append(bar, note);
  return li;
}

function duration(s: number): string {
  return s % 3600 === 0 ? `${s / 3600}h` : `${Math.round(s / 60)}m`;
}

async function list(app: HTMLElement): Promise<void> {
  const { code, doc } = await call('/api/status', undefined, enrolled()?.read);
  app.replaceChildren();
  if (code === 401) {
    app.append(el('p', `Nothing listed: ${String(doc.error ?? '')}. Open the enrol link the owner gives you (nfltr access approvers --enrol) on this phone, or ask the owner to confirm your passkey.`, 'note bad'));
    return;
  }
  if (code !== 200) {
    app.append(el('p', `Waiting for your issuer: ${String(doc.error ?? code)}`, 'note'));
    return;
  }
  const st = doc as unknown as Status;
  const now = new Date(st.now);
  const reqs = el('ul', '');
  reqs.id = 'requests';
  for (const r of st.requests ?? []) {
    const what = `${r.where}/${r.service}`;
    const deny: Row = { kind: 'deny', act: denialOf(st.org_id, r, now), who: r.who, what };
    const elsewhere = approveElsewhere(r);
    const li = item(
      `${r.who}${r.vorg ? ` of organisation ${r.vid ?? r.vorg}` : ''} asks for ${what} for ${duration(r.for_s)}`,
      `request ${r.id}; the requester's reason: ${r.reason || '-'}`,
      elsewhere ? [deny] : [
        { kind: 'approve', act: approvalOf(st.org_id, r, now), who: r.who, what },
        deny,
      ],
    );
    if (elsewhere) li.querySelector('.bar')!.before(el('div', elsewhere, 'elsewhere'));
    li.dataset.request = r.id;
    reqs.append(li);
  }
  const grants = el('ul', '');
  grants.id = 'grants';
  for (const g of st.grants ?? []) {
    const what = `${g.where}/${g.service}`;
    const li = item(`${g.who}${g.vorg ? ` of organisation ${g.vid ?? g.vorg}` : ''} may use ${what} until ${g.until}`, g.request.startsWith('p-') ? `pass ${g.request}, passed on by ${g.by}` : `request ${g.request}, approved by ${g.by}`, [
      { kind: 'revoke', act: revokeOf(st.org_id, g, now), who: g.who, what },
    ]);
    li.dataset.request = g.request;
    grants.append(li);
  }
  app.append(el('h2', 'Open requests'), reqs.childElementCount ? reqs : el('p', 'None.'), el('h2', 'Grants in force'), grants.childElementCount ? grants : el('p', 'None.'));
}

// enrol makes the passkey and offers it to the root's machine under the
// enrol link's secret. This browser keeps the key's id and the
// credential's (public values), which is how an act names its key later.
async function enrol(app: HTMLElement, secret: Uint8Array): Promise<void> {
  app.replaceChildren(el('h2', 'Enrol this phone as an approver'));
  const note = el('p', 'This makes a passkey on this phone that signs approvals, denials and revokes for your organisation, and nothing else.', 'note');
  const b = el('button', 'Create passkey', 'approve') as HTMLButtonElement;
  app.append(note, b);
  b.addEventListener('click', () => {
    b.disabled = true;
    void (async () => {
      try {
        const handle = crypto.getRandomValues(new Uint8Array(32));
        const cred = (await navigator.credentials.create({
          publicKey: {
            rp: { id: location.hostname, name: 'nfltr approvals' },
            user: { id: handle as BufferSource, name: 'approver', displayName: 'Approver' },
            challenge: crypto.getRandomValues(new Uint8Array(32)) as BufferSource,
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
            authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
            attestation: 'none',
          },
        })) as PublicKeyCredential;
        const spki = (cred.response as AuthenticatorAttestationResponse).getPublicKey();
        if (!spki) throw new Error('the passkey gave no ES256 public key');
        const key = base64(new Uint8Array(spki));
        const id = await keyIDOf(new Uint8Array(spki));
        const mac = await offerMACOf(secret, key, location.hostname, location.origin);
        note.textContent = 'Waiting for your issuer…';
        const { code, doc } = await call('/api/enrol', { id: await offerIDOf(secret), key, rp_id: location.hostname, origin: location.origin, mac: base64(mac) });
        if (code !== 200) {
          note.className = 'note bad';
          note.textContent = code === 409 ? `Refused: ${String(doc.refused ?? '')}` : WAITING;
          return;
        }
        localStorage.setItem(STORE, JSON.stringify({ key: id, cred: base64(new Uint8Array(cred.rawId)), read: String(doc.read_token ?? '') }));
        history.replaceState(null, '', location.pathname);
        note.className = 'note ok';
        note.textContent = 'Offered to the owner. This phone approves nothing until the owner confirms this fingerprint on their machine:';
        const fp = el('p', fingerprintOf(id), 'fingerprint');
        fp.id = 'fingerprint';
        app.append(fp, el('p', 'Then open this page again without the enrol link.', 'note'));
      } catch (err) {
        note.className = 'note bad';
        note.textContent = `No passkey was made: ${(err as Error).message}`;
        b.disabled = false;
      }
    })();
  });
}

if (typeof document !== 'undefined') {
  const app = document.getElementById('app');
  if (app) {
    const m = /^#enrol=([A-Za-z0-9_-]{22})$/.exec(location.hash);
    if (m) void enrol(app, unbase64(m[1]!));
    else void list(app);
  }
}

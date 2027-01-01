# Organisation enrolment: machines by name, not by pin

Without an organisation, every end-to-end encrypted TCP service needs a
pin on each client and a list of client keys on the service: for N
machines and M services, about N x M values carried by hand. With an
organisation, each machine has one first use: the organisation root's
fingerprint, its recovery key's fingerprint and a single-use token,
delivered by your own provisioning (cloud-init, Ansible, a Kubernetes
Secret, MDM). After that, clients name machines (`web-1/pg`) and services
admit groups (`db`); the relay carries everything and can forge none of it.

## Who runs what

| where | what | how often |
|---|---|---|
| your machine | the organisation's root: a passphrase-encrypted file, or a Mac's Secure Enclave key that signs only after Touch ID ([Choose the root](#choose-the-root)); `nfltr org init`, `nfltr org issuer renew`, `nfltr org rotate` | once; monthly; after a loss |
| the same machine (it can change: [Move the organisation](#move-the-organisation-to-another-machine)) | the issuer: served by `nfltr up`, which must stay running and awake; `nfltr org token`, `nfltr machines revoke`, `nfltr org status` (it verifies the issuer's log) | always running; per machine; as needed |
| offline media (a USB key in a drawer) | the two recovery keys, in two places: together they rotate the root, for your machines and for the organisations that work with yours | only when the root is lost or stolen |
| each machine | `nfltr org join` once, then `nfltr up` keeps the machine current | once; nothing after |

Every machine uses the same relay account: enrolment, renewal
and revocation travel through that account's mailboxes on the relay.

## Set up the organisation

### Choose the root

The root signs rarely (the issuer once a month, a rotation), and each
signature asks you first. It is one of two kinds, chosen at `nfltr org
init` and kept for the organisation's life:

| kind | where | each signature asks | pick it when |
|---|---|---|---|
| `secure-enclave` (the default on a Mac with a Secure Enclave) | a key made in the Mac's Secure Enclave that never leaves it; `root-<label>.enclave` in the organisation's directory holds only its public key and the Enclave's wrapped reference, which no other Mac can use | Touch ID (or the login password on a Mac without a sensor) | you have a Mac: a thief needs the Mac and your finger, and there is no passphrase to keep |
| `file` (the default elsewhere; `--root file` on a Mac) | `root-<label>.key` in the organisation's directory (`~/.config/nfltr/org/`), 0600, encrypted under a passphrase (argon2id, AES-256-GCM) | the passphrase, on the terminal | Linux, Windows, a Mac without an Enclave |

A file root can be copied, and a copy with the passphrase signs anywhere.
Use a long passphrase (at least 12 characters; a phrase of several random
words), keep the file on a machine only you use, and keep the recovery key
offline: it and its `.2` file, kept in another place, together replace a stolen root ([Rotate the root](#rotate-the-root)).
`nfltr org init` prints which kind it made. With `--root secure-enclave`,
a machine without an Enclave is refused before anything is made, naming
`--root file`; it never falls back to a file. An Enclave root cannot be
copied or moved: `nfltr org move` moves the issuer and the root stays on
its Mac. If that Mac is lost, erased or reinstalled, the recovery key makes
a new root ([Rotate the root](#rotate-the-root)); a cancelled Touch ID
signs nothing and the command can simply run again. Touch ID needs the
Mac's desktop session: over ssh the signature is refused.

An `nfltr org init` stopped before it made the organisation (Ctrl-C, a
lost terminal, a failed step) leaves nothing to clean by hand: run it
again. It removes the keys the stopped run had made (they certify no
organisation; it lists them) and starts over; a key it did not make is
never removed: the refusal names it. Stopped after
the organisation exists, the re-run finishes what is missing. Evidence:
orgcli `TestInitRunAgainClearsWhatAStoppedInitMade`,
`TestInitThatFailsLeavesNoKeys`, `TestInitOldMarkerStillNamesTheLeftovers`,
`TestInitRunAgainFinishesAStoppedInit`.

The passphrase is read from the terminal, never from stdin, an argument or
the environment, so these commands need one.

### Make it

On that machine:

```sh
nfltr org init --groups web,db,ci --recovery-out /Volumes/USB/recovery.key
```

Two signatures (the new passphrase, asked twice, signs both with the key
it just made; or one Touch ID with a Secure Enclave root): one makes
the root, one certifies the issuer. With no flags it makes the group `all`
and writes the recovery key to `~/nfltr-recovery/nfltr-recovery.key`
(0600, its directory 0700; refused when the home is a git work tree:
name another place with `--recovery-out`). It prints three
lines (ready, the recovery key, the next command); `nfltr org status`
prints the organisation id, the root's fingerprint and the recovery key's
fingerprint: keep both fingerprints, every machine a token enrols needs
them (`nfltr machines add` puts them in its code). Move the recovery key
file and its `.2` file offline now. At a terminal init asks once whether
both are safe (orgcli `askRecoverySafe`); until a yes `nfltr status` and
the signed status's `recovery_safe` say no, and init run again asks only this. The issuer may issue only the groups you
list here (`--groups`). On a machine with a relay account, init then joins
that machine to the organisation under its account machine name, in those
groups (an issuer service runs for the join); without one it says how to
join later. With a relay account it also binds the organisation to the account,
by the root's signature over the relay's name and the account; where that
failed (the relay was away, or older than this nfltr), init run again binds
it and makes nothing new.

A machine's first `nfltr login` that joins no organisation, on a
machine in none, at a terminal, makes the account's organisation of one
there when the relay says the account holds none (GET of the org bind's
`org_id`): it runs `nfltr org init` as typed with no flags, asking no
question first (init asks the passphrase). An account that holds one is told to
join it (`nfltr machines add` there, `nfltr join` here). `--no-org`, a
login not at a terminal, `--oidc-token`, and a relay that names no
`org_id` make none and print one line on how to make it later.
`nfltr login --join FILE|-` signs in and joins the code's or invite's
organisation and makes none. A later `nfltr join` of another
organisation replaces an empty organisation of one (orgcli
`prepareReplace`: the member log holds only init's entries; the relay's
`DELETE` of the org bind checks the account's other machines and person
rows, then releases it), asked once or `--replace-org`, the old one kept
in `replaced-<org id>` beside the config.

### The default sign-in rule: who vouches for the people you invite

The people you invite sign in at an OpenID Connect provider (IdP) that a
sign-in rule names. The rule is signed by your root. An organisation of
one has no IdP of its own. So when the relay's operator names one,
`nfltr org init` (which the first `nfltr login` runs) signs it as the
default rule. While the organisation has no rule, a later `nfltr login` on
the root's machine signs it too.
On nfltr.xyz that is nfltr.xyz's accounts service, which signs people in
with Google. Init shows this as a security decision:
**nfltr.xyz then vouches for who your invitees are**, meaning their
verified email address and their account at it. It never vouches for
their role or their membership: those stay in your organisation's log.
The rule pins the IdP's signing keys, so a token signed by any other key
is refused, even one served at the IdP's URL later. The IdP publishes its
next key beside the current one, so the pin survives its next key change.
If the IdP changes keys past the pin, a sign-in is refused with
`signed with a key sign-in rule <id> does not pin`; on the issuer's
machine, `nfltr org sso pin <id>` re-pins the rule to the keys the IdP
publishes now (it signs nothing when they are the same). A person joins only
with your invite, under a live rule, when the IdP says their address is
verified and it matches the invite exactly. Their membership binds to
their account at the IdP (issuer and `sub`), not to the address. So an
address given to someone else later, or a second provider linked to the
same address, signs in as no member (the specification is available on
request, oss@nfltr.xyz).

If your organisation wants otherwise, sign your own rule. Add your IdP
with `nfltr org sso add --id ID --issuer URL --client-id ID --groups G`,
then remove the default with `nfltr org sso remove <id>`; init prints
that id. A relay you run names no IdP unless its operator
configures one, and nfltr never falls back to nfltr.xyz. Without one,
init prints the `nfltr org sso add` command, and `nfltr people invite`
needs `--sign-in URL --client-id ID` until a rule exists.

Then keep the issuer running. `nfltr up` with no config file on this
machine serves it (it finds the issuer's files that `nfltr org init` wrote):

```sh
nfltr up
```

The issuer answers enrolments and renewals, signs the certificate
revocation list (CRL) every hour and at once after a revoke, and
publishes the CRL and the root through the relay.

### Lifetimes

- Machine certificates last 24 hours; a machine renews at half of that
  (up to 10 % later), with a new key, by itself, retrying until the issuer
  answers, also after the certificate expired (up to 90 days:
  `orgpki.RenewGrace`).
- The CRL lasts 24 hours; the issuer signs the next one every hour (and at
  once after a revoke), so a CRL older than 2 hours on a member means the
  issuer stopped or does not reach it (`nfltr status` says so, and every
  process that follows the CRL logs `org: CRL stale`).
- The issuer certificate lasts 30 days. Once a month run
  `nfltr org issuer renew` (one Touch ID or passphrase): it renews the issuer and signs
  a checkpoint of the audit log with the root.
  `nfltr org status` warns from 7 days before the issuer certificate
  expires and exits 1 from 3 days before; a running `nfltr up` (so
  `nfltr daemon`), `nfltr serve` and `nfltr forward` log the same warning
  when they start, once a day, and when it expires. It warns of the
  member log's checkpoint once it is 3 days old (no admin machine renewed
  it) and exits 1 from 3 days before it lapses. (Tests:
  `TestStatusWarnsBeforeTheIssuerCertificateExpires`,
  `TestWarnIssuerExpiryOnceADay`, `TestWarnIssuerExpiryAtTheExpiry`,
  `TestStatusShowsTheCheckpoint`, `TestLifetimeMatrix`.)
- A session between machines ends at the earliest NotAfter of the peer's
  chain (its certificate, the issuer's, the root's) or the CRL's
  NextUpdate, whichever comes first: a stolen issuer key cannot keep a
  session open past the issuer certificate it was stolen with.
- `nfltr org issuer revoke <issuer key fingerprint>` (on the root's
  machine, one Touch ID or passphrase; `nfltr org status` on the
  issuer's machine prints the fingerprint as `issuer key`) signs the
  root's CRL of issuers: every certificate of that issuer key in this
  machine's log and every one it signed for a remote renewal (`nfltr org
  issuer sign` keeps them). The issuer service publishes it with the
  root; machines refuse every chain through those certificates and cut
  their sessions under them, a machine joining takes it before it checks
  its answer, and the root renews that issuer no more. A machine that has
  not received it admits as before, until the issuer certificate's
  NotAfter (at most 30 days). Each renewal re-signs it (one more Touch ID
  once an issuer was ever revoked) to the new delegation's end.

### Keep the issuer up

Run the issuer on a machine that stays on, not a laptop that sleeps. The
issuer lives where `nfltr org init` ran, until you move it to an always-on
machine ([Move the organisation](#move-the-organisation-to-another-machine));
a move has the CRL's day to finish. If the organisation issuer is unreachable, sessions admitted by its rules continue for up to 1 hour.
An issuer outage stops new enrolments, renewals and revokes at once. A
machine admits a client by an access rule only while the issuer's
status it holds was signed in the last 60 minutes (the issuer signs one
every minute), so with the issuer down that long every service refuses
new sessions and ends its open ones until the issuer runs again (the
refusal: `access rules are stale: the organisation issuer is unreachable
or the relay is replaying an older status`; a machine logs `org: access
rules stale` once the status it holds is 30 minutes old). A
machine cannot tell an issuer that is down from a relay that serves an
older status again, and stops for both. The CRL members hold
stays valid for a day (about 22 hours 45 minutes after the issuer's last
publish reached them in the worst case). After 2 hours every member
warns (`nfltr status` names the problem and the fix: keep nfltr
running on the issuer's machine, `nfltr daemon install`). A machine's own certificate
still needs the issuer within its life: it renews at half of its 24
hours, so an outage longer than about 10 hours lets the certificates of
the machines that were due expire, and they renew by themselves once the
issuer answers again. If no process serves the issuer for the CRL's
whole day, the CRL lapses, and from then on every machine admits no one
under that issuer: every organisation session in the fleet is refused and
every open one is cut. This is deliberate (fail closed): a machine cannot
tell an issuer that is down from a relay that withholds a revocation. It
recovers by itself once the issuer runs again and publishes a new CRL.

The CRL reaches machines two ways: the mailbox service's push, and the
relay's own copy of it, which the issuer puts every 5 minutes and every
machine reads every 10 (`/api/v1/org-crl/<org id>`). A mailbox outage no
longer lapses it; only the issuer (or the relay) being down does. Either
copy is taken only when the issuer signed it and it is newer than the one
held. A relay of several replicas keeps the copy on every replica. The
hosted relay alerts (`OrgIssuerUnreachable`) when an issuer has not
re-signed in time, and (`OrgCRLCopyVanished`) when a relay restart lost a
copy its issuer has not put again.

Watch it with:

```sh
nfltr org status
```

It prints the issuer certificate's end, the issuer's CRL, the CRL the
relay holds (read as a member reads it: this is the one the fleet
checks), and whether a process (`nfltr up`)
serves the issuer now. It exits 1 when none does, when either CRL has
lapsed, when the relay's CRL is overdue for its successor or lags the
issuer's by more than a publish round (a CRL signed in the last 2 minutes
is on its way, the organisation's first one too), when the issuer's last publish
failed (the serving process records it; after 5 minutes it also logs
`org issuer: PUBLISH FAILING`), or when the issuer certificate has
expired, so a cron job or a monitor can alert on it well before the next
update passes. The issuer can hold a current CRL while the relay refuses
its publish: only the relay's copy reaches the fleet.

On a member machine (one that joined), `nfltr org status` prints the
organisation it is in, this machine's name, groups and certificate end,
and the organisation status the relay holds (when its issuer signed it);
it exits 1, naming `nfltr status`, when the relay's copy is not read.

### Upgrades

Upgrade the issuer's machine first, and restart the process that serves
the issuer (`nfltr up`) onto the new binary before
any member runs the new release. A process keeps the code it started
with: `nfltr update` replaces the files and lists the processes still
running older code, but restarts none. An issuer on older code beside
members on newer code can be refused by the relay: on 2026-11-14 a member
on the issuer's own machine made the CRL's mailbox a shared one and the
old issuer, which did not declare itself its holder, could no longer
publish, so the CRL lapsed and every organisation session was refused
for 8 minutes.
Then:

1. `nfltr update --apply` on the issuer's machine.
2. On macOS the update reloads every loaded launchd job that runs the
   binary (`launchctl bootout`, then `launchctl bootstrap`; `kickstart -k`
   leaves it failing with exit 78). Elsewhere restart the issuer's process
   (`systemctl restart <its unit>`, or stop and start it).
3. `nfltr org status` exits 0: the relay's CRL is the issuer's.
4. Upgrade and restart the members (`nfltr up`, `nfltr serve
   --ssh`).

## Enrol a machine

A machine enrols under its name in the relay account (`nfltr machines`
lists them; on your own relay, the `--name` of `nfltr-relay machines
code`): clients dial `<machine>/<service>` and check the machine part
against the certificate. So an organisation machine's name is its account
machine's name, and every machine has a machine certificate of its own
(on your own relay, enrolled from `nfltr-relay machines code --name <machine>
--account <first machine>` for each). The issuer refuses an enrolment whose token's
name is not the account machine name of the machine that posted it
(another machine's name, or one the account has not), naming both, before
the token is redeemed. `nfltr up`, `nfltr serve` and
`nfltr up` with `e2ee: true` on an enrolled machine refuse to start (exit 1) when
the machine certificate in use is not that of the account machine of its
organisation name, naming the name, the key's machine and the fix.

### One command on the new machine

On the machine that holds the issuer, `nfltr machines add` mints the new
machine's relay enrolment code and, beside it, the organisation's token
for the same name, with the root and recovery fingerprints: one code.
`nfltr join` (or `nfltr login --code-file`) on the new machine then enrols it
with the relay and joins it to the organisation:

```sh
# on the issuer's machine (ssh there if the issuer runs on another box)
nfltr machines add box --group db > box.code
# carry box.code to the new machine yourself, then there:
nfltr join --code-file - < box.code
```

The code is for that one name and one machine, works for 15 minutes, and
its machine has no admin powers: it uses and serves what the access rules
allow (it approves nothing,
does no admin task, adds no machine, revokes no machine but itself).
For a laptop or phone of yours, `--may manage-own` lets it revoke your
other machines; leave it out for a server or a CI host. `--may`, `--uses`, `--ttl` and a
name ending in `*` widen it, each after one confirmation (or `--yes`),
and never beyond what the machine making the code holds itself. `nfltr
join` prints what the code makes of the machine from the signed member
log before it signs anything. `nfltr machines codes` lists the open
codes and `nfltr machines cancel CODE-ID` ends one.

`--group` names its organisation groups (default: `all`); a group
outside the issuer's, or a name the organisation knows already, is refused
before anything is minted. The relay gets the code only; the token and the
fingerprints never pass through it, which is why the dashboard's Add
machine code enrols the relay machine only. If the issuer does not answer,
the relay enrolment is kept: run the same login again while the token
lasts (15 minutes). A code for another name (the first expired: ask for a
new one) enrols the relay machine again under the new name, when the
machine is in no organisation yet, so its relay and organisation names
agree (`TestJoinCodeForAnotherNameEnrolsAgain`). On your own relay, the code comes from the relay's
host: put it first as the line `code <code>` in `box.code`, then append
the organisation's lines from the issuer's machine with `nfltr org token
--name box --group db --bundle >> box.code`.

### A token by hand

On your Mac, one token per new machine name:

```sh
nfltr org token --name web-1 --group web --ttl 1h
```

The token is printed on standard output and nowhere else. It is single
use: it enrols that one name, once, before `--ttl` ends. Add
`--machine-id m-<26 letters a-z and 2-7>` to carry the machine's relay
machine id in its certificate.

Your provisioning delivers the token with the two fingerprints. On the
machine, with the relay account configured (`nfltr login --relay`):

```sh
nfltr org join --root sha256:... --recovery sha256:... --token-file /run/secrets/nfltr-token
```

`--token-file -` reads the token from standard input; `NFLTR_ORG_ROOT` and
`NFLTR_ORG_RECOVERY` can carry the fingerprints. The machine makes its own
key (it never leaves the machine), checks the root the relay hands it
against the fingerprint you gave it, and keeps its certificate in its
config directory (key mode 0600). Never put a token on a command line or in
an environment variable: other users of the machine can read those.

From then on `nfltr up` renews the certificate and follows
the CRL and the root; every other nfltr command on the machine reads what
they keep.

## Use names and groups

A service in organisation mode admits the organisation's clients its
access rules let use it. On the machine `web-1`:

```sh
nfltr serve pg --forward localhost:5432 --e2ee --agent db
```

or under `nfltr up`:

```yaml
agent: db
services:
  pg: { tcp: 5432, e2ee: true }
```

The rules are the organisation's, signed by the root and carried by the
issuer in its status; a serving machine admits a client only by a rule (no
rule, no session). On the root's machine, while the issuer runs (`nfltr
up`), one Touch ID or passphrase per change:

```sh
nfltr access allow db web-1/pg      # group db may use pg on web-1
nfltr access allow ci-1 'db/*'      # machine ci-1, every service of group db's machines
nfltr access allow alice@example.com web-1/pg
nfltr access remove db web-1/pg
nfltr access list
```

A change reaches the serving machines within 30 seconds. A removed rule
stops admitting within 10 minutes if the relay withholds the push, and
within 1 hour if the relay serves machines an older signed status again:
a machine's rules end 60 minutes after the issuer signed the status they
came in (clients from v2.1.104; earlier clients up to 24 hours).

Who is a group, a machine or a person (an e-mail address); where a machine
or a group (every machine of it); the service a name or `*`.
`group:NAME`, `machine:NAME` and `person:NAME` say which when a name could
be both a group and a machine. A rule may name a machine still to come, as
`machine:NAME`: only one that joins by a code for that name gets it
(`nfltr machines add NAME`), never one that joins by an invite or that a
phone pairs.

A client on an enrolled machine names the machine and the service
(`<machine>/<service>`, as for any machine of the account); its sessions are
in organisation mode with no flag, and it checks that the certificate is
the organisation's for the machine part:

```sh
nfltr pipe web-1/pg
nfltr forward web-1/pg --listen 127.0.0.1:5432
```

`nfltr forward` keeps the machine's organisation certificate renewed while
it runs (it lives a day), and follows nothing between sessions: each
session takes the organisation's CRL and access rules when it opens, so a
rule or a revocation made meanwhile applies from the next session
(`TestForwardKeepsItsOrgCertificate`).

A bare agent name (`db/pg`) is an agent of the client's own account
machine (the same machine certificate).

A service several machines run is published under a group and dialled by
name, `<group>/<service>`: every instance runs the same file with
`publish: db` on the service (a group its certificate holds), and a client
dials `db/pg` (`nfltr pipe db/pg`, `target: db/pg`). The relay picks an
online instance per session; the client checks the certificate holds the
group and the session names the service, never which machine. `nfltr
services` lists the names this machine may dial and their instances;
details in `docs/guides/connect-sidecar.md` ("Services by name") and


and so is every `connect:` mapping of its `nfltr up`. There is no pin.
`--plain` (`pipe`, `forward`, `ssh`) or `plain: true` (a mapping)
reaches a plain service on purpose, for that call or mapping only; an
enrolment that exists but cannot be read refuses the session, never opens
it plain. The client
checks that the certificate is the organisation's, for the name it
dialled, not revoked; the service checks the client's certificate and the access
rules. A client no rule lets use the service is refused in the TLS
handshake (`nfltr pipe` exit 10, `e2ee_client_refused`); a server that is
not the machine named (the relay routed elsewhere, a typo, or a machine
enrolled under another name than its account name), or a service not in
organisation mode, is exit 7. A session ends when either certificate expires or a newer CRL
revokes either end.

An organisation-mode session can also move to a direct UDP path between
the two machines, on by default (`off` opts out: `direct: false`,
`--direct=off`): see
[Direct paths](connect-sidecar.md#direct-paths).

## Revoke a machine

```sh
nfltr machines revoke web-7
```

Every unexpired certificate of the name goes into a new CRL and the name
can never renew. The machine that holds the issuer is refused: move the
issuer first ([Move the organisation](#move-the-organisation-to-another-machine)),
then revoke it. The issuer publishes the CRL within 10 seconds, and
every machine that holds a session with `web-7` ends it when the CRL
reaches it:

- within seconds through the relay's push (about 11 seconds measured on a
  20-machine fleet, publication included);
- within 10 minutes if the relay withholds the push: each machine also
  reads the CRL afresh every 10 minutes;
- within 1 hour if the relay replays an older status: a machine's access
  rules end 60 minutes after the issuer signed them, and it then admits
  no one by a rule (clients from v2.1.104; earlier clients up to 24
  hours). A machine whose CRL is past its 24-hour life admits no one
  under that issuer and ends every session, and a CRL that stops
  arriving is a warning on every member after 2 hours;
- within 7 days if the issuer and the relay are both compromised and
  together withhold the removal (or the root's revocation of the issuer):
  the member log's checkpoint. An admin machine (the machine you ran
  `nfltr org init` on is one) signs a checkpoint of the log, and of the
  root's CRL of issuers, once the one it holds is 3 days old; its
  `nfltr daemon` does it with no prompt. A machine takes a checkpoint
  only once it holds what the checkpoint names, and admits no one once its
  newest checkpoint is 7 days old. The checkpoint also names the numbers of
  the root's newest access rules and version of rules and members, and a
  machine admits by none older than the highest it was shown. A removed rule
  that a lying issuer or relay keeps back so ends with the next checkpoint,
  within 7 days; `nfltr org status` shows the numbers on both sides
  (`TestStatusShowsTheNumbersTheCheckpointNames`,
  `TestMemberStatusSaysItsRulesAreOlder`). Keep an admin machine running: with
  none online for 7 days every machine refuses every organisation session.
  The agent's log and `nfltr org status` warn from day 5, naming when
  machines stop admitting.

SSH follows the same CRL: each machine keeps the CRL's OpenSSH key
revocation list (`revoked-hosts.krl` beside `crl.der` in its
`org/machine` directory, rewritten atomically whenever it takes a newer
CRL), `nfltr ssh` passes it as `RevokedHostKeys`; a plain
`~/.ssh/config` entry of your own can name that file there. ssh then refuses the
revoked machine's host certificate as soon as the CRL reaches the client.
When the CRL lapses, the TLS paths refuse everyone, but the KRL keeps the
last CRL's revocations: a machine revoked after the lapse is refused by
ssh only when its host certificate ends (24 hours).

### Revoke from the dashboard

`nfltr up` puts the organisation's status, signed by the issuer
(its certificate, members with their serials and groups, unused tokens,
the CRL), on the relay at start and every 5 minutes or on change; the
dashboard shows it. The relay cannot change it: readers check the
issuer's signature. Revoke on a member in the dashboard is only a wish.
It takes effect after the owner approves it on the root's machine:

```sh
nfltr access approve          # the pending wishes: id, age, and what each changes
nfltr access approve w-3f9a   # one Touch ID (or the passphrase): "revoke machine web-7 (loses all access: web-7), in organisation o-... (root 3f9a 2c71 d5e8), asked 40 s ago"
nfltr access deny w-3f9a   # a wish you did not make: dropped, nothing signed
```

Every word of the approval is this machine's own, computed from the
status and the member log it verified under the root it pins; nothing the
relay wrote is shown. Approve refuses a wish that does not fit them, says
why and what to run, and signs nothing: a machine that the organisation
does not have, a serial that is not its current one, other groups before
the change than it has, two changes that contradict each other, or an
organisation older than this machine has seen. A wish lives 5 min and its
result is reported to the dashboard. After your approval the organisation
is read once more, and nothing is signed if what you read is no longer so.
What the root signs is the
member log's removal of the machine, as `nfltr machines revoke` writes it;
the issuer (`nfltr up`, here or on its own machine) appends it and revokes
every certificate of the machine.

A move wish (a member into other groups of the issuer's bound) is approved the same way:

```sh
nfltr access approve w-5d10   # one Touch ID (or the passphrase): "put web-7 in group db (now group web), in organisation o-..."
```

The groups must be within the issuer's bound. The root signs the move into
the member log, as the command does that needs no wish:

```sh
nfltr machines move web-7 --group db
```

The groups you name are all it has from now. Once the issuer appended it, the
member is certified in the new groups, every certificate it held is in the
next CRL (its sessions are refused), and its machine's keeper renews into
the new groups as soon as the machine holds that CRL. An issuer that
stopped half way finishes at its next start.

Before v2.1.152 an approved move changed the issuer's records and not the
member log, so the machine kept its old groups while the status showed the
new ones. `nfltr org status` on the issuer's machine names each machine
where the two differ, and its certificate is not renewed until you say
which groups are right, with the same command.

The dashboard shows the issuer's days left (from the NotAfter of the
issuer certificate inside the signed status) and reminds 7 days before
the end; its Renew is a wish too, approved the same way:

```sh
nfltr access approve w-7c21   # one Touch ID (or the passphrase): "renew organisation o-...'s issuer (groups web, 30 days) and checkpoint its log head 3f9a..."
```

Approve takes the issuer's renewal request from the verified status (it
names the issuer's key, groups and log head, signed by the issuer), checks
it against the root's own copy of the log and the last certificate the
root signed for it, as `nfltr org issuer sign` does,
and signs the new issuer certificate, the checkpoint and, when this
machine holds one, the CRL of issuers under one approval: the helper's
`org-sign-batch` (one `LAContext`), or one passphrase for the file root.
The answer goes to the issuer on the enrol drop box, which installs it
only when it chains to the root, names its own key, checkpoints a head of
its log and ends after its current certificate (a replayed answer is
refused). Renew from the dashboard keeps the issuer's groups; widen them
with `nfltr org issuer renew --groups` on the issuer's machine.

### How long a revoked machine stays reachable

| Path | Refused after | Bound |
| --- | --- | --- |
| Encrypted TCP, the relay pushes the CRL | about 12 s (smoke: 11.8 to 11.9 s) | 30 s |
| Encrypted TCP, the push is withheld | 584 s, at the 10-minute backstop read | 665 s |
| SSH, through each member's KRL | about 7 s (smoke: 6.97 s) | 30 s |
| The issuer is gone | members warn after 2 h; they fail closed when the 24-hour CRL lapses | 24 h |

Moving the issuer to another machine takes about 6 to 10 seconds, and the CRL keeps flowing.

### A machine is compromised

1. On the issuer's machine run `nfltr machines revoke web-7`. Run again (an interrupt, a doubt), it finishes what is missing and says the name is already revoked, exit 0 (orgcli `TestRevokeAgainOnTheIssuerIsNothingToDo`, TestJourney/revoked).
2. Within seconds every session with `web-7` ends, SSH included (table above). The name cannot renew or enrol again.
3. The issuer's log records the revoke (a `"act":"revoked"` line in `~/.config/nfltr/org/audit.jsonl`; `nfltr org status` verifies the log). Enrol a replacement under a new name with a new token.

If the issuer's key is stolen, it can mint certificates only inside the names and groups the root allowed it (the root's NameConstraints), and only until its 30-day certificate ends. The root never leaves the owner's machine. Rotate the root with the recovery key ([Rotate the root](#rotate-the-root)) and members follow.

To bring the machine back (after the compromise is dealt with), give it a
new name: `nfltr machines add <new-name>` on an admin's machine, then
`nfltr join --code-file -` on it with that code. The join sees that the
relay no longer accepts the machine's old certificate, enrols it again with
the code and sets the revoked enrolment aside. `nfltr status`, `nfltr serve`
and `nfltr pipe` on the revoked machine name this way back, not `nfltr login`,
which would re-enrol its relay account and leave it out of the organisation.
Evidence: `make test-journey` (TestJourney/revoked), config
`TestJoinCodeOnARevokedMachineEnrolsAgain`, machinecli
`TestRevokedFixNamesAMembersWayBack`.

## What the formal models prove

The TLA+ state machines and the ProVerif protocol models, each with planted mutants, are models of the design. The code is checked against them by recorded traces and binding tests. That is not a verified Go implementation.

## Rotate the root

If the root (the Mac or its Secure Enclave key, or a copy of the file root
and its passphrase) is lost or stolen, rotate with both recovery keys on the
machine that runs the issuer (an organisation made before v2.1.146 takes
the first one alone, until its first change that two keys signed):

```sh
nfltr org rotate --recovery-key-file /Volumes/USB-A/recovery.key --recovery-key-file /Volumes/USB-B/recovery.key.2
```

The recovery keys make a new root of the same kind (a file root asks
for a new passphrase; on a machine with no Secure Enclave an Enclave root
becomes a file root, and rotate says so), which certifies a new issuer; the new root asks
once (its passphrase or Touch ID) for all its signatures. Machines take the new root from the relay (they accept it only
once the member log they hold names it, signed by both recovery keys), end sessions under the old
root and renew into the new issuer by themselves, within seconds. Revoked
names stay out. The access rules carry over: the new root signs the ones
the old root signed again in the same act, so sessions are admitted under the new root as before. A relay can delay a rotation by withholding it, so a
machine stays on the old root until the rotation reaches it.

Rotate also writes the rotation's record to `rotation.json` in the
organisation's directory (`~/.config/nfltr/org/`) and prints its path in
its last line:

```text
Send /home/you/.config/nfltr/org/rotation.json to the organisations that work with this one (its vendors and customers), by hand: a relay can keep the rotation from them, and nfltr org partner FILE on their machines takes the file with no relay.
```

The record is a few lines of the member log: its first entry, which names
the recovery keys, and every later change of a key, signed by the two keys
that made it. It holds no secret.

### Replace a recovery key

Two of the three keys (the root and the two recovery keys) replace the
third. When a recovery key is lost, or somebody else may have it, run on
the machine with the root:

```sh
nfltr org recovery-key --keep /Volumes/USB-A/recovery.key
```

`--keep` names the recovery key you still trust; the other one is replaced.
The command asks, then the root and the kept key sign the change. It writes
the new key where `nfltr org init` writes it (0600; `--recovery-out FILE`
names another place) and puts the old file aside. The owner's yes that both keys
are in a safe place is taken back (`recovery_safe`): say it again with
`nfltr org init` once the new key is off this machine. Every updated machine refuses the
old key from then on. In an organisation made before v2.1.146 this also ends
the rule that one recovery key alone replaces the root. There is no way
back. A machine with an older nfltr does not take the change: it still trusts
the replaced key, and lets nobody in once its checkpoint lapses (7 days at
most) until it is updated. A relay from before refuses the status of the new
root after a rotation with both keys, so nobody is let in. So update first: your
own relay if you run one, then the issuer's machine, then an admin's, then the
rest. The reasons are in [the model](../../relay/spec/rootheld/README.md).

### Other organisations follow the rotation

Another organisation works with yours when its people reach your machines
or yours reach its machines ([Vendor access](#vendor-access)): a vendor
and its customers. Their machines follow your rotation by themselves:

- A vendor's machine that reaches yours reads the record from the relay,
  beside your root, each time it starts.
- A customer's serving machine takes it from every session a machine of
  yours opens to it.

Each machine checks the record the same way wherever it came from: only
your recovery keys move it to a new root, and the old root signs no part
of a rotation. The machine keeps, for each other organisation, the member
log it follows, the root and the root's rotate position (0 before any
rotation, higher with each one) in `partners.jsonl` in its machine
directory. It never goes back to an older root, also after a restart.

What a rotation keeps and what it ends between two organisations:

| who rotates | what carries over | what ends |
|---|---|---|
| the vendor | the customer's grants to the vendor's people: a grant names the vendor's member log, which a rotation does not change. The vendor's machines renew into the new root by themselves where their service runs (`nfltr daemon install`); one that has not renewed yet is refused, and its `nfltr` names that command | sessions under the old root; the engineer opens them again |
| the customer | nothing the vendor holds | every grant the customer's old root, or the issuer under it, signed. The vendor's engineer asks again by the organisation's id (`nfltr access request WHERE/SERVICE --org o-...`), and the customer approves as before |
| either | a removal: a person or machine the organisation removed stays removed | |

`nfltr access invite` is still refused after a rotation: an invite does
not carry the rotation yet.

The limit, when a relay keeps the rotation from another organisation's
machine:

- **The root was lost or retired, not stolen.** The old root signs nothing
  more, so that machine stops trusting it when the last statement it holds
  of the old root ends: within 24 hours, the life of the old issuer's
  revocation list, on a vendor's machine and on a customer's serving
  machine alike. From then it refuses the
  organisation, and the refusal names what to do.
- **The root was stolen and the relay is hostile.** The thief can go on
  signing fresh statements with the stolen root, so a machine the relay
  keeps the rotation from goes on trusting the stolen root, with no time
  limit, until the record reaches it another way.

So after a theft, send `rotation.json` to each organisation that works
with yours, by a way that is not the relay (the file holds no secret). A
person there takes the file on each machine that works with yours:

```sh
nfltr org partner rotation.json
```

```text
organisation o-dom6ugdoicnt3cnxb6juwtwk7i: this machine now holds root key 8e7c9b34…2488 (rotate position 8, made 2026-12-24T14:47:10Z). Sessions under another root of it end, and its machines are admitted under this one only.
Next: nfltr org status shows it; compare the root key with nfltr org status on that organisation's machine.
```

`nfltr org partner FILE` takes the record with no relay, checks it as any
other copy, and prints the root key the machine now holds and its rotate
position. Run again with the same file it changes nothing.
Compare the root key with the `rotate position` line of `nfltr org status` on
the owner's machine. A record older than the one the machine holds is
refused and changes nothing.

`nfltr org status` on the owner's machine shows the line `rotate position N`, with `(never rotated)` or the
rotation's date, and the root's key id.
On a machine that holds other organisations it lists each one: its id,
the root key held, the rotate position and when the machine last
confirmed that root (the signing time of the newest record or statement
of it the machine took). A machine far behind shows there before anything
is refused.

A machine that follows an organisation only by its id (`nfltr access
request --org o-...`, with no invite) takes the member log the relay
shows first and keeps it. If it is later shown a second member log under
the same id, it refuses that organisation, and `nfltr org status` says
`REFUSED: two member logs were shown for this id`: someone holding that
organisation's first root key signed a second log, and the machine cannot
tell which is the owner's. Check with the owner, then take the owner's
record file with `nfltr org partner FILE`: it names both member logs and
asks a yes at the terminal before it replaces the one the machine follows
(`--yes` in a script).

`--root secure-enclave|file` (init's flag) changes the root's kind; no
rotation changes it otherwise. `--root file` asks the new passphrase twice
at a terminal and says the root becomes a file that can be copied off the
machine: back up the file it names. `--root secure-enclave` on a machine
with no Enclave is refused before anything changes.

A machine new after the rotation joins with the new root's fingerprint,
the one `nfltr org status` and `nfltr org token` print now. Its token
names the organisation, which keeps its id across rotations, so the
machine finds the organisation's root on the relay and checks it against
that fingerprint. Tokens made before v2.1.58 name no organisation and are
refused: make a new one.

## Move the organisation to another machine

The issuer (its audit log, its key, its CRL and the answers it has not
yet seen acknowledged) moves from one machine to another as one bundle
sealed to the new machine. The fleet sees nothing: same root, same issuer
key, same CRL series. The root never moves,
whatever its kind: it stays on the old machine with its owner, which
renews the new machine's issuer from there ([Renew an issuer whose root is
elsewhere](#renew-an-issuer-whose-root-is-elsewhere)), so a compromise of
the new machine costs the issuer only (bounded by its name constraints
and its certificate's 30 days), never the root.
Move it; don't copy it: a
copy (a backup, a disk image, files you copied) is refused by the new
machine and must never serve, since two issuers fork the log; a backup comes back only by a
move with `--restored` ("Restore the issuer from a backup"). Both machines use the same relay
account.

On the new machine (an always-on one), with `nfltr` installed and the relay
account configured, and the root's fingerprint (`nfltr org status` on the
old machine prints it):

```sh
nfltr org move receive --root sha256:...
#   receive key  nfltr-move1:...
#   fingerprint  sha256:...
```

It makes a single-use receive key (a 0600 file kept across a restart) and
waits for the organisation (`--wait`, default 1 hour; run it again to wait
again, with the same key). Carry the receive key to the old machine
yourself: paste it, or type it (a mistyped key is refused). The relay
never carries it there.

On the old machine:

```sh
nfltr org move send --to nfltr-move1:...
```

It signs a fresh CRL (the move then has that CRL's whole hour), writes the
fence into the log (from then this machine's issuer does nothing: `nfltr
up` stops serving it, `nfltr org token` and the
rest refuse), seals the organisation to the receive key, waits (up to 2
minutes) for this machine's issuer to stop, gives up this machine's holds
of the organisation's relay mailboxes (root, CRL, answers, enrolments:
the new machine's issuer takes them when it starts; run send under the
relay key that served the organisation) and sends it through the relay. Run it again to send the same bundle again; it refuses
any other receive key. If the relay will not carry it (more than 1 MiB, or
no relay), add `--out move.bundle`, carry the file, and run `nfltr org
move receive --root sha256:... --from move.bundle` on the new machine.

The new machine imports only a bundle that opens with its receive key,
whose log verifies, whose root is the fingerprint you gave it, and whose
log ends in the fence naming its own receive key. It then deletes the
receive key and serves. Start `nfltr up` there
and check:

```sh
nfltr org status          # served: yes, the published CRL current; log: verified (one chain: ... moved, arrived)
```

Then on the old machine:

```sh
nfltr org status          # moved to receive key sha256:... at ...; not served here
nfltr org move finish
```

`finish` refuses until the relay holds a CRL newer than the one signed at
the fence (the new machine serves); then it deletes the issuer key and
the sealed bundle, and keeps the fenced log (which `nfltr org issuer sign`
pins), the root. A
copy of the old disk taken before (an image, a backup) still holds the
issuer key, which can sign until the issuer certificate ends (at most 30
days). Keep the old machine: it holds the root. Moving the organisation
back to it later keeps the root where it is: `nfltr org move receive` on
the old machine, `nfltr org move send` on the new one, before or after
`finish` (the old machine takes a bundle whose log continues its own over
its tombstone; nothing to delete by hand).

### Restore the issuer from a backup

A copy of the issuer's directory (a backup, a disk image) never serves as
it is: it forks the log and drops the revocations made since. With the old
machine still running, move from it instead (above). With the old machine
lost, the copy moves to a new machine like the old one would, after it
takes what the old one last published: its CRL, its signed status (which
names every machine revoked) and the member log.

1. Delete the old machine for good (it holds the issuer key), and wait
   until no CRL was published for 2 hours (`orgpki.RestoreQuiet`: two
   missed hourly re-signs; `nfltr org status` on the copy shows the
   published CRL's age). Sessions keep working meanwhile: the CRL lasts a
   day.
2. On the new machine: `nfltr org move receive --root sha256:...`.
3. On the copy:

   ```sh
   nfltr org move send --restored --crl member/crl.der --to nfltr-move1:...
   #   restored: took a member's CRL, newer than the relay's #N #M; codes made before the restore are void
   #   revoked since the backup, and still revoked: web-2
   ```

   `--restored` first takes the newest of what the relay holds, this
   machine's own member directory and each `--crl` file with the
   `status.json` and `log.jsonl` beside it. Copy the three from a running
   member after the old machine stopped, so a relay that withholds a newer
   CRL from the restore is outvoted:

   ```sh
   mkdir member
   for f in crl.der status.json log.jsonl; do scp MACHINE:.config/nfltr/org/machine/$f member/; done
   nfltr org move send --restored --crl member/crl.der --to nfltr-move1:...
   ```

   Refused, nothing changed, unless the newest CRL is this issuer's, was
   signed 2 hours ago or more and is not older than the copy's own, and the
   signed status of that same CRL and the member log are there (the refusal
   prints the commands above). What was revoked since the backup stays
   revoked for good: machines, people, apps, and access grants until they
   end. The copy goes on above that CRL's Number; then the move's fence
   and send as usual. Run it again on the fenced copy and it takes nothing
   and sends the same bundle.
4. Start `nfltr up` on the new machine; once `nfltr org status`
   there shows `served: yes`, run `nfltr org move finish` on the copy.

Afterwards: every code made before the restore is void (make new ones);
members that joined after the backup join again once their certificate
ends (24 h); run again any revoke made after the last published CRL; set
again the sign-in rules, roles and cancelled invites changed since the
backup. An issuer restored by an earlier nfltr kept only the CRL's
serials, for a day: run again every revoke made between its backup and its
restore. Members enrolled before the backup need nothing.

### Renew an issuer whose root is elsewhere

Once a month (`nfltr org status` on the issuer's machine shows the days
left), the issuer asks, the root's machine answers, the issuer installs:

```sh
# On the issuer's machine: a renewal request (its key, groups and log
# head, signed by the issuer key); commits nothing.
nfltr org issuer renew --request-out req.json
# On the root's machine: checked against its own copy of the log (the
# organisation and issuer it pins) and the last certificate the root signed
# for that issuer, signed by the root: one Touch ID or passphrase, as
# nfltr org issuer renew.
nfltr org issuer sign --request req.json --answer-out ans.json
# Back on the issuer's machine: installed only when it chains to the root
# and names this issuer's key and a head of its own log.
nfltr org issuer renew --answer ans.json
```

The issuer keeps serving in between: the root checkpoints the head the
request named. Each of the three takes `-` for stdin or stdout, so ssh
can carry them. An answer is installed once.

`nfltr org issuer sign` says what the renewal changes. An unchanged one
needs no flag, also when a group was added after the issuer moved away:

```
signed: organisation o-...'s issuer, groups db,web, 30 days (nothing changed since the newest certificate of it on record here, 2026-12-03); checkpoint of log head 3f9a....
```

A request for a group that certificate does not name signs nothing, asks
for no Touch ID or passphrase, and says which group is new:

```
refused: the request widens the issuer's groups: it adds ops to db,web, those of the last certificate the root signed for this issuer (2026-12-03); nothing was signed. If that is meant, name them all: nfltr org issuer sign --request FILE --groups db,ops,web
```

Run that command only if you, or someone you trust with it, added the
group. A group left out is signed, and named as `no longer in it`.

The root's machine keeps what it signed in
`~/.config/nfltr/org/signed-issuers.pem`, and counts an entry only when the
root's own signature on it checks. If its newest entry was changed or cut,
or another root signed it, the file cannot say what was signed last: the
command then asks for every group by name once, and the next unchanged
renewal needs no flag again.

## Vendor access

A vendor's engineer reaches one service of one of your machines for a
time you approve, from the vendor's own organisation: no seat in yours,
no rule. Every session is recorded on your machine before its first byte.

```sh
nfltr org status --json                                         # on your root's machine: {"id":"o-..."}; give the id to the vendor
nfltr access request db-1/pg --org o-... --for 4h --reason T-123 # on the engineer's machine
nfltr access grants                                              # on your approver's machine: the request names the vendor's organisation
nfltr access approve r-...                                       # the approver checks that id with the vendor first
nfltr access request db-1/pg --org o-... --group support --for 4h # or the engineer asks for its group: any engineer the vendor's log puts in support uses the grant
nfltr services                                                   # on the engineer's machine: db-1/pg, by your organisation's id, while it holds the grant
nfltr pipe --org o-... db-1/pg                                   # the engineer's dial: --org names your organisation
nfltr access log                                                 # on your issuer's machine: grant r-... by <approver> for <vendor log> (o-...)
nfltr access revoke <grant>                                      # you end it
```

Who may approve is a person your root named an approver of that service
(`nfltr access approvers`), on the machine your root's invite enrolled for
them: a machine added from another (`nfltr machines add`), a server you
enrolled included, approves nothing unless its code named that power
(`--may approve`), and `nfltr access approve` there is
refused and names where to approve. An admin's machine, the root's own included,
approves a member's request without being named, but not another
organisation's: `nfltr access approve` there is refused and prints the
`nfltr access approvers` command to run first. The approver answers
`Approve? [y/N]` in the terminal of their own machine: a passkey or the
phone app approves members' requests only, and your issuer refuses a
vendor's request approved there. The grant names the vendor's
organisation and person; your machine admits only the key the vendor's
own member log binds to that person, so neither issuer and no relay can
widen it.

The approval needs no issuer: your approver's machine signs the grant for
the engineer's own key and puts it where the engineer's machine reads it
(`nfltr access grants` there takes it, as `nfltr up` does), so your
issuer's machine may be off when the approver approves
(`TestAccessVendorDirectGrantWithTheIssuerOff`). The request still reaches
your approvers through your issuer. An engineer's machine on an older
nfltr uses the grant your issuer also carries, as before.

Until an approver answers, `nfltr access grants` on the engineer's machine
lists the request as waiting: on whom, since when, and the
`nfltr access approve` they run; a refused session says the same and asks
for nothing new (`TestJourneyVendorEnds`). A request nobody answers lapses
after 24 hours. For a day after a request was denied, lapsed or its grant
ended, the list says which, and when, and gives the `nfltr access request`
that asks again; once your issuer lists a revoke it says when your
organisation revoked the grant. The engineer's machine says all this from
its own record of what it asked: your organisation's status is never shown
to another organisation.

How long access can outlast an act, by your machine's clock:

| act | ends the engineer's open session | if a relay withholds it |
|---|---|---|
| the grant's end (`--for`, and no later than the approving machine's certificate: a day at most; `nfltr access approve` says when before it asks) | at the end; the session says that the grant ended, when, and how to ask again | not withholdable |
| the engineer gives it back (`nfltr access revoke <request>` on the machine that asked) | within seconds; with your issuer off, once it runs again, and the engineer's machine opens no new one | as your revoke |
| you revoke the grant | within seconds | within 24 h (your CRL's life); at most the grant's end, within a day of its approval |
| the vendor removes the engineer (`nfltr machines revoke`, `nfltr people remove`) | within seconds | within 24 h (the vendor's CRL's life); at most the grant's end, within a day of its approval |

A rotation of either organisation's root is followed by the other's
machines ([Other organisations follow the rotation](#other-organisations-follow-the-rotation)).
When the vendor rotates, your grant to its engineer carries over, the
engineer's open sessions end, and the engineer opens them again. When you
rotate, the grants your old root or its issuer signed end, and the
engineer asks again (`nfltr access request db-1/pg --org o-...`); `nfltr
access invite` is still refused after your rotation. An engineer the
vendor removed stays removed across the vendor's rotation.

The limit: if a root was stolen and the relay is hostile, a machine of the
other organisation that the relay keeps the rotation from goes on trusting
the stolen root until the rotation's record reaches it another way. So
after a theft the owner sends the record file (`rotation.json`, which
`nfltr org rotate` writes) to the other organisation by hand, and a person
there takes it on its machines with no relay, with the command the last
line of `nfltr org rotate` names. A root that was
only lost or retired stops being trusted within 24 hours on the vendor's
machine and on your serving machine, even if the relay withholds the
rotation.

The vendor's organisation needs its own relay account: the relay keeps
one organisation's status per account, so it could never refuse a machine
a second organisation in your account revokes. `nfltr org init` in an
account that has an organisation refuses, changes nothing and names the
way: sign in with the vendor's own relay account, then `nfltr org init`
(`TestInitRefusesSecondOrganisationInAccount`; next section). A second
organisation made in one account before this refusal is not moved: make
it again in its own account. Until then `nfltr machines revoke` in it,
on the issuer's machine or a member's, says the relay keeps no status of
it and does not refuse the machine itself, and that your machines refuse
it by the vendor's CRL within seconds (`TestMachinesRevokeOnYourOwnRelay`,
`TestMachinesRevokeWaitsForTheIssuerElsewhere`).

### The vendor in its own relay account

The vendor and you can each have a relay account of your own (two
companies that each signed up): the commands above are the same. It needs
a relay with the cross-account rule (a recent nfltr-relay); an
older relay answers the engineer's request with no root of your
organisation.

What your relay account gives a machine of the vendor's account, and
nothing else:

| it may | it may not |
|---|---|
| read your organisation's root and CRL, by its id | read your member log, your status, your people or your machine list |
| append a request to your request drop box (2 open per vendor organisation, 16 of other accounts in all, dropped after 7 days) | acknowledge, create or hold any mailbox of yours |
| read your issuer's answers to its own organisation: its requests' answers and its grants, and the grants your approvers' machines put beside them | read another vendor's answers, or your members' |
| open a session to the one machine and service of a grant your status lists, or of its open request (until that request's grant could end: an approver's grant signed with your issuer off is not in your status) | open anything else, or list anything |

A name without `--org` is the dialer's own organisation's, whatever grants
the machine holds (`TestABareNameIsNeverAnotherOrganisations`): `nfltr pipe
db-1/pg` on the engineer's machine reaches the engineer's own `db-1`, or is
refused with the command to run when only your grant names it. `--org` with
your organisation's id reaches your `db-1` while the machine holds your
grant for `db-1/pg`; the open then names that id.
Asking about an organisation that does not exist and one that does gets
the same refusal, so the ids cannot be listed by trying.

The relay's rule is a gate against abuse and for metering (the vendor's
account pays for its sessions). The decision is still your machine's: it
checks the grant, the approver and the vendor's own member log as in one
account. The engineer's machine checks yours under your root (the one
your organisation id names) and your CRL; it does not hold your member
log, so it does not have that log's check against a certificate your
issuer's key signed outside it.

The engineer learns of a revoke by the refusal, and from `nfltr access
grants` once your issuer lists it.

Checked by `make smoke-test-demo` rows 21c (request, approval, recorded
session, revoke, a bare name with no grant), 21d (the third open request
of one vendor organisation), 21e (another account's acknowledgement and
reads) and 21f (the same answer), and by `make test-journey`, which types
the vendor guide's own commands (`TestJourneyGuides/vendor-access`).
The client's part is checked by the relay tests the threat model names
(B2b).

Your engineer's sessions to a customer's machine go through the relay
only (no direct path), and end at once when the customer revokes. If the
customer's approver denies your request, your machine says so on its next
session, for an hour: "the customer's approver denied this organisation's
access request".

## Audit

```sh
nfltr org status          # log: verified N entries; head ...; last root checkpoint ... (~/.config/nfltr/org/audit.jsonl)
```

`nfltr org status` checks the log's hash chain and every signature, and
exits 1 when they do not verify. The log file holds every act as a JSON
line: tokens, enrolments, renewals, revocations, CRLs. The log is hash-chained; the monthly issuer renewal signs its head with
the root, so a stolen issuer key cannot rewrite what came before.

## Troubleshooting

| symptom | cause and fix |
|---|---|
| this organisation's root is in the Secure Enclave of its owner's Mac | root signatures (rules, issuer renew or sign, rotate) run on that Mac; if it is lost, `nfltr org rotate --recovery-key-file FILE --recovery-key-file OTHER` (both recovery keys) on another Mac makes a new root |
| this Mac's Secure Enclave does not hold the key | the root was made on another Mac, or this one was erased or reinstalled: `nfltr org rotate --recovery-key-file FILE --recovery-key-file OTHER` (both recovery keys) makes a new root here |
| issuer renew: the root is not on this machine | the organisation moved here and its root stayed with its owner: [Renew an issuer whose root is elsewhere](#renew-an-issuer-whose-root-is-elsewhere) |
| organisation o-... under the root this machine holds (rotate position N, last confirmed ...): ... If it rotated its root since, the relay keeps the rotation from this machine | the other organisation's statements under the root this machine holds have ended or do not verify: ask its owner whether it rotated, and for `rotation.json`; `nfltr org partner FILE` takes the file with no relay ([Other organisations follow the rotation](#other-organisations-follow-the-rotation)) |
| the relay's root for organisation o-...: ... the relay shows an older root, or one its recovery key did not certify | the relay shows a root that is not the one this machine holds for that organisation, and the machine refuses it and keeps its own. Compare `nfltr org status` on both sides; if the owner rotated since, take its `rotation.json` with `nfltr org partner FILE` |
| two member logs were shown for one organisation id (`nfltr org status`: `REFUSED: two member logs were shown for this id`) | this machine follows that organisation by its id only, and someone holding its first root key signed a second member log: check with the owner, then take the owner's `rotation.json` with `nfltr org partner FILE` (it asks a yes before it replaces the member log followed) |
| this machine already holds a newer root of organisation o-... | the file is of an older rotation: nothing was changed; ask the owner for the file of its newest rotation |
| issuer sign: refused: the request names another issuer key / is not signed by the organisation's issuer | the request is not this organisation's issuer's (a rotation since, or a forged one): sign nothing |
| issuer sign: refused: the request widens the issuer's groups: it adds ... | the issuer asks for a group the last certificate your root signed for it does not name: if you added it, run the command the refusal prints; else sign nothing and ask who ran `nfltr org issuer renew --groups` on the issuer's machine |
| issuer sign: refused: .../signed-issuers.pem does not say what the root signed last for this issuer | the root's record of what it signed was changed or cut: compare the groups in the message with those you gave the issuer, then run the command it prints; the renewal after it needs no flag |
| the file root's passphrase is read from a terminal, and none is attached | run the command in a terminal (or over `ssh -t`); the refusal says so (orgcli `TestFileRootNoTerminalNamesTheWayOn`) |
| nfltr machines add / revoke: the relay at ADDR is not running, or the address is wrong | the relay, not the organisation's issuer, refused the connection: `nfltr status` checks it; nothing was changed (orgcli `TestMachinesAddRelayDownNamesTheRelay`) |
| nfltr join: the invite is read from a terminal, and none is attached | give the code or invite in a file: `nfltr join --code-file FILE` (`--code-file -` reads stdin) |
| this machine's account machine: the relay no longer accepts this machine | the machine was revoked or replaced: `nfltr status` shows which, and its fix line names the sign-in command (on an organisation's machine: `nfltr machines add <new-name>` on an admin's machine, then `nfltr join --code-file -` here; on a person's: `nfltr people invite EMAIL` with the same address on the organisation's machine, then `nfltr login --join -` here) |
| nfltr join: the relay refused the enrolment: the enrolment code is unknown, used up or expired | a code enrols one machine within 15 minutes: `nfltr machines add <name>` on an admin's machine makes a new one, then `nfltr join --code-file -` here (machinecli `TestJoinSpentCodeNamesMachinesAdd`) |
| wrong passphrase (or a damaged root file); nothing was signed | type it again; a damaged file is replaced by `nfltr org rotate` with both recovery keys |
| root-org.key: mode 0644, want 0600 | `chmod 600` the file, and ask who could read it: a copy and the passphrase sign |
| join: the organisation's root ... (is the issuer running ...?) | the issuer is not running (`nfltr org status` on its machine), or the machine uses another relay account than the issuer's |
| join: no answer from the organisation's issuer within 2m0s | no `nfltr up` serves the issuer, or it does not reach the relay; `--wait` waits longer. Join again with the same token: the join keeps its key (`org/machine/join.key`) and the issuer answers that key again, so a late or lost answer never spends the name |
| join: the issuer refused: ... | the token expired, was made for another name, or its name is enrolled already; make a new token |
| join: the issuer refused: the token is for web-1, machine m-... of the account, but machine m-... posted the request | the token names another machine of the account: make a new token for this machine's account name (`nfltr machines`), or one for web-1 to join on web-1 |
| join: the root or recovery certificate is not the pinned one | a fingerprint was mistyped or truncated (a trailing carriage return included): give the two `nfltr org init` printed. Pins made before a rotation still join: the pinned recovery key certifies the new root |
| join: the organisation's root is not the pinned one, nor certified by the pinned recovery key | the relay gave a root the organisation's recovery key did not sign: check the pins with the owner (`nfltr org status`) |
| join: the issuer refused: ... is enrolled already (the token was redeemed, or another token's was) | another key (another machine, or a join whose `org/machine/join.key` was removed) redeemed it first, or the name was revoked or renewed since. the issuer's log (`~/.config/nfltr/org/audit.jsonl`) shows when; revoke the name if that was not you, and enrol the machine with a new token |
| join: this machine is enrolled already | it keeps its enrolment; nothing to do |
| log: `org: this machine's certificate expired and its renewal failed (asking again ...)`, or `nfltr status`: the organisation certificate of `<name>` expired | the issuer was out of reach (its mailbox or its machine down) or this machine was off through the renewal window: the running `nfltr up` or `nfltr serve` keeps asking and renews by itself once the issuer answers, up to 90 days after the expiry (`orgpki.RenewGrace`); nothing to do but keep it running on a current release (`nfltr update`, then restart it: releases before the grace stopped asking at the expiry). Until it renews, end-to-end sessions to and from the machine are refused (exit 7 `e2ee_pin_mismatch` at the client) |
| log: `org: the organisation issuer refused this machine's renewal ...: <name> holds 128 certificates that have not ended` | something on that machine asks for certificates in a loop; the issuer stops at 128 so that a revoke of the machine still reaches everyone | nothing to do if you know the cause: it renews by itself from the time the message names, a day at most (30 days with the hosted issuer). If you did not expect it: `nfltr machines revoke <name>` |
| log: `org: this machine was off for more than 90 days; on the issuer's machine: nfltr org token --rebind <name> --machine-id <id>, then nfltr org join here`, or the issuer refused: `... superseded by a newer one; the organisation's owner reissues the name ...` | off for more than 90 days past the expiry, or (an issuer of an older release) an answer this machine never took superseded its certificate before it expired: the issuer renews it no more and makes no plain token for an enrolled name. The owner reissues the name to the machine's own relay machine id (the one in the message), and the machine joins with it: on the issuer's machine `nfltr org token --rebind <name> --machine-id <id> --ttl 15m`, on the machine `nfltr org join --root ... --recovery ... --token-file -` (the token on stdin; join sets the expired `org/machine` aside as `org/machine.expired-<serial>`). The issuer makes a reissue only once every certificate of the name has expired (an unexpired one, even an answer the machine never took, waits for its NotAfter, at most 24 h): org reissue. A rebind to a new machine id works at any time (org rebind) |
| issuer log: `org issuer: PUBLISH FAILING`, or `nfltr org status`: the published CRL lags the issuer's, or the issuer's publish has failed | the relay refuses the issuer's publish. "... a broadcast that has no holder: a holder's declaration takes it": the issuer runs a release older than its members; restart it on the installed release ("Upgrades") |
| every organisation session refused or cut | `access rules are stale`: the serving machine holds no status the issuer signed in the last 60 minutes (the issuer is stopped or out of the machine's reach, or the relay serves an older status again); or the CRL expired (nothing served the issuer for 24 hours, the list's life: `nfltr org status` exits 1) or the issuer certificate expired (more than 30 days since `nfltr org issuer renew`): start `nfltr up` on the issuer's machine, renew the issuer |
| one client refused with exit 10 (`e2ee_client_refused`) | it is not in a group the service lists, or it is revoked or expired; the service's log names which |
| exit 7 | the server is not the machine named (the relay routed elsewhere, a name typo, or a machine enrolled under another name than its account name), or the service is not in organisation mode (`--plain` reaches it) |
| join refused: `the account has no machine named web-1` or `machine web-2 of the account`, or `nfltr up` exits 1: `this machine is web-1 in its organisation, but the machine certificate in use is account machine ...` | the machine runs on another machine's certificate (a copied config directory): enrol it on its own (`nfltr login --machine <its organisation name>`), or make the token for its own account name |
| exit 3 for `nfltr pipe web-1/pg` | `web-1` is not a machine name of this client's account (`nfltr machines` lists them) |
| move receive: the bundle does not open with this machine's receive key | it was sealed to another receive key (another receive, or one mistyped on purpose): `nfltr org move send` on the old machine names the one it was fenced for |
| move receive: the bundle is organisation ... of root ..., not of the root ... given | the old machine is another organisation, or `--root` was mistyped: the fingerprint `nfltr org status` prints there |
| move receive: the log ends in no fence, or names another receive key | a copy, not a move (a backup, files copied before the fence), or a fence for another machine: run `nfltr org move send --to <this machine's key>` on the old machine |
| move receive: no bundle within 1h0m0s | the old machine has not sent, or the relay lost it: `nfltr org move send` again there (same key), or carry it with `--out` and `--from`; run receive again here |
| move send: the fence names receive key ..., not this one | this machine is fenced for another new machine already; only that one can receive it |
| nfltr org status on the old machine: moved to receive key ...; not served here | the move's fence: nothing to do here but `nfltr org move finish` once the new machine serves |
| move finish: the published CRL is #N, the one signed at the fence | the new machine does not serve yet: start `nfltr up` there, then finish again |

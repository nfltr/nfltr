# Access that its holder passes on, in TLA+

A giver whom a rule or a grant lets use a service signs a step for the next key, which
may sign one for the key after it. The last key presents the whole chain, and the
serving machine decides alone. `PassOn.tla` models what it checks, when it checks again
and what it still admits when the relay keeps things from it. `PassRevokes.tla` is the
giver's side of a revoke, and `PassVendor.tla` a step to another organisation's key
(both below).

The attacker is every holder, who signs steps wider than its own, a stranger who signs
steps, and the relay, which withholds or delays every statement and every revoke, from
the serving machine and from the issuer. It forges no signature: signatures, and a step
moved under another chain (`up`), are `spec/proverif/passon.pv`'s. Here a step has one
parent.

`make spec-passon-ci` (in `make ci`): nine configurations, every mutant, every witness,
the coverage and the trace fixtures, about 5 minutes with 4 workers on a busy machine.

| config | what it varies | states |
|---|---|---|
| `PassOn.cfg` | two steps, their ends and further steps, the giver's own access ending before them, time past two lives of a statement; the rule stops allowing it | 3.1 M |
| `PassOnService.cfg` | two services | 0.1 M |
| `PassOnRule.cfg` | signers write more steps than the rule allows | 0.2 M |
| `PassOnThree.cfg` | three steps, a revoke or a loss anywhere in them | 1.1 M |
| `PassOnRun.cfg` | a step for the key of one command | 0.6 M |
| `PassRevokes.cfg` | three runs of `nfltr` that end passes at once, more passes than the bound | 0.1 M |

One revoke, one loss and one session exist at a time. Each check is a "none of these"
over the chain, so a second one adds refusals and no admission.

## Invariants

All are about the open session, stated from what was signed and what the machine ever
learned, not from its own checks. Admission and a running session are the same
question, so each holds for both.

| invariant | says | mutants that break it |
|---|---|---|
| `EndHeld` | no session past the end of any step, or of the giver's own access | `no-end-check`, `last-end-only`, `giver-end-ignored`, `end-refuses-only` |
| `ServiceHeld` | a step gives no other service than each step before it | `last-service-only` |
| `StepsHeld` | no more steps than each step before it, and the rule, left | `steps-unchecked`, `steps-of-parent` (a holder writes itself more), `rule-steps-ignored` |
| `ChainHeld` | the giver signed first, each step is signed by the key before it, the session is the last key's | `link-unchecked`, `stranger-starts`, `any-holder` |
| `RunHeld` | the key of one command passes nothing on | `run-passes-on` |
| `RevokedEnds` | once a revoke reached the machine, the step and all below it carry no session | `revoke-of-last-only`, `revoke-by-signer-only`, `admin-revoke-ignored`, `refuses-only` (running sessions go on), `list-replaces` (a newer list without it makes the machine forget it) |
| `LossEnds` | once the machine knows that a key lost its place, neither it nor what it passed on carries one | `giver-loss-ignored`, `middle-loss-ignored`, `holder-loss-ignored`, `refuses-only`, `switch-ignored` (the rule lets nobody pass on any more), `lapse-ignored` (the giver's certificate ended and nobody removed them), `run-unchecked` (a member's key that lost its place comes back as a command's) |
| `BlindEnds` | a machine that hears nothing for `Bound` carries none; a loss, and a revoke the issuer heard, end within `Bound` whatever is withheld | `no-lapse`, `end-refuses-only` |
| `OnlyWithSay` | nobody without a say (a key further down) ends another's session | `anyone-revokes` |

Witnesses, each reached: `WitnessPassedOn`, `WitnessThree` (a session on two steps, on
three), `WitnessRevokeAboveCuts`, `WitnessLossCuts`, `WitnessMiddleLossCuts`, `WitnessSwitchCuts`, `WitnessLapseCuts`, `WitnessRun`,
`WitnessTimeCuts`, `WitnessBlindCuts`, `WitnessListCuts` (what cut a session),
`WitnessStrangersRevokeIdle` (a revoke without a say changes nothing) and
`WitnessWithheldFromIssuer`: a revoke hidden from the machine and from the issuer does
not end the session before its written end. That is the design's stated limit.

## Steps of `PassOn.tla`

| Action | who | what |
|---|---|---|
| `Sign` | the giver, a holder, a stranger | the next step, with any limits |
| `Revoke` | an admin, the giver, a holder | a revoke of any step |
| `Tell` | the relay | the issuer hears the revoke, so later lists name it |
| `Lose` | the organisation | a rule or grant is withdrawn, a machine revoked, a person removed |
| `Switch` | the organisation | the giver's rule stays, and lets nobody pass it on any more |
| `Lapse` | the organisation | the giver's newest certificate ends and is not renewed (a sign-in that ended); a step signed after that is one signed before it, since its date is its signer's word |
| `Statement` | the relay | the machine gets a newer list of the issuer's, of any age |
| `HearRevoke` | the relay, another machine | the revoke by itself |
| `HearLoss` | the relay, another machine | the member log's entry, or new rules |
| `Open` | the last key, or another | a session, if the machine admits it |
| `Close` | the client | |
| `Tick` | | time; a session whose limit is reached is cut |
| `Recheck` | the machine | part of each step that teaches it something, and of `Tick`: the session stands, or ends |

## Environment assumptions

| assumption | relied on by | source |
|---|---|---|
| signatures are unforgeable; a session proves its key | `Sign`, `Open` | `spec/proverif/passon.pv` |
| one clock; a machine's clock set back past its newest list is refused | `Tick`, `EndHeld` | RFC 5280 4.1.2.5; `client/orgid` `clockOK` |
| what the machine learned is on its disk before it goes by it, and is read at a start | `HearRevoke`, `Statement` | `spec/crossgrant/CrossGrant.tla` `RevokeKept` |
| a step is one step: its id is its signer's word and another may sign one of the same id, so a revoke, from a mailbox or on the issuer's list, counts only with a key that has a say (`HasSay`) | `Tell`, `HearRevoke` | `client/orgid` `PassSerial`, `checkPass`; `org/orgpki` `TestAPassOfTheSameNameChangesNothing` |
| an honest issuer's list names every revoke it heard and every loss | `Statement` | `spec/enrol/Enrol.tla`, `spec/grant/Grant.tla` `Publish` |

A hostile issuer that leaves a revoke out is `WitnessWithheldFromIssuer`'s case: the
written end bounds it.

## Code map

| step | code |
|---|---|
| `Admits` (`Linked`, `InTime`, `InService`, `InSteps`, `Unrevoked`, `InPlace`, `Fresh`) | `client/orgid/pass.go` `readPass` (the links and signatures), `pass.admit` (all the rest: one function of the chain and of what the machine holds) |
| `Open` | `client/orgid/grant.go` `admitClient`, `client/orgid/pass.go` `checkPass` (gathers what the machine holds), `client/agent/org.go` `orgServerConfig` |
| `Recheck`, `Tick` | `client/agent/org.go` `holdAdmission`: the same question at each change and at each end |
| `HearRevoke` | `client/orgid/revokebound.go` `admitRevokes` (a revoke of whoever signed a step this machine took, `maxPassRevokes` at most), `client/orgid/direct.go` `followRevokes` (the mailbox of each, from the first session on) |
| `HearLoss`, the giver's `OwnSteps`, `OwnEnd` | `client/orgid/policy.go` `givesOn`, `names` (`Lapse`: the end of the key's newest certificate, by the issuer's status), `client/orgid/pass.go` `passPlace` |

| `Sign` | `client/orgid/passgive.go` `give`: `GivePass` for a member, `RunPass` for a command; what it refuses only spares its giver a later refusal |
| a rule's `OwnSteps`, `Switch` | `client/orgid/policy.go` `Rule.Pass`; `nfltr access allow --pass-on` |
| `Revoke` | `client/orgid/passgive.go` `RevokePass`; `org/orgpki/grant.go` `passRevoke` (the issuer's list) |

A giver's own access counts by a rule alone, not by a grant (`GrantEnd`): the code takes
less than the model there.

A pass's session goes direct as any other (`client/agent/direct_server.go` `admits`):
its machine's direct connection, control exchange and re-attach show its own
certificate alone and stand on the session that runs, asked again on all that session
presented.

`client/orgid/testdata/pass_mutants.txt` plants each mutant above in the Go code, and
`client/agent/testdata/direct_end_mutants.txt` `refuses-only` (`lent-refuses-only`).

## `PassRevokes.tla`: ending passes, on the giver's machine

Several runs of `nfltr` on one machine end passes at the same time (each command that ran
on one ends its own), and all of them write the machine's one revoke mailbox, whose
message holds every revoke and replaces the one before. A serving machine keeps a
bounded number of them for each giver.

| invariant | says | mutants that break it |
|---|---|---|
| `SaidStays` | a revoke that a run said is published stays in the mailbox until the pass has ended | `no-lock`, `own-not-kept` |
| `ReadIsHeld` | a serving machine that reads the mailbox holds every revoke in it that still matters | `gives-past-bound`, `counts-ended`, `forgets-early` |
| `BoxBounded` | the message never holds more than the bound | `publishes-ended` |

Witnesses: `WitnessTwoSaid`, `WitnessKilledThenPublished`, `WitnessBoundReached`,
`WitnessGivenAgain`. In the code: `client/orgid/passgive.go` `RevokePass`, `give` (the bound),
`lockPasses`; `client/orgid/direct.go` `RevokesBy`, `KeepRevokes`; `client/orgid/revokebound.go`.

## `PassVendor.tla`: a step out of the organisation

The key of a step may be another organisation's: a vendor's engineer, who may pass the
access to a colleague there. The step names that organisation by the genesis of its member
log. `PassVendor.tla` models only what this adds to `PassOn.tla`. The customer `C` runs the
serving machine. The vendor `V` has the engineer `e` and the colleague `f`. The hostile
organisation `W`, which the machine holds from another approval, names every key there is
in its own log. `r` is a key that `C` removed and `V` names now.

| config | what it varies | states |
|---|---|---|
| `PassVendor.cfg` | two honest steps: their ends, their further steps, the signer's certificate, one revoke, loss or new root | 1.6 M |
| `PassVendorClaims.cfg` | whose key a signer says it is, and under whose certificate | 0.4 M |
| `PassVendorInside.cfg` | the rule lets only colleagues in | 0.1 M |

The invariants are stated from what was signed and what is so, as above.

| invariant | says | mutants that break it |
|---|---|---|
| `ChainHeld` | the relay's list opens nothing: the giver signed first, each step by the key before it, within its limits | `relay-decides`, `steps-unchecked` |
| `OutsideHeld` | an outsider gets in only by a rule that lets outsiders in, and no longer than it does | `outside-by-colleagues-rule`, `outside-switch-ignored` |
| `OrgHeld` | every key, of the session and of each signer, stands by the organisation its step names, by no other that the machine holds | `org-unchecked`, `signer-org-unchecked` |
| `StaysOut` | once out, a chain stays in that organisation | `leaves-again` |
| `RemovedStays` | a key that `C` ever named does not come back as an outsider's | `own-key-as-outsider` |
| `RevokedEnds` | a revoke by the giver, an admin, or the engineer for the colleague ends the step and what is below it | `giver-revoke-of-last-only`, `admin-revoke-ignored`, `engineer-revoke-ignored` |
| `LossEnds` | the vendor removed the engineer: neither they nor the colleague has a session | `holder-loss-ignored`, `engineer-loss-ignored`, `vendor-refuses-only` |
| `RootEnds` | the vendor replaced its root: nobody stands on a certificate of the old one | `root-ignored`, `middle-root-ignored`, `vendor-refuses-only` |
| `SignerEnds` | an outsider's step ends with the certificate it was signed under | `middle-certificate-ignored` |
| `BlindEnds` | whatever the relay withholds, of either organisation, ends the session within `Bound` | `vendor-no-lapse` |
| `NothingLeft` | the machine takes up an organisation only for a chain whose giver has the say | `takes-up-any` |
| `ListHeld` | an honest issuer lists for the relay only what a giver signed, while every step it stands on does | `lists-unsigned`, `lists-revoked`, `lists-by-the-last-step`, `lists-removed` |
| `OnlyWithSay` | nobody without a say ends a session | `anyone-revokes` |

Witnesses, each reached: `WitnessEngineer`, `WitnessColleague`, `WitnessMemberThenVendor`,
`WitnessListedOverAMember` (listed, though a colleague of the giver passed it out),
`WitnessNewRoot` (the engineer, renewed under the new root, is let in on the old pass),
`WitnessRootCuts`, `WitnessVendorLossCuts`, `WitnessEngineerRevokeCuts`, `WitnessUnlisted`
(the relay's list is not asked) and `WitnessWithheldFromIssuer`, the limit above.

### Steps of `PassVendor.tla`

| Action | who | what |
|---|---|---|
| `Sign` | the giver, a holder, a stranger | the next step, for a key called whichever organisation's |
| `Announce` | the giver, C's issuer | the issuer lists the pass, for the relay to let that account dial |
| `Revoke` | an admin, the giver, the engineer, the colleague | a revoke of any step |
| `Tell` | the relay | C's issuer hears it; the engineer's comes through the drop box for other organisations |
| `Lose` | either organisation | somebody is removed, or the rule lets no outsider in any more (`switch`) |
| `Rotate` | the vendor | both recovery keys replace its root |
| `Statement` | the relay | the machine gets a newer list of C's issuer, of any age |
| `VStatement` | the relay, a client | ... a newer head and list of the vendor's |
| `TakeUp` | a client | the machine holds nothing of the vendor: the client brings genesis, log and list |
| `HearRevoke` | the relay, another machine | the revoke by itself |
| `Open` | the last key, or another | a session, if the machine admits it |
| `Recheck` | the machine | part of each step that teaches it something, and of `Tick` |
| `Tick` | | time |

| in the model | code |
|---|---|
| `Giving` | `client/orgid/pass.go` `checkPass`, `pass.admit` with `away` |
| `Place`, `TakeUp` | `client/orgid/passvendor.go` `checkOutside` |
| `StaysOut` | `client/orgid/pass.go` `readPass` |
| `Outside` | `client/orgid/policy.go` `Rule.Outside` |
| `Announce`, `IssuerStands`, `Tell` | `org/orgpki/passout.go` `passAsk`, `statusPasses`, `outsideRevoke` |

The issuer also bounds what it lists: how many passes one giver has out and sends in a day,
how many steps one vendor machine and one vendor may end, and it lists none that is signed
for a time to come, which today's revokes would not outlive. The model has one pass.

What it rests on beside the table above: the giver's step names the right key. The line
that brings the key is the vendor's own word, so two people compare its code
(`spec/proverif/passvendor.pv` `no-phone`). A certificate that a relay renewed while the
vendor's issuer was off counts for the vendor's own machines alone, and is refused here.

## Traces

`scripts/spec-passon.sh traces` builds `client/orgid`'s tests of a pass with
`-tags enroltrace` and checks each decision they made against `TracePassOn.tla`, both
ways: a session let in although a limit, a revoke or a loss forbids it, and one refused
although nothing does. `fixtures` (in `make spec-passon-ci`) holds the checker itself to
`traces/`: one accepted trace, and one per fault that its invariant must reject.

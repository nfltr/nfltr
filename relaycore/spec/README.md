# A formal model of the agent's frame streams and their handoff

`AgentLink.tla` is a TLA+ model of the TCP data path between the relay
(`core/session`, `TCPDispatcher`) and an agent (github.com/nfltr/nfltr/relay
`client/agent`, `tcpTunnel`) over one frame stream: a ConnectTCP gRPC
stream whose two sides keep per-session credit (`x-nfltr-tcp-credit`,
link phase 1b). `Handoff.tla` models which transport a session takes: the
agent link (`x-nfltr-agent-link`, a peerlink Link on connections bound
with the primary stream's token), else the frame streams, and what a
primary stream's end, a resumed link and a silent link do to the sessions.
Both are model checked with TLC (`make spec`); `Trace.tla` checks recorded
runs of the real relay against `AgentLink` (`make spec-traces`).

This file is the design; it came before the specs and the recorder. The spec is here, not in github.com/nfltr/nfltr/relay, because relay-core
owns the larger part: the relay half of both credit ends, the stream
registry, the session placement, the agent link's relay side
(`agent_link.go`: bind, resume, silent, primaryEnded) and the in-process
harness that runs the real agent against the real dispatcher
(`internal/platform/tcprig`, `go test -run TestTCPTunnel ./core/session/`).
The agent half is read from relay `client/agent` (`tcp.go`,
`tcp_dataplane.go`, `agent_link.go`); its Handoff steps are traced by a
recorder there (`TraceHandoffAgent.tla`, "Agent-side Handoff traces").

Out of scope, each covered elsewhere: the bytes of a session on the agent
link (link's own `spec/Link.tla`; agent data connections, link v2
connections too, were retired:
no spec
modelled more of them than link's guarantees); the replicas and
the directory across replicas (the relay server's `spec/Replicas.tla`; the
records' own semantics are `Directory.tla` here); revocation (the relay server
`spec/Revocation.tla`); `client/handoff`, which hands a gRPC-only loop's
frames over without per-session state (no session state machine);
agent-to-agent calls, whose per-call credit ends at the two agents
(relay `spec/CallCredit.tla`; the relay's part is below, "Agent-to-agent
calls").

## TLC bounds: what "TLC passed" means

TLC explores every state of a configuration at the constants that file
sets, and only those: a pass says no behaviour violates a property at
these bounds, not that none does at larger ones (a proof; Apalache's
inductive check is the start of one, "CarrierResume.tla: the inductive
invariant" below). Each row is generated from the configuration
(`scripts/spec-bounds.sh write`); `make spec` fails on a row whose
constants differ from its file (`scripts/spec-bounds.sh check`).

<!-- spec-bounds: begin (scripts/spec-bounds.sh write) -->
| configuration | bounds (CONSTANTS) |
|---|---|
| `AccountLimit.cfg` | Accounts = {a1, a2}, Sources = {s1}, Limits = {1, 2}, MaxRev = 2, MaxLive = 2 |
| `AccountLimitBurst.cfg` | Accounts = {a1}, Sources = {s1, s2}, Limits = {3, 4}, MaxRev = 1, MaxLive = 2 |
| `AccountLimitLive.cfg` | Accounts = {a1, a2}, Sources = {s1}, Limits = {1, 2}, MaxRev = 2, MaxLive = 2 |
| `AgentLink.cfg` | Sess = {1}, Win <- MCWin, Chunk = 1, MaxBytes = 2, Credit = TRUE, InProc = {1}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentLinkAbort.cfg` | Sess = {1}, Win <- MCWin, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = TRUE, AckCap = 1 |
| `AgentLinkAckCap.cfg` | Sess = {1, 2}, Win <- MCWin1, Chunk = 1, MaxBytes = 0, Credit = TRUE, InProc = {}, CanBreak = FALSE, Fair = 1, Aborts = FALSE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {1, 2}, AckWait = TRUE, AckCap = 1 |
| `AgentLinkAckLive.cfg` | Sess = {1}, Win <- MCWin1, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {}, CanBreak = FALSE, Fair = 1, Aborts = FALSE, EndAck = TRUE, EndDone = TRUE, OutCap = 9, RelayAbort = TRUE, Silent = {1}, AckWait = TRUE, AckCap = 1 |
| `AgentLinkBreak.cfg` | Sess = {1}, Win <- MCWin1, Chunk = 1, MaxBytes = 2, Credit = TRUE, InProc = {}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentLinkDone.cfg` | Sess = {1}, Win <- MCWin1, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = TRUE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentLinkDoneLive.cfg` | Sess = {1}, Win <- MCWin1, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {}, CanBreak = FALSE, Fair = 1, Aborts = FALSE, EndAck = TRUE, EndDone = TRUE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = TRUE, AckCap = 1 |
| `AgentLinkIface.cfg` | Sess = {1}, Win <- MCWin, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {1}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = TRUE, AckCap = 1 |
| `AgentLinkLarge.cfg` | Sess = {1}, Win <- MCWin, Chunk = 2, MaxBytes = 3, Credit = TRUE, InProc = {}, CanBreak = TRUE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentLinkLive.cfg` | Sess = {1, 2}, Win <- MCWin1, Chunk = 1, MaxBytes = 1, Credit = TRUE, InProc = {}, CanBreak = FALSE, Fair = 1, Aborts = FALSE, EndAck = TRUE, EndDone = FALSE, OutCap = 9, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentLinkWrite.cfg` | Sess = {1}, Win <- MCWinW, Chunk = 1, MaxBytes = 2, Credit = TRUE, InProc = {1}, CanBreak = FALSE, Fair = 1, Aborts = TRUE, EndAck = TRUE, EndDone = FALSE, OutCap = 1, RelayAbort = TRUE, Silent = {}, AckWait = FALSE, AckCap = 1 |
| `AgentReplace.cfg` | Conns = {"c1", "c2", "c3"} |
| `AgentReplaceLive.cfg` | Conns = {"c1", "c2", "c3"} |
| `AnonCarrier.cfg` | N = 3, W = 2, MaxFaults = 2, Select = FALSE, MaxSpares = 2 |
| `AnonCarrierLive.cfg` | N = 3, W = 2, MaxFaults = 2, Select = FALSE, MaxSpares = 2 |
| `AnonCarrierSelect.cfg` | N = 3, W = 2, MaxFaults = 2, Select = TRUE, MaxSpares = 2 |
| `AnonCarrierSelectLive.cfg` | N = 3, W = 2, MaxFaults = 2, Select = TRUE, MaxSpares = 2 |
| `AnonCarrierSpare.cfg` | N = 2, W = 2, MaxFaults = 1, Select = FALSE, MaxSpares = 1 |
| `AnonChain/AnonChain.cfg` | r1 = r1, r2 = r2, r3 = r3, x = x, a = a, b = b, Listed = {r1, r2, r3}, Claimants = {a, b}, Stripes = {1, 2}, Parts = {1}, Unlisted = {x}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 1, AttemptCap = 1, HolderCap = 1, Recs = 0, Switching = FALSE, EndAck = FALSE, Parking = FALSE |
| `AnonChain/AnonChainEndAck.cfg` | r1 = r1, r2 = r2, r3 = r3, a = a, Listed = {r1, r2, r3}, Claimants = {a}, Stripes = {1}, Parts = {}, Unlisted = {}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 1, AttemptCap = 1, HolderCap = 1, Recs = 0, Switching = FALSE, EndAck = TRUE, Parking = FALSE, BgOpen <- NoBg |
| `AnonChain/AnonChainHops.cfg` | r1 = r1, r2 = r2, r3 = r3, r4 = r4, x = x, a = a, Listed = {r1, r2, r3, r4}, Claimants = {a}, Stripes = {1}, Parts = {1}, Unlisted = {x}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 1, AttemptCap = 1, HolderCap = 1, Recs = 0, Switching = FALSE, EndAck = FALSE, Parking = FALSE |
| `AnonChain/AnonChainLive.cfg` | r1 = r1, r2 = r2, r3 = r3, x = x, a = a, Listed = {r1, r2, r3}, Claimants = {a}, Stripes = {1, 2}, Parts = {1}, Unlisted = {x}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 1, AttemptCap = 1, HolderCap = 1, Recs = 0, Switching = FALSE, EndAck = FALSE, Parking = FALSE, BgOpen <- NoBg |
| `AnonChain/AnonChainPark.cfg` | r1 = r1, r2 = r2, a = a, b = b, Listed = {r1, r2}, Claimants = {a, b}, Stripes = {1}, Parts = {}, Unlisted = {}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 2, AttemptCap = 2, HolderCap = 2, Recs = 1, Switching = TRUE, EndAck = FALSE, Parking = TRUE, BgOpen <- NoBg |
| `AnonChain/AnonChainPool.cfg` | r1 = r1, r2 = r2, r3 = r3, x = x, a = a, b = b, Listed = {r1, r2, r3}, Claimants = {a, b}, Stripes = {1, 2}, Parts = {1}, Unlisted = {x}, MaxHops = 2, Cap = 1, k1 = k1, k2 = k2, Conns = {k1, k2}, Faults = 1, AttemptCap = 1, HolderCap = 1, Recs = 0, Switching = FALSE, EndAck = FALSE, Parking = FALSE, BgOpen <- NoBg, Restart <- NoRestart |
| `AnonChain/AnonChainSwitch.cfg` | r1 = r1, r2 = r2, a = a, Listed = {r1, r2}, Claimants = {a}, Stripes = {1}, Parts = {}, Unlisted = {}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 2, AttemptCap = 1, HolderCap = 1, Recs = 2, Switching = TRUE, EndAck = FALSE, Parking = FALSE, BgOpen <- NoBg |
| `AnonChain/AnonChainSwitchLive.cfg` | r1 = r1, r2 = r2, a = a, Listed = {r1, r2}, Claimants = {a}, Stripes = {1}, Parts = {}, Unlisted = {}, MaxHops = 2, Cap = 1, k1 = k1, Conns = {k1}, Faults = 2, AttemptCap = 1, HolderCap = 1, Recs = 2, Switching = TRUE, EndAck = FALSE, Parking = FALSE, BgOpen <- NoBg |
| `AnonChain/ChainClaim.cfg` | r = r, o = o, Claimers = {r, o}, Cuts = 2, Relays = {"entry", "home"} |
| `AnonChain/ChainClaimOlder.cfg` | r = r, o = o, Claimers = {r, o}, Cuts = 2, Relays = {"home"} |
| `AnonGuess.cfg` | Codes = {"c1", "c2"}, Groups = {{"a1", "a2"}, {"b1"}}, PerHour = 1, PerPrefix = 1, Hours = 2, MaxTypes = 3, RecvLimit = 1, Channels = 9, Density = 10, Mode = "fix" |
| `AnonGuessToday.cfg` | Codes = {"c1", "c2"}, Groups = {{"a1", "a2"}, {"b1"}}, PerHour = 1, PerPrefix = 1, Hours = 2, MaxTypes = 3, RecvLimit = 1, Channels = 9, Density = 2, Mode = "today" |
| `AnonShare.cfg` | Receivers = {"r", "g"}, Knowers = {"r"}, Unclaimed = 2, Claimed = 3, Quiet = 1, Life = 4, MaxUnits = 2, Window = 1, Abandon = 1, HsLimit = 1, Quarantine = 1, RelayHonest = TRUE |
| `AnonShareLive.cfg` | Receivers = {"r", "g"}, Knowers = {"r"}, Unclaimed = 2, Claimed = 3, Quiet = 1, Life = 4, MaxUnits = 2, Window = 1, Abandon = 1, HsLimit = 1, Quarantine = 1, RelayHonest = TRUE |
| `AnonShareRelay.cfg` | Receivers = {"r", "g"}, Knowers = {"r"}, Unclaimed = 2, Claimed = 3, Quiet = 1, Life = 4, MaxUnits = 2, Window = 1, Abandon = 1, HsLimit = 1, Quarantine = 1, RelayHonest = FALSE |
| `AppPool.cfg` | Boxes = {b1, b2, b3, b4}, Sessions = 3, Part = 1, Total = 3, Sizes = {1, 2}, MaxBytes = 4 |
| `AppPoolOff.cfg` | Boxes = {b1, b2, b3, b4}, Sessions = 3, Part = 2, Total = 0, Sizes = {1, 2}, MaxBytes = 4 |
| `CarrierDrain.cfg` | N = 3 |
| `CarrierDrainLive.cfg` | N = 3 |
| `CarrierNet.cfg` | MaxMoves = 3 |
| `CarrierResume.cfg` | N = 3, K = 3, MaxCuts = 2 |
| `CarrierResumeLive.cfg` | N = 3, K = 3, MaxCuts = 2 |
| `CarrierResumeSmall.cfg` | N = 3, K = 1, MaxCuts = 2 |
| `CarrierWindow.cfg` | N = 3, W = 1, U = 2, MaxCuts = 1 |
| `CarrierWindowLive.cfg` | N = 3, W = 1, U = 2, MaxCuts = 1 |
| `ClaimCarrier.cfg` | Claimers = {a, b}, Tries = 3 |
| `CodeJoin.cfg` | MaxShares = 3 |
| `CodeJoinLive.cfg` | MaxShares = 3 |
| `Directory.cfg` | Pods = {"p1", "p2"}, Keys = {"d", "s"}, MaxSess = 3, Loss = TRUE, NoSeq = TRUE, WalkDepth = 0, WalkDir = "" |
| `DirectoryHeal.cfg` | Pods = {"p1", "p2"}, Keys = {"d", "s"}, MaxSess = 3, Loss = FALSE, NoSeq = FALSE, WalkDepth = 0, WalkDir = "" |
| `Failover.cfg` | Sess = {"s1"}, MaxFaults = 2, Share = FALSE |
| `FailoverLive.cfg` | Sess = {"s1"}, MaxFaults = 2, Share = FALSE |
| `FailoverShare.cfg` | Sess = {}, MaxFaults = 2, Share = TRUE |
| `HTTPPool.cfg` | Gens = {1, 2}, Conns = {1, 2}, Reqs = {1, 2} |
| `Handoff.cfg` | Sess = {1, 2}, MaxGen = 2, NetMoves = 0 |
| `HandoffLive.cfg` | Sess = {1, 2}, MaxGen = 2, NetMoves = 0 |
| `HandoffNat.cfg` | Sess = {1}, MaxGen = 2, NetMoves = 1 |
| `HandoffNatLarge.cfg` | Sess = {1, 2}, MaxGen = 2, NetMoves = 1 |
| `KeyAccount.cfg` | Ids = {i1, i2, i3}, Names = {n1, n2}, None = None, Codes = {c1, c2, c3}, Keys = {k1} |
| `KeyAccountCert.cfg` | Ids = {i1, i2, i3}, Names = {n1, n2}, None = None, Codes = {c1}, Keys = {k1, k2} |
| `KeyAccountSignIn.cfg` | Ids = {i1, i2, i3}, Names = {n1, n2}, None = None, Codes = {c1, c2}, Keys = {k1, k2} |
| `Knock.cfg` | R = {r1, r2, r3}, MaxT = 3, TTL = 2, Cap = 2 |
| `LocalClaim.cfg` | XConns = {"x1", "x2"}, Hosts = {"S", "xh"} |
| `LocalClaimLive.cfg` | XConns = {"x1", "x2"}, Hosts = {"S", "xh"} |
| `Move.cfg` | Req = {"r1", "r2"}, TSess = {"t1"}, Lease = TRUE, FailBOn = TRUE, Drain = TRUE |
| `MoveLive.cfg` | Req = {"r1", "r2"}, TSess = {"t1"}, Lease = TRUE, FailBOn = FALSE, Drain = FALSE |
| `NF1Anon.cfg` | Sess = {"s1"}, LegBudget = 2, AddrBudget = 2, MaxUnits = 4, Lifetime = 1, MaxRegs = 2 |
| `NF1AnonLarge.cfg` | Sess = {"s1", "s2"}, LegBudget = 2, AddrBudget = 3, MaxUnits = 3, Lifetime = 1, MaxRegs = 2 |
| `NF1AnonLive.cfg` | Sess = {"s1"}, LegBudget = 2, AddrBudget = 3, MaxUnits = 3, Lifetime = 1, MaxRegs = 2 |
| `NF1Cap.cfg` | Sess = {"s1"}, Caps = {0, 1}, MaxUnits = 2, MaxSets = 1, MaxDays = 1, MaxConns = 1 |
| `NF1CapLarge.cfg` | Sess = {"s1", "s2"}, Caps = {0, 1, 2}, MaxUnits = 2, MaxSets = 2, MaxDays = 1, MaxConns = 1 |
| `NF1CapLive.cfg` | Sess = {"s1"}, Caps = {0, 1}, MaxUnits = 2, MaxSets = 1, MaxDays = 1, MaxConns = 1 |
| `NF1Claim.cfg` | Holders = {"o1", "o2"}, Others = {"x"}, MaxClaims = 5 |
| `PairQr.cfg` | Comps = {"c", "cx"}, HonestComps = {"c"}, Keys = {ka, kx}, Persons = {"alice", "bob"}, Orgs = {"acme", "evil"}, HomeOrg = "acme", PhoneKeys = {ka}, PhonePerson = "alice", Sids = {s1, s2}, QrLife = 1, LogLife = 1, MaxTime = 2, RelayHonest = TRUE |
| `PairQrPhones.cfg` | Comps = {"c", "cx"}, HonestComps = {"c"}, Keys = {ka, kb, kx}, Persons = {"alice", "bob"}, Orgs = {"acme", "evil"}, HomeOrg = "acme", PhoneKeys = {ka, kb}, PhonePerson = "alice", Sids = {s1}, QrLife = 1, LogLife = 1, MaxTime = 2, RelayHonest = TRUE |
| `PairQrRelay.cfg` | Comps = {"c", "cx"}, HonestComps = {"c"}, Keys = {ka, kx}, Persons = {"alice", "bob"}, Orgs = {"acme", "evil"}, HomeOrg = "acme", PhoneKeys = {ka}, PhonePerson = "alice", Sids = {s1}, QrLife = 1, LogLife = 1, MaxTime = 2, RelayHonest = FALSE |
| `ParkedAddr.cfg` | Keys = {"k1", "k2", "k3"}, Sources = {"s1", "s2"}, Max = 2, SourceMax = 1, ShareMax = 1, Budget = 1, IdleMax = 1, NewMax = 2, MaxTime = 2 |
| `ParkedAddrHome.cfg` | Keys = {"k1", "k2", "k3", "k4"}, Sources = {"s1", "s2"}, Max = 3, SourceMax = 2, ShareMax = 1, Budget = 1, IdleMax = 1, NewMax = 2, MaxTime = 1 |
| `PlusLedger.cfg` | Batches = {b1, b2, b3}, Shares = {s1, s2}, Budget = 1, MaxMonth = 1, MaxGen = 2 |
| `PlusLend.cfg` | Mine = {p1, p2}, Units = 2, Turns = 3 |
| `PlusPass.cfg` | Relays = {r1, r2}, Passes = {p1}, Shares = {s1, s2}, Purchases = {b1}, CapFree = 0, CapPlus = 1, CapOne = 2, BudPlus = 1, BudOne = 1, Window = 0, MaxEpoch = 2, AcceptSets = {{"plus", "oneoff"}, {"plus"}}, MaxGen = 1 |
| `PlusPassCarry.cfg` | Relays = {r1}, Passes = {p1}, Shares = {s1}, Purchases = {b1}, CapFree = 0, CapPlus = 2, CapOne = 2, BudPlus = 1, BudOne = 0, Window = 0, MaxEpoch = 0, AcceptSets = {{"plus", "oneoff"}}, MaxGen = 3 |
| `PlusPassIssue.cfg` | Relays = {r1}, Passes = {p1, p2}, Shares = {s1}, Purchases = {b1}, CapFree = 0, CapPlus = 1, CapOne = 1, BudPlus = 1, BudOne = 1, Window = 0, MaxEpoch = 2, AcceptSets = {{"plus", "oneoff"}, {"plus"}}, MaxGen = 1 |
| `PlusPassLease.cfg` | Relays = {r1, r2}, Passes = {p1}, Shares = {s1}, Purchases = {b1}, CapFree = 0, CapPlus = 1, CapOne = 2, BudPlus = 1, BudOne = 1, Window = 0, MaxEpoch = 1, AcceptSets = {{"plus", "oneoff"}}, MaxGen = 2 |
| `Presence.cfg` | R = {"r1", "r2"}, W = {"r1"}, MaxSeq = 2, MaxUpd = 1, MaxResync = 1, MaxFail = 1, InFlight = TRUE, Crash = FALSE |
| `PresenceLarge.cfg` | R = {"r1", "r2"}, W = {"r1"}, MaxSeq = 2, MaxUpd = 1, MaxResync = 1, MaxFail = 1, InFlight = TRUE, Crash = TRUE |
| `PresenceLive.cfg` | R = {"r1", "r2"}, W = {"r1"}, MaxSeq = 2, MaxUpd = 1, MaxResync = 1, MaxFail = 1, InFlight = TRUE, Crash = TRUE |
| `QUICBudget.cfg` | Conns = {1, 2, 3}, Box = 36, TCPCost = 6, TBase = 2, TKeepFree = 4, Init = 13, Max = 15, KeepMax = 2, TKeepMax = 1, PoolMax = 1, PoolCost = 1 |
| `RelayBudget.cfg` | Budget = 2, Free = 1, SigBytes = 1, Chunk = 2, MaxBytes = 4, MaxOpens = 3, MaxLives = 2 |
| `RelayList.cfg` | MaxE = 2, MaxS = 2, MaxT = 3, ListTTL = 1, DelTTL = 2 |
| `RelayPlans.cfg` | MaxV = 3, MaxT = 3, TTL = 1 |
| `ReplacedDrain.cfg` | Wait = 2, Cap = 3, MaxAsk = 5 |
| `ShareAddr.cfg` | MaxUnits = 2, RelayDies = TRUE, Local = FALSE |
| `ShareAddrLive.cfg` | MaxUnits = 2, RelayDies = TRUE, Local = FALSE |
| `ShareAddrLocal.cfg` | MaxUnits = 2, RelayDies = TRUE, Local = TRUE |
| `ShareAddrLocalLive.cfg` | MaxUnits = 2, RelayDies = TRUE, Local = TRUE |
| `ShareDuplex.cfg` | D = 1, RU = 1, A = 3, Q = 1, N = 1, Ab = 3, Cap = 2, MaxBreaks = 1, Progressing = FALSE, Faults = {"kill"} |
| `ShareDuplexLive.cfg` | D = 2, RU = 2, A = 3, Q = 1, N = 1, Ab = 3, Cap = 3, MaxBreaks = 0, Progressing = TRUE, Faults = {} |
| `ShareDuplexStall.cfg` | D = 1, RU = 2, A = 3, Q = 1, N = 1, Ab = 3, Cap = 2, MaxBreaks = 0, Progressing = FALSE, Faults = {"stall"} |
| `ShareGone.cfg` | N = 2, A = 3, MaxDet = 2, MaxBreaks = 1, MaxLost = 1 |
| `SharePark.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 1, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = TRUE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkCap.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 0, Cap = 1, Others = TRUE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkCut.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 1, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkLarge.cfg` | N = 1, AB = 2, P = 3, D = 5, Units = 2, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 1, Cap = 1, Others = FALSE, QMax = 2, Dies = TRUE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkLive.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkOpen.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = TRUE, U = 3, H = 1, W = 2 |
| `ShareParkOpenCap.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S"}, MaxCuts = 1, Cap = 1, Others = TRUE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = TRUE, U = 3, H = 1, W = 2 |
| `ShareParkOpenCut.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = TRUE, Hostile = FALSE, Open = TRUE, U = 3, H = 1, W = 2 |
| `ShareParkOpenRelay.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 1, Parkers = {"S"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = TRUE, Open = TRUE, U = 3, H = 1, W = 2 |
| `ShareParkOpenTwice.cfg` | N = 1, AB = 2, P = 3, D = 4, Units = 0, MaxParks = 2, Parkers = {"S"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = TRUE, U = 3, H = 1, W = 2 |
| `ShareParkRelay.cfg` | N = 1, AB = 2, P = 3, D = 1, Units = 0, MaxParks = 1, Parkers = {"S", "R"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = TRUE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkRelayLive.cfg` | N = 1, AB = 2, P = 3, D = 1, Units = 0, MaxParks = 1, Parkers = {"S"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = TRUE, Open = FALSE, U = 0, H = 0, W = 0 |
| `ShareParkTwice.cfg` | N = 1, AB = 2, P = 3, D = 5, Units = 0, MaxParks = 2, Parkers = {"S", "R"}, MaxCuts = 0, Cap = 1, Others = FALSE, QMax = 2, Dies = FALSE, Hostile = FALSE, Open = FALSE, U = 0, H = 0, W = 0 |
| `SharePort.cfg` | N = 2, Pool = 1, Others = {o1}, MaxFlips = 1, MaxCuts = 2 |
| `SharePortTwo.cfg` | N = 1, Pool = 2, Others = {o1, o2}, MaxFlips = 1, MaxCuts = 1 |
| `Takeover.cfg` | Procs = {"p1", "p2", "p3"}, Cred <- TwoAndOther, Mach <- TwoAndOtherMach |
| `TakeoverLive.cfg` | Procs = {"p1", "p2", "p3"}, Cred <- TwoAndOther, Mach <- TwoAndOtherMach, OpenStream <- NoStream |
| `WireVersion.cfg` | MaxV = 3 |
| `WireVersionLive.cfg` | MaxV = 3 |
<!-- spec-bounds: end -->

## AgentLink.tla: one frame stream with credit

### What is modelled

Two sides, `r` (the relay) and `a` (the agent), joined by one frame
stream: an ordered queue of frames each way (`ch[p]`, what `p` sent and the
peer has not received). The queue stands for the sender's outbox
(`tcpAgentStream.SendCh`, `tcpTunnel.sendCh`), its one sender goroutine
(`sendLoop`, `runSender`), gRPC and the network: one FIFO per direction is
exact, since every frame of a stream goes through its one outbox.

Per side `p` and session `s` (sessions `Sess`, opened by the relay):

| variable | Go | meaning |
|---|---|---|
| `st[p][s]` | relay `tcpAgentStream.Sessions`, agent `tcpTunnel.sessions` | `none`, `open`, `gone` |
| `cr[p][s]` | `link.Credit.sessions[s]` (`grpcCredit`, `streamCredit`) | `on`, `n` (send credit), `held`, `cons` |
| `pend[p][s]` | a send between `Credit.Acquire` and `enqueue` (`sendData`) | credit taken, frame not yet queued |
| `q`, `rcv`, `wr` | `tcpSession.recvQ` / the agent's `bytequeue.Queue`; counts | bytes queued unread, received, written by the app |
| `wfin`, `rfin` | relay `selfHalf`/`peerHalf`, agent `peerHalf`; whole closes | this side's close (`half`, `whole`), the peer's |
| `finAt[p][s]` | the bytes written before this side's close | what the peer must have received at its EOF |
| `why[p][s]` | `tcpSession.endErr`, agent `lost` | the reader's end: `eof` (the peer's half close released to the app: relay `recvQ` closed, agent hold released), `lost` (`errTCPSessionLost`, an RST), `reset` (`errTCPSessionStalled`; relay side: `errTCPSessionAborted`, the agent's abort, finding 15), `here` (this side's own abort: the agent's flagged whole close, the relay's of a client's session) |
| `clean[p][s]` | both halves closed, queue drained; or an EOF released after this side's half close | the app's connection ended cleanly (FIN both ways) |
| `waits[p][s]` | relay `selfHalf` before `peerClosedWrite`/`recvAck` closed `recvQ` | the app half-closed before the peer's half close was released to it: the EOF it then gets is a clean end |
| `acked[p][s]` | relay `tcpSession.acked`, agent `halfEnd.acked` | the peer acknowledged this side's half close (`EndAck`, finding 2) |
| `apend[p][s]` | the `go enqueue` of the ack frame | an ack of the peer's half close decided, not yet queued |
| `closing[s]` | `inProcConn.Close` called (finding 3) | the relay's in-process conn is being closed |
| `ed[p][s]` | relay `tcpSession.done`/`endDoneSent`, agent `halfEnd.dlv`/`delivered` | `took`: `p`'s app took the peer's end; `dp`: `p`'s `done` frame decided, not queued; `done`: the peer's `done` came (`EndDone`) |
| `alive`, `down[p]` | the stream; `unregister`+`CloseAll`, `closeAll` | the stream broke; side `p` noticed |

### What is abstracted

- Bytes are counts; a data frame carries its offset (`off`, the bytes its
  sender wrote before it), so a receiver sees loss, duplication and
  reordering as an offset other than what it received. A close carries
  `at`, the bytes written before it.
- Small sizes (`MCAgentLink.tla`): both windows 2, at most 2 bytes per
  frame, 2 bytes each way per session, two sessions; the grant threshold is
  `max(1, W div 4)` (`Credit.Consumed`: a quarter window). Trace
  validation runs with the real sizes (8 MiB relay window, 16 MiB agent
  window, `dataplane.MaxChunk`).
- A read pops and grants in one step (`Credit.Consumed` then `grant`'s
  enqueue); link's model splits them, nothing here depends on it.
- One stream: auxiliary gRPC streams have their own credit and outbox and
  carry disjoint sessions, so they are copies of this one. Heartbeats,
  control frames other than window updates, the open's answer and the
  agent's refusals other than a close are not modelled.
- The apps: the relay's client connection (`handleLocalConn` writer,
  `pumpToAgent` reader, or an in-process `inProcConn`) and the agent's
  target (`pump`) write, half close, close whole (`sessionConn.Close`, an
  inProcConn's Close) or abort (a whole close with `TCPData.abort`: a
  read or write error, `sessionConn.Reset`, a refused open) and read at
  any time, or never (a stalled reader).
- A stream ends in two logged steps: `Break` (the stream fails: the frames
  on the way are lost) and `Down(p)` (side `p`'s receive loop ended:
  relay `unregister` -> `CloseAll`, agent `closeAll`).

### Actions and the Go they model

| action | Go |
|---|---|
| `Open(s)` | `handleLocalConn`: `attach` (`addSession`, `openCredit`), then the open frame |
| `Write(p, s, n)` | relay `pumpToAgent`/`inProcConn.Write` -> `send` -> `sendData`'s `Acquire`; agent `pump` -> `send` -> `sendData` |
| `SendData(p, s)` | `sendData`'s `enqueue` (into `SendCh`/`sendCh`; dropped once the stream ended: `<-a.Done`, `sendDone`) |
| `CloseWrite(p, s)` | relay `closeWrite` (client EOF), agent `pump`'s half close (target EOF) |
| `StartClose(s)` | `inProcConn.Close` begins: it marks the session closed, then takes `wmu` for its close frame (finding 3) |
| `Abort(p, s)`, `AbortT(p, s, t)` | a whole close of type `t` (`WholeTs`): relay `handleLocalConn`/`pumpToAgent` error -> abort frame, `markClosed`, an inProcConn's Close -> close frame; agent `sessionConn.Close` -> close frame (`t` "whole"), `pump`'s read error, `sessionConn.Reset`, a refused open -> abort frame (`t` "abort", `ed.ab`) (the session ends at `Finish`) |
| `Read(p, s, k)` | a pop of the session queue (`PopBatch`) -> `Credit.Consumed` -> window frame |
| `SendWin(p, s)` | the window frame `link.NewCredit`'s grant callback queues (`dataplane.WindowFrame`) |
| `Recv(p)`, `RecvData`, `RecvWin`, `RecvClose`, `Release` | relay `recvLoop` (`grpcCreditFrame`, then `Dispatch`); agent `serveTCPStream`'s receive loop: a data frame into the session queue (`PushWithin`), a window frame to `Credit.Grant` (`ParseWindowFrame`), a close frame (`closeFrame`), the half close released to the reader at once or at the ack (`recvAck`) |
| `SendAck(p, s)` | the ack frame (`dataplane.EndAckFrame`) queued by its own goroutine: the receive loop never waits for its outbox |
| `TakeEnd(p, s)` | the peer's end reached the app: relay `inProcConn.AckEnd` (Join passed the agent's end on: its client's `CloseWriteSync` returned, or onto a conn that acknowledges nothing), `handleLocalConn` once the visitor's kernel acknowledged the FIN (`VisitorKernel` "acked"); agent `pump`'s writer after the target's `CloseWrite` (`EndDone`) |
| `PassEnd(s)` | relay `handleLocalConn`'s `CloseWrite` of the visitor's conn (Join's: `finAckedConn.CloseWriteSync`): the visitor's kernel is sent the FIN after the bytes written |
| `VisitorKernel(s)` | `waitFinAcked`: Linux `TCP_INFO` `tcpi_bytes_acked` past the bytes written ("acked"), macOS `TCP_CONNECTION_INFO` `FIN_WAIT_2`/`TIME_WAIT` ("acked"), `CLOSED` after an RST or nothing acknowledged for `endDoneIdle` ("rst": `link.ErrReset`, `link.ErrEndAckIdle`), macOS `CLOSED` from `LAST_ACK`, another OS, a conn not TCP ("unknown": `errEndUnknown`) |
| `VisitorAbort(s)` | the end not known delivered: `handleLocalConn` resets the visitor (its queued tail and FIN never go), then sends `TCPData.abort` (also after the session ended here); Join's `finAckedConn.CloseWriteSync` resets the visitor and Join aborts the agent's link session. One step: Go's `Close` wakes the conn's readers before `close(2)` resets it, so the pump's abort waits on `wmu` (`abortAfter`) and Join's read error on `finAckedConn.cut` until the reset is done (`TestTCPTunnelVisitorAbortAfterReset`, `TestJoinVisitorReadErrorAfterReset`) |
| `SendDone(p, s)` | the delivery report (`dataplane.EndDoneFrame`) queued by its own goroutine; the peer's receive loop takes it (`recvDone`, `endDelivered`): the closer's wait (relay `inProcConn.CloseWriteSync`, agent `QueueConn.Close` through `reportDelivered`) returns nil |
| `Finish(p, s)` | relay `removeSession` (`handleLocalConn` returned: both halves closed, the peer's whole close, or its own); agent `closeSession` (`pump` after `<-written`, `closeFrame`) |
| `AwaitAck(s)`, `GiveUp(s)`, `GiveUpNow`, `AckStays` | relay `startAckWait`/`awaitAck` (a visitor's session once both halves closed and the agent has not acked the client's; an inProcConn's once its app closed it: `forgetOnceAcked`, which then sends the relay's whole close, `Abort`, when the app went without taking the agent's end: no `SendDone` comes, and the agent's `Close` would wait for it, `TestInProcClosedClientEndsTheAgentsClose`): counted, or past the stream's `ackWaitCap` given up at once; `endAckIdle` without a window update: `giveUp`, the relay's own whole close (a visitor's reset, then `TCPData.abort`; an inProcConn's close), then `Finish`; every other step keeps the count (`AckStays`) |
| `Stall(p)` | without credit only: `deliver`/`PushWithin` time out, `resetSession` |
| `Break` | the gRPC stream fails (network, relay restart, `as.silent`, revocation) |
| `Down(p)` | relay `unregister` (`CloseAll`, `Credit.Close`); agent `closeAll` |

### Invariants

1. `CreditBounds`, `Conservation`: a sender never takes more than the
   peer's window: while both sides know a session, `n + pend + data in
   flight + held at the peer + window updates in flight = W` of the peer;
   `0 <= n <= W`. A receiver never sees data past its window or a window
   update past its own (`ErrCredit`, which ends the stream with every
   session on it, never happens: `NoProtocolError`).
2. `NoHOL`: no session's stalled reader blocks the stream's receive loop:
   with credit, the frame at the head of a stream always fits its
   session's queue (`deliver` and the agent's `Push` never wait).
   `BufferBound`: a queue holds at most its window.
3. `NoProtocolError` also records: data of a session after the peer's half
   close (dropped by a closed queue: `afterfin`); data out of order, lost
   or duplicated (`order`).
4. `TypedEnd`: a reader that ends with EOF received every byte the peer
   wrote before its close; every other end is typed (`lost`, `reset`).
5. `DownEndsAll`: once a side noticed the stream ended, no session is open
   there.
6. `NoSilentLoss`: a session that ended cleanly at a side (`clean`: its
   end, or an EOF released after its own half close: a TCP client sees
   FIN both ways) had every byte
   that side wrote, and its close, received by the peer once the stream is
   gone. It holds with `EndAck = TRUE` (finding 2: a half close is
   acknowledged by an `ack` frame, and both halves end a session cleanly
   only once its own was acknowledged); a stream without it (an older
   agent or relay) is `EndAck = FALSE`, where it fails
   (`race:clean-tail-lost`).
7. `AbortTyped`: the agent's abort (a whole close with TCPData.abort)
   reaches the relay's reader as a reset, never an EOF; the relay's abort
   of a client's session (`RelayAbort`: TCPData.abort) reaches the agent's
   target as one (finding 15). `CleanEnd`: a whole close without the flag
   reaches the reader as an EOF, never a reset, with or without a half
   close before it; with `TypedEnd` (an EOF only after every byte the
   peer wrote before its close) every byte sent before a clean close is
   delivered before its end (finding 53).
8. `DoneTruth` (`EndDone`, `AgentLinkDone.cfg`): a side learns its half
   close delivered (`done`) only once the peer's app took every byte it
   wrote and the end. The ack stays a receipt: holds and a session's
   clean end wait for it, never for `done`. A
   visitor's (a relay session not `InProc`: a plain TCP conn) took it
   only once its kernel acknowledged the FIN (`PassEnd`,
   `VisitorKernel` "acked"); an end its kernel cannot tell delivered
   ("rst", "unknown") gets no report: the relay aborts the session toward
   the agent (`VisitorAbort`). The kernel's ACK of a FIN
   covers every byte before it (RFC 9293 section 3.4: the FIN occupies
   one sequence number after the data, the ACK is cumulative); an RST
   acknowledges nothing (section 3.5.2).
9. `OneEnd`: a side sends a session's whole close (an abort) at most
   once (finding 51; `WitnessOneEnd`: one is sent).

Witnesses (`make spec-mutants`, each must be violated, so the invariants
above guard reachable states): `WitnessAbort` (an agent abort reaches the
relay), `WitnessCleanEnd` (an agent's clean whole close reaches the
relay), `WitnessRelayAbort` (a relay abort reaches the agent,
`AgentLinkAbort.cfg`), `WitnessHeldEof` (an app that half-closed first
gets a released EOF), `WitnessDone` (a side learns its end delivered,
`AgentLinkDone.cfg`), `WitnessVisitorAbort` (an end the visitor's kernel
could not tell delivered aborts the session, `AgentLinkDone.cfg`).

### Liveness (weak fairness on every step that is not an app's)

- `EndsAfterBreak`: after the stream broke, every session ends at both
  sides (`AgentLinkBreak.cfg`).
- `WriteReturns`: an in-process conn's Write returns once its Close was
  called, though the agent reads nothing more and its stream stays up:
  the relay's outbox (`SendCh`) is full, `OutCap` frames
  (`AgentLinkWrite.cfg`, in `make spec`: only the relay side is fair).
- `DoneComes`: the fair session's end is reported delivered at both sides
  unless the stream failed or a side closed it whole; with `Isolation` on
  `AgentLinkDoneLive.cfg` (in `make spec`: 13k states).
- `Isolation`: a session whose apps write, close and read (fairly)
  completes at both sides although the other session's readers never read
  (`AgentLinkLive.cfg`; with credit no stall reset is needed, `NoHOL`).

Every step makes progress (bytes and frames are bounded and nothing is
undone), so a behaviour ends; weak fairness on the union of the protocol
steps (`Protocol`) is then as strong as on each, and much cheaper to check.
The apps of session `Fair` write, half-close and read fairly (`FairApps`);
the other sessions' apps may stop. `Aborts = FALSE` leaves out the
whole close in a config whose property needs the apps to finish.

### Mutants (`make spec-mutants`)

- `fin-overtakes`: a close goes ahead of the data queued before it
  (`TypedEnd`).
- `grant-early`: a window update counts bytes not yet read
  (`Conservation`).
- `no-credit`: an older agent's stream: the receive loop waits for a full
  queue (`NoHOL`).
- `lose-as-eof`: `CloseAll` ends a session the agent had not closed as a
  clean EOF (`TypedEnd`).
- `lose-unacked-clean`: `CloseAll` ends a session whose halves are both
  closed but whose own was not acked as a clean end (`lose` without the
  ack check; `NoSilentLoss`).
- `inproc-closewrite`: an inProcConn's Write queues its chunk after a
  CloseWrite on another goroutine (`NoProtocolError`: `afterfin`; finding
  1, fixed).
- `inproc-enqueue-blocks`: an inProcConn's Write waits for outbox room
  holding `wmu`, and Close waits for `wmu` (`WriteReturns`; finding 3,
  fixed).
- `no-hold`: the peer's half close is released to an app whose own half
  close is not acked yet (`NoSilentLoss`; finding 2's hold, review AL-2).
- `abort-as-eof`: the agent's abort reaches the relay's reader as an EOF
  (`AbortTyped`; finding 15).
- `unflagged-close-resets`: the agent's whole close without the abort
  flag before its half close reaches the relay's reader as a reset
  (`CleanEnd`, and link's interface alone; finding 53).
- `relay-abort-as-eof`: the relay's abort of a client's session reaches
  the agent's target as a FIN (`AbortTyped` on `AgentLinkAbort.cfg`, and
  link's interface alone; finding 15).
- `abort-unended`: a side's own abort leaves its reader without an end,
  so it may later read the peer's FIN or the stream's loss (link's
  interface alone on `AgentLinkIface.cfg`: an own Reset or Abort reads
  `here`).
- `done-on-receipt`: the delivery report sent at the half close's
  receipt (`DoneTruth` on `AgentLinkDone.cfg`: the
  relay's ack was the only signal and the SDK's Close returned at once).
- `hold-on-done`: holds and the clean end wait for the peer's `done`, not
  the ack: crossing half closes each hold the EOF the other's report
  waits for (`Isolation`, `DoneComes` on `AgentLinkDoneLive.cfg`; finding
  8's cycle).
- `report-on-write`: a visitor's end reported delivered once passed to
  the relay's kernel (`DoneTruth` on `AgentLinkDone.cfg`,
  `handleLocalConn` reported right after the
  visitor's `CloseWrite`).
- `silent-unknown`: an end not known delivered gets neither a report nor
  an abort: the agent's Close waits for a report that never comes
  (`DoneComes` on `AgentLinkDoneLive.cfg`).
- `double-abort`: the relay sends a session's abort twice (`OneEnd` on
  `AgentLinkAbort.cfg`; finding 51: `handleLocalConn`'s `VisitorAbort`
  and the pump's failed read of the visitor it reset).
- `close-before-ack`: an inProcConn closed after both half closes is
  forgotten before its own was acked (`NoSilentLoss`; finding 51).
- `ack-forever`: a session whose agent never acks its end (`Silent`)
  waits for the ack as long as the stream lives (`Isolation` on
  `AgentLinkAckLive.cfg`: before, `forgetOnceAcked` and
  `handleLocalConn` held the session and their goroutines).
- `no-ack-cap`: no cap on a stream's sessions waiting for the ack
  (`AckCapBound` on `AgentLinkAckCap.cfg`).
- `forget-at-deadline`: the give-up forgets the session as if acked, a
  clean end though its tail may be lost (`NoSilentLoss` on
  `AgentLinkAbort.cfg`).
- `no-credit` runs with 3 bytes (one past the window).
- a stream without the end acknowledgement (finding 2: an older agent or
  relay): `race:clean-tail-lost` (`EndAck = FALSE`, `NoSilentLoss`).

### Code map (drift check)

| what the spec models | file |
|---|---|
| a visitor's end (`PassEnd`, `VisitorKernel`, `VisitorAbort`) | `core/session/visitor_end.go`, `core/session/visitor_end_linux.go`, `core/session/visitor_end_darwin.go`, `core/session/visitor_end_other.go` |

## The link session interface (LinkSession.tla)

`LinkSession.tla` is github.com/nfltr/link's `spec/LinkSession.tla`, the
guarantees a layer above may assume of a link session (link
`spec/README.md` "The session interface"; link's `Link.tla` refines it).
`scripts/spec.sh` reads it from the required link module (`go list -m`,
TLC's `TLA-Library`), so a link spec change cannot strand relay-core
(link v0.12.2 or later; relay-core keeps no copy). relay-core uses link's
sessions in three places and models them only by these guarantees:

| where | which guarantees | spec |
|---|---|---|
| sessions on the agent link (`agentLink.open`, `ServeLinkTCP`, `peerlink.Join`) | a connection's end ends its sessions `lost` (`GConn`: Handoff's `cut`); an open either opens or is refused before any byte (`GSessions`); a dead link connection is detected within Interval + Timeout + 2 x Late, a live one never (link `Liveness.tla`: Handoff's `Silent`) | `Handoff.tla` (`LinkDrop`, `Silent`) |
| AgentLink's frame streams | none: a frame stream is gRPC, not a link session; it uses link's `Credit` (modelled in `AgentLink.tla`'s `cr`, `Thr`: the same algorithm as link's `Link.tla`) | `AgentLink.tla` refines the interface (below) |

`AgentLink.tla` does not run on link sessions: it builds sessions of its
own on a gRPC frame stream. `MCAgentLink.tla` maps it onto
`LinkSession` and `AgentLinkIface.cfg` checks `Refines` (`make spec`, one
byte each way: on `AgentLink.cfg` it tripled CI's run; `AgentLink.cfg` and
`AgentLinkLarge.cfg` check it in `make spec-nightly`), so a
session placed on the frame streams gives what one placed on the agent
link gives, and a layer above (`Handoff.tla`) can treat the two alike.
The mapping: `w` the bytes written before this side's close (`finAt`
once it closed: a send that held credit before a whole close queues its
frame after it, and the peer, which takes the close first, drops it),
`d` the bytes received (`rcv`), `c` those read (`rcv - q`), `rend` the
reader's end (`why`: `here` after this side's own abort, as link's own
Reset or Abort reads), `shut` this side's whole close
(`close` or `reset` as `wend`); the relay's whole
close is a Close for an inProcConn (the agent's target reads EOF) and an
abort for a client's session (`RelayAbort`: the target is reset, finding
15), and the agent's a Close, or an abort when flagged (`ed.ab`: the
relay's reader reads a reset); a
stream has no
GOAWAY (`ga` FALSE: its end is `Break`). `make spec-mutants` checks that
`fin-overtakes`, `grant-early`, `lose-as-eof`, `abort-as-eof`,
`unflagged-close-resets`, `relay-abort-as-eof`, `inproc-closewrite` and
`abort-unended` each fail the interface alone (`interface:<mutant>`,
every AgentLink invariant left out).

Frame streams give one guarantee link's interface does not: a session
that ended cleanly at a side had its tail and FIN received by the peer
(`NoSilentLoss`, the end acknowledgement of finding 2). Sessions on the
agent link get it from link's `peerlink.Join` (finding 23, fixed in link).

## Handoff.tla: agent link or frame streams

### What is modelled

The relay's primary streams of one agent `1..MaxGen` (a reconnect is the
next one) with their bind tokens; the agent link's connections bound with a
token (`agentLink.Conns`, one per token suffices); the agent's lazy link
(`lazyLink`: none, dialling, up, parked between primaries: `linkPark`) and
its adoption of a link the relay resumed; the agent's TCP path (the frame
streams and link/TCP ride it, link/QUIC rides UDP); client sessions `Sess`
placed by `handleLocalConn`/`agentLink.open` on the link or on a primary's
frame streams, and their ends; what the relay counts as the agent carrying
sessions (`carriesSessions`, which a rebalance asks before moving it).

| action | Go |
|---|---|
| `Register(g)` | `RegisterStream`: `resumeToken` (a parked link's token), `bound`, the header (`TCPBindHeader`), `dialNow` |
| `Adopt`, `AdoptRefused` | relay `client/agent` `tcp.go` after `stream.Header()`: `lazyLink.adopt`; refused while dialling, or the park's TTL first: `drainNow` |
| `Dial`, `Bind` | the agent's `lazyLink.open`/`run` on `AgentLinkDial`; `agentLink.verify`+`bind` |
| `AgentEnd(g)`, `Park` | the agent's primary's context ends: `lazyLink.end` takes the up link off it, then parks it (`linkPark.park`); `runTCPTunnel` returns, and the agent's next primary connects (`Register`), only after both (the bug before: `end` ran in `context.AfterFunc`'s goroutine, finding 43) |
| `PrimEnd(g)` | `unregister` -> `primaryEnded` under `d.Mu` (an unresumed primary's live connections kept in their resume grace, `agentLink.grace`, G7), `CloseAll` |
| `GraceEnd(t)` | `agentLinkResumeGrace` passed with no primary resuming the token: `agentLink.graceEnd` closes its connections; a resume (`resumeToken`) or the connections' end (`unbind`) ends the grace first (`endGraceLocked`) |
| `NetChange`, `DeadSilent(t)` | the agent's host loses the address its TCP connections to the relay left from: relay client `watchNet` closes them (`CloseRelayConnsNotOn`), no close reaches the relay (`dead`); later the dead connection's liveness (`agentLinkObserver.ConnDown` -> `silent`, which ends whichever primary the token is bound to then). `Register`'s drop: `resumeToken` -> `retireGoneLocked` on `x-nfltr-agent-link-gone` |
| `LinkDrop(t)`, `DropAs`, `DropAll` | a link connection closes (park TTL, agent stop, network); the agent's up link redials it (its peerlink Node, `linkBackoff`: finding 30) |
| `Silent(t, tr)` | a link connection dead past its liveness: link/TCP `agentLinkObserver.ConnDown` -> `agentLink.silent` (ends the primary bound to the token); QUIC's idle timeout (`quicPeer`): `unbind` only |
| `PathDown` | the agent's TCP path dies (the frame streams' heartbeats, `WatchAgentSession`, take over once no link vouches) |
| `Arrive(s)`, `Place(s)`, `Wake(s)`, `OnLinkOr`, `Attach` | `handleLocalConn` -> `agentLink.open` (link, or wait `agentLinkDialWait` for a requested dial; `node.Open` failing falls back: `OnLinkOr`), else `attach` (`addSession`; an ending primary's: the newest one's, or refused) |
| `End(s)` | a session's apps end it |

### Invariants and properties (`Handoff.cfg`, `HandoffNat.cfg`, `make spec`, 89k and 49k states)

- `PlacedOnLive`: a session is placed on frame streams only of a primary
  not ended (`attach`'s `addSession` refuses an ending stream:
  `TestOpenWokenByItsStreamsEndIsRefused`), and on the link only through a
  connection bound with the token of an up primary; also after a failed
  link open (finding 19).
- `NoOrphanLink`: a relay link connection exists only for a token an up
  primary holds, or one in its resume grace (G7, finding 5).
- `ResumeNotCut`: a primary's end cuts no session of a live link; the
  link waits in its grace for the agent's next primary (finding 5).
  Not covered: a session on a connection of its own (`openFresh`: a
  re-attach's, or, on a TCP link, that of an nf1 session beside another).
  The relay keeps that connection in the grace too, but the agent drains
  it at once when its primary ends (relay `client/agent` `openFresh`), so
  the session is cut where one on the link's shared connection goes on;
  its client opens a new one. The model has no such connection.
- `CarriesExact`: the relay counts the agent as carrying sessions exactly
  when one is open (finding 18): every primary here, its frame streams'
  sessions and the link sessions of the token it holds, whichever primary
  they opened through.
- `SilenceOnDeadPath`: a link's silence ends a primary only when the
  agent's TCP path is dead (finding 17).
- `ParkOffered`: the agent asks every primary after the one whose end
  parked its link to resume it (finding 43).
- `LinkOpensAnswered`: an open the relay placed on the link is answered
  by the agent, also on a link in the agent's park between two primaries;
  only an open with no stream for it is refused (finding 42).
- `DeadRetired` (`HandoffNat.cfg`): after the agent's
  host lost the address its TCP connections left from (`NetChange`: the
  agent closed them, no close reached the relay, `dead`), no primary of
  the new path holds a token whose dead connections the relay still
  holds: the resume that names them (`x-nfltr-agent-link-gone`) closes
  them, so a session on one ends at once, not at the link's liveness
  bound (15 s), and that bound never ends the new primary
  (`SilenceOnDeadPath`, which now allows a silence on a primary whose
  path died, `pdead`).
- `ResumeKeepsLive`: that resume cuts no session on a live connection:
  one the link redialled from the new address goes on.

A session's end is one of `done` (its apps), `lost` (its primary ended
under it), `cut` (its link connection closed) or `refused` (no stream);
how its bytes end is AgentLink's and link's.

Liveness (`HandoffLive.cfg`): `Placed`: an arriving session is placed or
refused (the dial wait is bounded); `SilentEnds`: a primary whose link
went silent ends (finding 16).

Mutants (`make spec-mutants`): `attach-ended` (`PlacedOnLive`),
`keep-conns` (`NoOrphanLink`), `wait-forever` (`Placed`),
`count-per-primary`, `carries-newest` (`CarriesExact`, finding 18: the
code before), `quic-silent-ends` (`SilenceOnDeadPath`, finding 17: the
code before), `park-primary-ctx` (`LinkOpensAnswered`, finding 42: the
agent's code before), `end-async` (`ParkOffered`, finding 43: the
agent's code before), `keep-dead` (`DeadRetired`, and without it
`SilenceOnDeadPath`: the earlier code), `drop-all`
(`ResumeKeepsLive`), both on `HandoffNat.cfg`. Witnesses: `WitnessDeadOpen`
(`DeadRetired`: a session opens on a dead connection),
`WitnessDropKeptLive` (`ResumeKeepsLive`: a resume drops dead connections
beside a live session); and, each violated: `WitnessLinkOpen`,
`WitnessFallback` (`PlacedOnLive`), `WitnessResumed` (`NoOrphanLink`),
`WitnessCarryOld` (`CarriesExact`: a link session outlives the primary it
opened through), `WitnessSilent` (`SilenceOnDeadPath`), `WitnessParkedOpen`
(`LinkOpensAnswered`: a session opens on a parked link),
`WitnessEndUnparked` (`ParkOffered`: the agent saw its primary end and
has not parked the link yet). `COVERAGE=1`
takes every action.

Trace validation (`make spec-traces`, `TraceHandoff.tla`): see "Trace
validation" below.

One agent: `resumeToken` refusing another agent's token is not in the
model (tokens are secrets; defence in depth); its guard is
`TestResumeTokenRefusesAnotherAgent`.

### Environment assumptions

| assumption | source |
|---|---|
| A bind token is a 128-bit secret only its primary's agent holds | `newBindToken` (crypto/rand); the header goes only to that stream |
| One agent process per agent id; a second is a takeover | `ConnectAgentTunnel` (the relay server's `spec/Replicas.tla`) |
| link/TCP and the frame streams share the agent's TCP path; link/QUIC rides UDP, a path that fails apart (UDP blocked, shorter NAT UDP timeouts) | RFC 9000 §10.1 (QUIC idle timeout), RFC 4787 REQ-5 (UDP mapping timeout) |
| A dead peer is detected by link's ping liveness on link/TCP, QUIC's idle timeout on QUIC, heartbeats on the frame streams | link `Liveness`; quic-go `MaxIdleTimeout`; `HeartbeatRecvThreshold` |
| `node.Open` can fail (GOAWAY drain, close, `agentLinkDialWait`); the caller then attaches | peerlink `Node.Open`; `agentLink.open` |
| A TCP connection whose local address the host lost carries nothing more and no FIN or RST reaches the peer; only the peer's liveness (or keepalive) ends it | measured: nfltr `make test-network-faults` nat-rebind, every long-lived agent back only at the link's 15 s liveness bound; Linux keeps the socket, its writes queue |
| A connection the agent dials after closing its old ones binds at the relay later than the close plus the gone header's one-way delay (the time cut-off `resumeToken` takes from `x-nfltr-agent-link-gone`) | a TCP dial and the link's handshake take at least one round trip (RFC 9293 §3.5) |
| An agent whose primary ended registers its next one on a working connection (`Register` is not forced: the model refuses opens offline meanwhile, as designed) | relay `client/agent` `runWithReconnect` (each cycle's TCP tunnel on that cycle's connection: `TestAgentTCPTunnelFollowsReconnect`, finding 42) |

### Code map (drift check)

A check reads each code map's last column: a file
of this repository (a path with `/`); another repository's is named
`repo:path` and not checked.

| what the spec models | file |
|---|---|
| `resumeToken` (`retireGoneLocked`, `goneFor`: Register's drop), `verify`, `bind`, `unbind`, `silent`, `quicPeer`, `agentLinkObserver`, `open` (the link-session count), `primaryEnded`, `graceEnd`, `carriesGraced`, `dialNow` | `core/session/agent_link.go` |
| `RegisterStream`, `unregister`, `leaveRotationLocked`, `carriesSessions`, `carries`, `yield`, `sendLoop`'s silent and supersede cases | `core/session/dispatcher_tcp_streams.go` |
| `handleLocalConn`, `onwardLocal`, `attach` | `core/session/dispatcher_tcp.go` |
| the Handoff trace recorder (`TraceHandoff.tla`) | `core/session/trace_handoff_on.go`, `trace_off.go` |
| the agent's Handoff trace recorder (`TraceHandoffAgent.tla`) | `relay:client/agent/trace_handoff_on.go`, `trace_handoff_off.go` |
| `moveAgent`'s `carriesSessions` check | `core/session/agent_rebalance.go` |
| `lazyLink` (`open`, `end`, `adopt`, `drainNow`), `linkPark`, the resume header | `relay:client/agent/agent_link.go`, `tcp.go` |

### QAD on the agent link's UDP port

`quicPeer` answers a connection that negotiates ALPN `nfltr-qad/1`
(`core/session/qad.go`) with the address its packets came from, on one
unidirectional stream, and closes it; it binds nothing, so the agent
link's model above is unchanged (no token, no `bind`, no session). It has
no state of its own to model: one request, one answer, the connection's
end. What the answer may do is in the direct-path design (:
it is the relay's word, an
endpoint uses it only as a candidate, and link's `spec/DirectPath.tla`
(`Offer` with another holder, `OnlyPeer`, mutant `no-bind`) and relay's
`spec/proverif/e2ee_tcp.pv` (queries 21-24) show a forged or withheld
answer costs the direct path only, never a byte or the peer. Candidate
exchange is end to end, inside the session (the design's "Layers"), so
relay-core holds no candidate state either.

## Move.tla: moving an agent's HTTP session to another replica

`Move.tla` models one make-before-break move (`pb.Move`) of an agent's
ConnectHTTP session off replica A (a drain or a rebalance) to replica B,
with the requests visitors send meanwhile, through A's own ingress or a
peer replica's (over the replica link), the drain's bound, and the
agent's TCP primary on A beside the HTTP session. Sources: `agent_move.go`,
`agent_rebalance.go`, `dispatcher_session_watch.go`
(`WatchAgentSession`), `dispatcher_subscribe.go`
(`relayRequestsToAgent`), `dispatcher_tcp_streams.go` (`sendLoop`'s
supersede, `streamFor`), `frontend/http` (`dispatch.go` `dispatcherURL`,
`frontend.go` `peer`, `proxy.go`), and the agent's half in
github.com/nfltr/nfltr/relay `client/agent` (`move.go`, `connect.go`, `run.go`
`closeWhenAnswered`). The streams are FIFO queues.

| action | Go |
|---|---|
| `Pick` | `dispatcherURL`: A while `RouteHere` gives a route lease, else the record |
| `PickRemote`, `ArriveA` | a peer's `dispatcherURL` reading the record (A); the forward arriving at A: `ingress.peer` takes `RouteHere` too; refused while the record names B's session, it goes on to B once (`peerHopHeader`, finding 46); else 503 `Retry-After`, the request reached no agent (the visitor's retry is `new` again) |
| `Publish` | `Proxy.publishRequest` of a transaction's first message (on the consumer's channel, or `ErrNoConsumer`), then the lease's release |
| `Unlease` | the lease ends with no message published: the visitor went away first, or the request went over the agent link (`dispatch.go`); it reached no agent here (`gone`) |
| `Forward` | `relayRequestsToAgent`: the channel's next message onto the stream |
| `Ask` | `startMove`: `MOVE_RECONNECT`; the record still renewed until a renewal finds B's (superseded: renewals stop) |
| `GiveUp` | a rebalance's `moveBound` (`giveUp`), also after `MOVE_CONNECTED` while the record check has not seen B's record; none in a drain |
| `StopRouting` | `recordMoved`, `stopRouting` |
| `Refresh` | the renewal after `GiveUp` finding B's record (`directory.ErrSuperseded`): `resumeMove` |
| `Done` | `routeLeases` idle, then `relayRequestsToAgent`'s `moveDone`: the channel drained, `MOVE_DONE` |
| `StartDrain`, `DrainBound` | `stopping`; `stopNow` (`moveBound` from `MOVE_RECONNECT`, disarmed once A stopped routing): the agent let go (`errServerRestarting`) |
| `RecvA`, `EndA` | `receiveFromHTTPAgent`; the agent's EOF ends the session (`failInflight`, `failQueued`) |
| `ServeB`, `FailB` | B serving a request that reached it (its own session, not modelled); B's new session ending after it took the record (MV-5) |
| `PickB`, `ArriveB`, `RegisterB` | B's own `dispatcherURL` (B when B routes, else the record: A, or B itself); a request for B at B (B's own pick, or a peer's forward at `ingress.peer`): `RouteArriving` waits while the record names B's session that has not registered; B's session registering (`d.Agents.Store` after `claimAgentRecord`, `dispatcher_subscribe.go`) (finding 45) |
| `TCPSupersede`, `PlaceTCP` | `sendLoop`'s superseded renewal of the agent's TCP primary (`yield` when `movingAway`); `streamFor` placing a TCP session |
| `RecvAgent`, `ConnectB`, `DialFails`, `Answer`, `CloseOld` | `processStream`, `moveConnect`, a handler's answer, `closeWhenAnswered` |
| `Lose`, `RenewA`, `Expire` | the store restarting empty; `WatchAgentSession`'s `refresh` (`renewAgentInventory`, unthrottled every half TTL) and `reannounce` (`rewriteRecord`) while A routes, a move asked included (finding 49); the record's TTL |

Invariants (`Move.cfg`, `make spec`, 110k states): `NoLoss` (no request
fails, unless a drain let the agent go before its new connection took the
record: `lg`, the documented bounded loss), `RunOnce` (no request runs on
the agent without its answer reaching the visitor; the same bound),
`OneOwner` (once A stopped routing the record names B),
`NoTCPAfterMove` (no TCP session is placed on A's TCP primary once it
found the agent's record moved), `OwnerServes` (the replica the record
names never refuses a request while that session lives: between B's claim
and its registration a request at B waits for the registration; finding
45), `MovedForwards` (a peer's forward that reaches A after A stopped
routing goes on to B while the record names B's session, never refused;
finding 46), `RecordLives` (while A routes the agent its record never
expires, a move's included: finding 49). Liveness (`MoveLive.cfg`, no drain, weak
fairness on every step but a peer's pick, strong on `ConnectB`,
`StopRouting` and `Refresh`): every request answered, A's old session
ends once the agent connected B, and the agent moves (`Moves`: B's
session takes the record) however many of its moves had every try land
on A (`DialFails`), since a rebalance asks again once the agent's stay
ended and the agent dials again (finding 52; mutants `live:ask-once`,
`live:agent-ignores-reask`, `live:move-dials-old-connection`, witness
`WitnessReask`). `COVERAGE=1` takes every action.

The design (`Lease = TRUE`): the ingress takes a route lease on the
stream when it picks A, atomically with A still routing, and so does a
request a peer forwarded when it arrives at A; the lease ends once the
transaction's first message is on the consumer's channel (or failed);
`MOVE_DONE` is sent by `relayRequestsToAgent` itself, once A stopped
routing, no lease is held and the channel is drained, so every
transaction the old stream carries precedes it (a later message is a
continuation: a body chunk, an ack, a cancel). A renewal superseded by
B's record after a rebalance gave up goes on with the move instead of
ending the session. A drain's bound covers only the move's first half
(until A stops routing); the settle and the agent's close run under the
relay's shutdown. A TCP primary whose renewal finds the agent moved leaves
the rotation (its open sessions run on).

Mutants (`make spec-mutants`): `race:settle-timer` (`Lease = FALSE`,
finding 6), `race:supersede-ends` (finding 7), `done-ignores-leases`,
`done-overtakes` (`MOVE_DONE` sent past the channel), `close-early` (the
agent closes the old stream with requests unanswered), `peer-no-lease`
(finding 20), `drain-bound-after-stop` (finding 21),
`tcp-stays-in-rotation` (finding 22), `no-arrival-wait` (finding 45: the
code before `RouteArriving`), `move-stops-renewal` and
`reannounce-no-refresh` (finding 49). Witnesses, each violated:
`WitnessHeld` (requests held as A stops routing), `WitnessLetGo` (the
bounded loss is reachable), `WitnessRemote` (a peer's forward in flight
after A stopped routing), `WitnessOwner`, `WitnessTCP` (a TCP session on
A after the record moved: the window before the renewal finds it, which
the agent's `waitIdle` bounds), `WitnessBGone` (A stopped routing while
the record names B's session that ended: MV-5), `WitnessArriving` (a
request at B while the record names B and B does not route yet: finding 45),
`WitnessReannounced` (a move asked while the record is a re-announce's
write: finding 49).

`FailB` (MV-5; `FailBOn`, off in `MoveLive.cfg`, whose
`AllAnswered` it would break by design): B's new session ends after it
took the record. A's renewal finds B's record (superseded: A stops
renewing) and A refuses the agent, so the
record names an ended session until its TTL; a request picked meanwhile
is answered 503 Retry-After before any agent ran it (it stays `new`), and
`NoLoss`, `RunOnce` and `OneOwner` (the record never names A again) hold
with it. The agent's next connection is a new session, outside the model.

### Environment assumptions

| assumption | source |
|---|---|
| The in-memory broker's send returns once the message is on the consumer's channel | `broker/broker.go` contract |
| The directory fences records by Seq; the newest session wins; a read may be stale by one write | The relay server's `spec/Replicas.tla` |
| A peer replica routes by the record it read; its forward can arrive any time later | `dispatcherURL`, the replica link (the relay server's `core/replicas`) |
| B's session may fail after taking the record (`FailB`): the agent reconnects elsewhere, as a new session; requests answer 503 meanwhile (not loss) | finding MV-5 (review) |
| B's session registers within `agentStreamWait` (1.5 s) of its claim, unless it ends: only local steps (the topic, the subscription, the claim's own `SAdd`) lie between; so `ArriveB` has no timeout step while the record names B's live session | `dispatcher_subscribe.go`, `RouteArriving` (finding 45) |
| HTTP requests on the agent link do not ride the topic: MOVE_DONE does not order them; they end with the old connection (park TTL 10 s) | `dispatch.go` (link branch releases the lease), relay `client/agent/agent_link.go` |
| The record lives its TTL (the heartbeat receive threshold) from its last write; the store may restart empty (`Lose`), and each replica re-announces its sessions' records once its marker is gone (`reannounceAll`, the relay server's `inventory_epoch.go`) | The relay server's `spec/Replicas.tla`; Redis `SET ... PX` |
| A rebalancing move skips an agent the relay counts as carrying TCP sessions (`carriesSessions`, exact by `Handoff.tla` `CarriesExact`); sessions placed after that check are bounded by the agent's `waitIdle` (30 s) | `moveAgent`; relay `client/agent/move.go` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `routeLeases`, `RouteHere`, `startMove`, `recordMoved`, `stopRouting`, `resumeMove` | `core/session/agent_move.go` |
| `WatchAgentSession`: `stopping`, `stopNow`, `ask`, `giveUp`, `moved`, `check`, `settle`, `refresh`, `reannounce` | `core/session/dispatcher_session_watch.go` |
| `renewAgentInventory` (the throttle only on inbound frames), `rewriteRecord` | `core/session/dispatcher_inventory_refresh.go` |
| `moveAgent`, `stays` | `core/session/agent_rebalance.go` |
| `relayRequestsToAgent`, `moveDone` | `core/session/dispatcher_subscribe.go` |
| `sendLoop`'s superseded renewal (`movingAway`, `yield`), `streamFor` | `core/session/dispatcher_tcp_streams.go` |
| `dispatcherURL`, `peer`, `routeLease`, the first publish | `frontend/http/dispatch.go`, `frontend.go`, `proxy.go` |
| `RouteArriving`, `upstreamArriving` (the A2A paths), the claim before the registration (`RegisterB`) | `core/session/route_arriving.go`, `core/session/dispatcher_subscribe.go`, `core/session/dispatcher_grpc.go`, `core/session/dispatcher_agent_routing.go` |
| the recorder of A's steps (`TraceMove.tla`, "Trace validation") | `core/session/trace_move_on.go` |
| `moveConnect`, `waitIdle`, `closeWhenAnswered` | `relay:client/agent/move.go`, `connect.go`, `run.go` |

## Presence.tla: the presence feed across replicas

`Presence.tla` models the presence feed (`presence.go`) of one agent on
two replicas sharing the directory and a Redis pub/sub bus
(the relay server's `redisbus`), with the label update (`UpdateAgentLabels`),
the record renewal (`dispatcher_inventory_refresh.go`) and one watcher
(github.com/nfltr/nfltr/relay `client/presenceclient` `Wait`, then a re-list:
the cursor first, then the snapshot from the relay server's `myAgents`, through
presence `ListAgents` or `/api/v1/my/agents`, which the nfltr hub's slot
wait reads; `Snap` is either). The
feed is a wake signal, not an event log: no consumer applies events, a
woken watcher re-lists. So the guarantee checked is `NoSilentStale`: a
watcher whose snapshot differs from what a list answers now is owed a
wake (its cursor is behind the feed, a change is still to be published or
delivered, its replica's subscription is down and its resync comes, or its
replica is down). Event order across replicas does not matter for it.
The agent's sessions are ordered by Seq as `Move.tla` and the relay server
`Replicas.tla` give them (the newest session holds the record; an older
one ends); the bus loses every message in flight with the subscription
(Redis drops a slow subscriber's buffer, restarts), and the
resubscription is the resync (a new epoch: every cursor answers reset).
The cursor is abstracted to `due` (the feed moved since the watcher took
it), exact for the wake: the watcher only asks "anything after my
cursor?". One watcher suffices (watchers only observe); with it on `r1`
the agent's stream is local or remote by where it connects.

Scope: every agent `myAgents` lists. `ConnectAgentTunnel` agents (the
agents the nfltr hub places work on), `ConnectHTTP` agents and TCP-only
(`ConnectTCP`) agents take the same `Connect` and `End` actions: each
writes its record, then publishes its up; each releases, then publishes
its down once no session of it is listed here (finding 29).
The relay-core fixes of findings 8, 10, 13 and 25-27 reach the hosted
relay with the next promote-chain round (the relay server requires
relay-core v0.7.2, which has none of them).

| action | Go |
|---|---|
| `Connect`, `End`, `Supersede` | `ConnectAgentTunnel`: `claimAgentRecord`, `notifyUpstreamRegistered`; `ConnectHTTP` (`Presence.up` after `Agents.Store`; `DeregisterAgent`), `ConnectTCP`; their teardowns `releaseAgentRecord`, `departed`, `publishDeparture`; a renewal's `directory.ErrSuperseded` |
| `Renew` (`RenewWrite`) | `refreshAgentInventoryOnInboundActivity`, `renewAgentRecord`, `PutSession` renew |
| `Update` (`UpdateWrite`), `Apply`, `UpdateRecv`, `UpdateApply` | `UpdateAgentLabels` (the relay server's `serveUpdateLabels`); with `InFlight` the request received on a stream (`rpcclient.SourceSession`), applied under the stream's record lock only to that session (finding 14); a `ConnectHTTP` agent's `LabelUpdate` frame (`processHTTPInput`, `applyLabelUpdate`), applied only while its stream is not marked ended |
| `Publish`, `PublishFail`, `Deliver` | `presenceOutbox` (`publish`, `requeue` on a failed send), `BindBus`'s subscriber: `bump` |
| `Drop`, `Resubscribe` | Redis dropping a subscriber, go-redis resubscribing; redisbus's empty payload, `presenceFeed.resync` |
| `Wake`, `Cursor`, `Snap` | `presenceFeed.Watch` answering, `ListAgents` (`Presence.Cursor`, `myAgents`) or `handleMyAgents` |
| `UpdateFail`, `EndFail`, `Lose` | a failed record write (`UpdateAgentLabels`, `releaseAgentRecord`); the store losing a live session's record (Redis restarted empty, renewals failing past the TTL; the relay server's `inventory_epoch.go`: `reannounceAll`) |
| `LateDown` | `departed`'s second down a TTL after a failed release |
| `Sweep` | The relay server's `inventory_epoch.go` `noteReplicas`, `presence_resync.go` `resyncBus` |
| `CrashR`, `Expire` | a replica gone without its teardown; a record's TTL (its replica gone, or a failed release's leftover) |
| `OtherClaim` | mutant `shared-counter` only: a claim of the agent's other record taking the same counter (finding 34, the code before) |

The design (`Presence.cfg`, `make spec`, 235k states): a label update is a
fenced renewal of the stream's own session (refused when superseded), and
a renewal and an update write the record under the stream's record lock;
every directory write that changes a listing is published after it (a
write that failed, or a record the store lost, once a later renewal
lands; a release that failed, again once its record's TTL passed); a
renewal finding no record while the agent's Seq counter is past its
session's is superseded (it does not write back a record a newer session
left), and that counter is the record's own, so only a newer session of
this record moves it (finding 34: `SupersededByNewer`); a list whose directory read fails answers Unavailable, not the
local agents only, on either list (presence `ListAgents` and
`/api/v1/my/agents`); a publish that fails stays pending and is sent
again (`PublishFail` is a stutter in the design); the bus never drops a
payload it could not hand over without a resync. Witnesses, each violated, so `NoSilentStale` is not vacuous:
`WitnessStale` (a watcher's snapshot stale, owed a wake),
`WitnessRemoteUpdate` (a label update made on the other replica reaches
the watcher's snapshot); `WitnessSuperseded` (a stream superseded, so
`SupersededByNewer` is not vacuous); `WitnessReplaced` (an action
property: a stream replaced by a newer session on its own replica).
`Connect` on a replica that has the agent's stream replaces it (F9): the
old stream's teardown releases by its own session and publishes no down
while a session of the agent is listed here (finding 28). The order of
the old teardown's steps against the new connect changes only the
events' contents (an up folded into a down), never whether a wake is
owed, so the model keeps one stream per replica and the contents are
the consumer's (finding 28, F6). Finding 14 (an update in flight from
the replaced connection, applied after the replacement) is `InFlight`'s
`UpdateRecv` and `UpdateApply`, fenced by the session the request came on
(`OwnUpdate`). `PresenceLive.cfg` (`make spec-liveness`, 57 s) checks `Woken`
under weak fairness on the feed's steps (`Publish`, `Deliver`,
`Resubscribe`, `Wake`, `Cursor`, `Snap`): a stale watcher is woken, or
the listing comes back to its snapshot. Mutants (`make spec-mutants`),
each caught: `unfenced-label-write` (finding 8), `partial-list` (9),
`partial-my-agents` (24), `renew-race` (10), `drop-no-resync` (11),
`renew-resurrects` (13), `publish-drop` (25), `publish-before-write`,
`resync-early` (the resync before the subscription is back),
`resync-ignored` (the feed ignoring the bus's resync signal: the bug
a0154c2 fixed), `silent-rewrite`, `no-late-down` (27),
`shared-counter` (34), `release-by-agent` (an agent replacing its
stream on the same replica: the old stream's teardown
released the agent's record whatever session it named, the code before
2a1cf33; the new session's renewal wrote it back unannounced),
`update-after-end` (a `ConnectHTTP` agent's
`LabelUpdate` frame, which the stream's receive loop drains after the
session ended, applied then: its fenced write brings back the ended
session's record, `NoResurrect`; the design marks the stream ended
under its record lock before the release);
on `PresenceLive.cfg` (`Woken`): `subscriber-stops` and `outbox-stops`
(the subscriber or the outbox gone while the replica drains and serves:
the safety config cannot see them, finding 26) and `publish-drop`;
`no-crash-resync` (`Crash = TRUE`, finding 12). `PresenceLarge.cfg`
(`make spec-nightly`) checks the design with a crash. `COVERAGE=1` takes
every action but those only a mutant or a larger config enables
(`PublishFail`, `RenewWrite`, `UpdateWrite`; `CrashR`, `Sweep` in
`PresenceLarge.cfg`). Trace validation (`make spec-traces`,
`TracePresence.tla`): see "Presence traces".

### Environment assumptions

| assumption | source |
|---|---|
| Redis pub/sub is at most once: a subscriber gets a message only while subscribed; nothing is kept for one that was away | Redis docs, "Pub/Sub" (delivery semantics) |
| Messages of one publisher reach a subscriber in publish order | Redis docs, "Pub/Sub" (one connection, in order) |
| PUBLISH can fail or time out on the publisher alone while peers stay subscribed, and succeeds again eventually (`PresenceLive.cfg`) | go-redis `Publish` error; redisbus `Bus.Publish` |
| A dropped subscription is followed by a resubscription, whose confirmation redisbus turns into a resync (empty payload), in order before later messages | go-redis `PubSub` reconnect; redisbus `Resync` |
| A directory write may fail (`MaxFail`); the store may lose a live session's record; the relay server's epoch tick (every 5 s) then has every session here rewrite its record (`Lose` sets `stale` at once: the 5 s gap is unmodelled) | The relay server's `inventory_epoch.go`, `Replicas.tla` |
| A record expires at its TTL after its last write: a timer one TTL after a failed release fires after it (`LateDown` waits for `Expire`) | Redis `EXPIRE`; `departed` |
| The newest session (by Seq) holds the record; an older one is superseded at its next renewal | `Move.tla`, the relay server's `Replicas.tla` |
| The Seq counter is the record's own: the dispatcher record (`ConnectAgentTunnel`, `ConnectHTTP`) and the streamer record (`ConnectTCP`) count apart (finding 34) | `core/directory/session.go` `seqKey` |
| A replica crash takes its streams with no teardown; a graceful stop runs the teardowns with the outbox and the subscriber still bound (until the composition's `After`, finding 26), so it is a sequence of `End`s | `CrashR`; compose `Composition.Run`, the relay server's `Composition` |
| A crashed replica's marker expires within 30 s (`inventoryEpochTTL`); its records within their TTL of its last renewal, so a resync one TTL after another replica sees the marker gone follows them (`Sweep` waits for `Expire`); a replica starting resyncs once a TTL after its first look | The relay server's `inventory_epoch.go` |
| The watcher's cursor, its long-poll and its re-list reach one replica (another one answers reset: a re-list, safe since the write precedes the publish) | presence.proto |
| A watcher re-lists on any wake (no event is applied); `ListAgents` takes the cursor before the snapshot | relay `client/presenceclient` `Wait`; the relay server's `my_agents.go` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `presenceFeed` (`bump`, `resync`, `Watch`, `Cursor`), `BindBus`, `presenceOutbox` (`add`, `run`, `publish`, `requeue`), `notifyUpstreamRegistered` | `core/session/presence.go` |
| `UpdateAgentLabels`, `publishDeparture`, `DeregisterAgent` (`ConnectHTTP`'s End) | `core/session/dispatcher.go` |
| `claimAgentRecord`, `renewAgentRecord`, `releaseAgentRecord`, `refreshAgentInventoryOnInboundActivity`, `rewriteRecord`, `departed` | `core/session/dispatcher_inventory_refresh.go` |
| `ConnectAgentTunnel`: its record, its up, its teardown | `core/session/dispatcher_grpc.go` |
| `ConnectHTTP`'s Connect (`Presence.up` after `Agents.Store`) | `core/session/dispatcher_subscribe.go` |
| `ConnectTCP`'s Connect and End (`claimAgentRecord`, `departed`) | `core/session/dispatcher_tcp.go` |
| the reannounce case (`rewriteRecord`) | `core/session/dispatcher_session_watch.go` |
| `disconnectAgent` (the reaper's End) | `core/session/dispatcher_stale_agents.go` |
| the presence trace recorder (`TracePresence.tla`) | `core/session/trace_presence_on.go` |
| `PutSession`, `DeleteSession` | `core/directory/session.go` |
| the bus, the gateway, `ListAgents`, `handleMyAgents`, the bus's context, `noteReplicas`, `resyncBus`, the watcher | The relay server's `redisbus`, `presence.go`, `my_agents.go`, `server_run.go`, `inventory_epoch.go`, `presence_resync.go`; `relay:client/presenceclient` |

## Directory.tla: an agent's session records in the directory

`Directory.tla` models the records of `core/directory/session.go` as one
agent's sessions on two pods see them: `ClaimSession` (the key's next Seq
from its own counter, `seqKey`, above the record's; the record written),
`PutSession` with renew (`Renew`: yield with `ErrSuperseded` to a newer
session's record on another pod, write nothing under a newer one on its
own pod, yield when there is no record but the counter is past its Seq,
else write), `DeleteSession` (`End`: delete the record only while it
names this pod and this session), a record's TTL passing (`Expire`) and,
once, the store restarting empty (`StoreLoss`: records and counters gone);
and a claim whose counter step fails (`ClaimNoSeq`: the store unreachable;
ConnectTCP goes on with a session without a Seq, which renews and ends by
its start time alone, finding 37). The dispatcher's record declares a
service under an nf1 rendezvous id, so the model also keeps `idx`, the
agent in that id's index set (`inventory:nf1:<rid>`:
a record's write adds
it in the same store step (`Cache.SetAddIf`), its own delete removes it in
the delete's step (`Cache.DelIf`), and a read prunes it, in one step,
only while there is no record (`Prune`). Another agent declaring the same
rid is another member of the set, which no step of this agent touches.
| action | Go |
|---|---|
| `Claim(p, k)`, `ClaimNoSeq(p, k)` | `ClaimSession` (`nextSeq`: `Incr` on `seqKey`, above the record's Seq; then `PutSession` without renew); its `Incr` failing |
| `Renew(i)`, `RenewWith` | `PutSession` with renew (`renewAgentRecord`): its checks (the record, the Seq counter) and its write in one store step, `Cache.SetAddIf` |
| `End(i)`, `EndWith` | `DeleteSession` (`releaseAgentRecord`), as one step |
| `Read(i, op)`, `Done(x)` | mutants only, the code before its fixes: `renew-get-set`, `PutSession`'s renew as a GET, then a SET (finding 38); `delete-get-del`, `DeleteSession`'s GET, then a DEL (finding 47) |
| `Prune` | a read of the index (`NF1Agents`; `ServiceAgents`, `ListAgentRecords` alike) removing a member whose record is gone (`ListAgentRecords`: or names no pod, finding 48): `ipInventory.prune`, `Cache.DelIf` |
| `PruneRead` | mutant `prune-get-srem` only: the prune's GET, then its SREM (`Done`), the code before finding 47 |
| `Expire(k)` | the record's TTL (`MemoryCache.liveLocked`, Redis `EXPIRE`) |
| `StoreLoss` | the store restarting empty |

Both record keys (the dispatcher's, the streamer's) are in it, so finding
34 is. Each store call is atomic. `PutSession` (a claim's write and a
renewal) is one call (`Cache.SetAddIf`, finding 38: before it, a renewal
was a GET, then a SET), `DeleteSession` and the prune one each
(`Cache.DelIf`, finding 47). A claim here takes its Seq and writes in one
step, so its write's check (never over a later claim's record) always
holds; the relay server's `Replicas.tla` splits the two (`ClaimIncr`,
`ClaimSet`) and checks that check (its finding 2). The replicas, the
epoch and the re-announce are the relay server's `Replicas.tla`'s.

Invariants (`Directory.cfg`, `make spec`, 724,236 states (183,262
distinct), 11 s): `SupersededByNewer` (a session yields only to
a newer session of its own record), `NoResurrect` (until the store loses
its counters, a record never names a session older than another claimed
one of its key), `DeleteOwn` (a record goes only with its own session's
end, its TTL or the store), `NoPingPong` (of two live sessions of a key,
one yields to the other: no two renewals overwriting each other),
`IndexComplete` (a live dispatcher record has its agent in the nf1
index: no lost entry). Each has a witness TLC must violate
(`WitnessSuperseded`, `WitnessResurrectSetup`, `WitnessRenewKeeps` (a
renewal finding a newer session's record keeps it), `WitnessEndKeeps`,
`WitnessTie`, `WitnessStaleMember`: a member whose record lapsed). Mutants
(`make spec-mutants`), each caught: `renew-resurrects` (finding 13),
`shared-counter` (34), `seq-only` (36: the code before its fix),
`seq-tie` (the Seq compared alone),
`delete-any`, `seqless-by-pod` and `seqless-masks-counter` (37: the code
before its fix), `prune-get-srem` (47: the prune's GET then SREM breaks
`IndexComplete`), `renew-get-set` (38: the
renewal's GET then SET; a claim between them is overwritten, 5 states
deep, `NoResurrect`), `delete-get-del` (the code
before finding 47: a claim between an end's GET and its DEL is deleted,
`DeleteOwn`), `renew-yields` (a renewal yielding to any other record,
`SupersededByNewer`); the two-call mutants run without the store loss.
`NoResurrect` judges records of sessions with a Seq: a session without
one cannot know a newer one ended. `DirectoryHeal.cfg` (no store loss,
every session with a Seq; 48,429 states (12,911 distinct)) adds `Heals`:
the agent's latest session's renewal writes its own record.
`COVERAGE=1` takes every action but the mutants' (`Read`, `Done`,
`PruneRead`) and every branch of `Renew` and `End`.

Model-based test: `scripts/spec.sh walks` writes 60 random walks of
`Directory.cfg` (`-simulate`, depth 12, seed 1; the walk is written by the
config-only invariant `WalkDump` through `TLCExt!Trace` and
`ndJsonSerialize`) to `spec/testdata/directory-walks.ndjson`, one state a
line; core/directory `TestDirectoryModelWalks` replays each against the
real store (`MemoryCache` behind the dispatcher's and the streamer's
inventories, each step on the pod the walk names) and compares the
records (pod, Seq, start time), the Seq counters and every session's Seq
and state after every step. It fails unless the walks take every action
and supersede a session, and compares the agent's membership of the nf1
index (`idx`; `Prune` replayed as `NF1Agents`) too; `TestDirectoryModelWalksCatchPlantedBugs`
replays them against a store with finding 34's bug (one counter) and
finding 13's (a renewal blind to the counter) and must diverge. The
replay found finding 36. Regenerate the walks when the spec changes.

### Environment assumptions

| assumption | source |
|---|---|
| Each store call (GET, SET, DEL, INCRBY, and the compound `SetAddIf`, `DelIf`) is atomic and linearizable: `SetAddIf` reads the record and the Seq counter and writes in one step (finding 38) | Redis docs, "Transactions" (single commands, MULTI/EXEC, WATCH aborting EXEC when the key changed; the relay server's `RedisCache`); `MemoryCache` (one mutex) |
| A key expires at its TTL after its last write; a counter (`seqTTL`, 30 days) outlives every record | Redis `EXPIRE`; `MemoryCache.liveLocked` |
| A store that restarts empty loses records and counters together (`StoreLoss`, once) | Redis without persistence; the relay server finding R7 |
| Start times (`Since`) of an agent's sessions are distinct; their order only breaks a Seq tie, so a skewed clock picks which of two tied sessions yields, never whether one does | `Session.Newer` |
| A session has a Seq unless its claim's counter step failed (`ClaimNoSeq`, the streamer's record only: ConnectTCP's claim is not fatal); a record with neither Seq nor start time (the relay's own agent's `SetIP`) is not modelled | `ClaimSession`, `dispatcher_tcp.go` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `ClaimSession`, `nextSeq`, `PutSession` (renew), `DeleteSession`, `Session.Newer`, `seqKey` | `core/directory/session.go` |
| `MemoryCache` (`Get`, `Set`, `Del`, `Incr`, `SetAddIf`, `DelIf`, expiry): the store the walks run on | `core/directory/memory.go` |
| `Cache.SetAddIf`, `Cache.DelIf` (the one-step contract) | `core/directory/directory.go` |
| `Prune` (`ipInventory.prune`, `sessionSets`), the nf1 index read, the machine index read, `ListAgentRecords`' prune | `core/directory/service_index.go`, `core/directory/nf1_index.go`, `core/directory/machine_index.go`, `core/directory/ip_inventory.go` |
| `IndexComplete`, `DeleteOwn`, `NoResurrect` under concurrency, on every store | `core/directory/directorytest/races.go` |

## NF1Claim.tla: which agent an nf1 address reaches

`NF1Claim.tla` models the agents whose records declare one capability
address's rendezvous id and an open of that address. Agents are agent ids: a reconnect or a replica takeover of
one agent replaces its own record (`Claim` again; `Directory.tla` checks
that record), so a second record of a rid is always a second agent.
`Holders` hold the address's server key (the owner's servers: a copy of
the key file, the same key under another agent name), `Others` at most the
address (its clients). A declaration of the rid is accepted only with a
registration proof, which only a key holder can make (relay
`spec/proverif/cap_address.pv` queries 27 and 28); the open reads the
index set, each member's record in its own step, then dials the newest
claim first and falls back to the next when a dial finds the agent gone.

| action | Go |
|---|---|
| `Claim(a)`, `Accepts(a)` | `ClaimSession`/`PutSession` of an agent whose declaration carries `nf1=`: the relay's registration proof check (`checkRegistrations`: `agentservices.ParseReg`, `agentservices.CheckRegistration` for one of `nf1.hosts`), then `Cache.SetAdd` (record and index member, one step) |
| `End(a)`, `Gone(a)` | `DeleteSession` (`Cache.DelIf` on its own session) |
| `Expire(a)` | the record's TTL |
| `Prune(a)` | `NF1Agents`'s prune (`ipInventory.prune`, `Cache.DelIf` on no record) |
| `Snap`, `Read(a)` | `NF1Agents`: `SInter` of the set, then `Get` of each member |
| `Decide`, `Next1`, `Dial` | `NF1Agents` orders the members read newest claim (`Session.Since`) first; `openNF1`: no member, not served; else `AgentServices` and `OnwardWithRetry` in that order, the next on a failed dial |
| `Answer` | `nf1Leg`'s `Answered`: the agent's own answer, or, its leg's link refusal or the connection's end, `NF1NotServed` |
| `Replace(a)` | a new connection of the agent id declaring another address (`takeOverSession`, `ClaimSession` of its declaration) |
| `Register(a)`, `strm`, `pend` | the new connection's primary `ConnectTCP` stream registers (`RegisterStream`, `enterRotation`): the rids it declared with their proofs (`tcpAgentStream.nf1`, `declaredServices`) |
| `Routes`, `Waits` | `nf1Stream` (via `onwardLocal`, also `ServeLinkTCP`): the agent's newest primary only when it declared the rid; else wait for the next registration, bounded by `agentStreamWait` |
| `Reset` | the open answered; the next open |

Invariants (`NF1Claim.cfg`, two holders, one address holder, five claims,
`make spec`, 2,737,655 states (472,095 distinct), depth 20, 7 s; `COVERAGE=1`
takes every action): `IndexComplete` (as `Directory.tla`'s, for every
agent), `RouteSound` (an open reaches only a key holder, on a stream of a
connection that declared the rid), `NoFalseNotServed`
(an open answers not served only if no key holder's record was live from
its snapshot to its answer: no duplicate-address denial),
`NoHolderRefused` (a key holder's declaration is never refused). Mutants
(`make spec-mutants`), each caught: `no-proof` (any declaration of the rid
taken, the code before the relay checked it: `RouteSound`, 8 states deep),
`exactly-one` (the open refuses unless one record is live, the code before
that check: `NoFalseNotServed`, 7), `no-fallback` (the first failed dial
answers not served: `NoFalseNotServed`, 9), `refuse-second` (the rejected
rule, a declaration refused while another agent's record is live:
`NoHolderRefused`, 3), `route-by-id` (`RouteSound`, 7) and `no-wait`
(`NoFalseNotServed`, 6) (below). Witnesses, each reached: `WitnessTwoServing` (two
holders' records live), `WitnessRoutedAmongTwo`, `WitnessFallback` (a
dial fell back to an older claim), `WitnessRefused` (the address holder's
declaration refused), `WitnessNotServed` (a member read live, gone by the
dial), `WitnessWindow` (an open's candidate in the replacement window). The order among holders is not an invariant: TLC finds none broken
with the oldest claim first.

The agent's answer: the dial reaches a live
agent, which answers the open itself (FeatureChain); an agent gone before
it answered (its link ended at its stop) left the relay passing its leg's
link refusal on ("connection lost": nf1.Dial's "relay unreachable",
relay-core `TestNF1CapsAndNotServed` on box 2026-11-20), which tells an
address served a moment ago from an unknown one. `Answer` makes it the one
answer not served (`OneAnswer`; mutant `lost-answer`, the code before;
witness `WitnessLostAnswer`). No other candidate is tried then (the
client's first bytes went to that leg), so `NoFalseNotServed` excludes a
lost answer: with a second live holder that open answers not served and
the client's next dial reaches it.

The replacement window (2026-11-26): a new
connection of an agent id writes its record (ConnectHTTP) before its
ConnectTCP stream registers, and until then the agent's newest stream is
the replaced connection's, which may hold another key (an earlier
address): the open went there and the client's pin refused it
(`TestNF1RelayCap`, 8 of 20 runs under `-race`). `strm` and `pend` model
what the agent's newest stream's connection and its newest connection
declared, `Replace` a new connection declaring another address,
`Register` its stream. The open routes only to a stream whose connection
declared the rid (`Routes`; mutant `route-by-id`, the code before:
`RouteSound`) and waits in the window (`Waits`; mutant `no-wait`, the
window as a failed dial: `NoFalseNotServed`). Environment assumption: a
connection's ConnectTCP stream registers within the wait's bound
(`agentStreamWait`, 1.5 s) of its record, and registrations take effect
in session order (`enterRotation`, `Replicas.tla` R9); past the bound an
open answers not served. A replaced connection that declared the same rid
(a restart that kept its key file) holds the key: `strm = "rid"` covers it.

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Accepts` (`declaredServices`, `checkRegistrations`) | `core/session/agent_services.go` |
| `Decide`, `Dial` (`openNF1`), `Answer` (`nf1Leg`: the agent leg's link refusal is NotServed), `Routes`, `Waits` (`nf1Stream`) | `core/session/nf1.go` |
| `Register`, `strm` (`tcpAgentStream.nf1`, `RegisterStream`) | `core/session/dispatcher_tcp_streams.go` |
| `Routes` at `onwardLocal` (`TCPEndpoint.NF1`) | `core/session/dispatcher_tcp.go` |
| `Snap`, `Read`, `Prune`, `Next1`'s order (`NF1Agents`) | `core/directory/nf1_index.go` |
| `RouteSound`, `NoHolderRefused` (`TestNF1DeclarationProof`); `NoFalseNotServed`, fallback (`TestNF1TwoServers`, `TestNF1TwoServersEndToEnd`) | `core/session/nf1_test.go`, `relaycoretest/nf1_test.go` |
| `RouteSound`'s stream, `Waits` (`TestNF1OpenWaitsForTheDeclaringConnection`, `TestNF1RelayCap`) | `core/session/nf1_route_test.go`, `relaycoretest/nf1cap_test.go` |

## NF1Anon.tla: an nf1 address served with no account

`NF1Anon.tla` models an `nf1` address served with no account on either
side (code: `core/nf1anon`, its traces below). The owner's rule: such a session's bytes go peer to peer; the
relay carries its signalling (the rendezvous answer, TLS, the proof, the
control exchange) and never its bulk. The relay cannot tell the two apart
(both are ciphertext), so it counts every byte of an anonymous session's
relayed legs against a leg budget and the address's budget (a per-source
token bucket that a new registration does not refill) and cuts the leg past
either, or past the leg's time limit, with the typed reason
`account_required`, which both ends get. The peers are arbitrary: a patched
client or agent writes whatever it likes on its relayed leg, re-attaches
relayed after its direct path died, or opens the agent by another route; the
relay's rules alone must hold the bounds. An anonymous registration lives
at most `Lifetime` (the principal's `NotAfter`), then the relay ends its
connection and every relayed leg it holds; a direct path is the peers' and
lives on. Who may register the rid is `NF1Claim.tla`'s (the registration
proof, unchanged).

| action | Go |
|---|---|
| `Register` | an anonymous ConnectHTTP (`grpcauth.NF1AnonStreamInterceptor`, `nf1anon.Registry.Register`): no credential, only `nf1=` declarations each with its registration proof, the principal `nf1anon` with agent id `nf1:<rid>` and `NotAfter`; its ConnectTCP joins it |
| `Tick` | time |
| `Expire` | the principal's `NotAfter` (`identity.Principal`, `Hold`): the agent's connection ends Unavailable, its relayed sessions with it (`Registry.Register`'s release at or after `NotAfter`) |
| `Open(s, v, r)` | `serveNF1Session` (r = nf1: a data connection's open, or a browser's WebSocket, `nf1ws.go`; `Registry.Leg`); every other route (`Reach`, `A2AReaches`: HTTP ingress, listings, A2A) refuses an `nf1anon` agent (r = keyed) |
| `Relay(s)` | the budgeted onward leg of an anonymous session (`frontend/connect` `budgeted`, `Leg.Take`): what fits both budgets is carried, then the leg is aborted both ways with `ERROR_REASON_ACCOUNT_REQUIRED` |
| `TimeCut(s)` | the anonymous leg's time limit (the same abort) |
| `Deliver(s)`, `JoinEnd(s)` | a cut (`Cut`, `TimeCut`) aborts the agent's leg, then the client's (`budget.cut`); the client's end is that abort (`Deliver`) or the join's copy toward it ending first at the aborted agent leg (`JoinEnd`), which passes on the budgeted leg's Read: the cut's abort, link's own end of a session aborted here (link spec/LinkSession.tla `GEnds` "here"; relay-core's `budget.ended` workaround deleted) |
| `Punch(s)`, `Direct(s)`, `Lose(s)` | the peers' direct path (relay `client/agent` `DirectSession`, link `DirectPath.tla`): the relayed leg is released at the move |
| `Reattach(s)` | a relayed re-attach (`A`): a new nf1 open, budgeted like the first |
| `GiveUp(s)` | the SDK's direct-required bound: the client aborts with the same reason |
| `Done(s)` | the transfer's clean end |

Invariants (`NF1Anon.cfg`: one session, to the anonymous server or an
account's, four units per transfer against a leg budget of two and an
address budget of two, the smallest size that catches every mutant; `make
spec`, 4,581 states (2,359 distinct), about a second; `COVERAGE=1` takes
every action; `NF1AnonLarge.cfg`, two sessions, three units, address
budget three, nightly: 600,167 states (207,443 distinct), depth 25, 23 s
on 4 workers under load):
`LegBounded` (no relayed leg of an anonymous session carries more than its
budget), `AddrBounded` (all of the address's relayed legs together carry at
most its budget: no bulk by chunking into sessions or by re-attaching),
`NoCutOnAccount` (the cut is never forced on a session with an account
behind it), `TypedFailure` (a failed session ends with `account_required`
or `expired`, the same at both ends), `RegBounded` (a registration lives at
most its lifetime). Liveness (`NF1AnonLive.cfg`, `make spec-liveness`):
`LeavesRelay` (an anonymous session does not stay relayed), under weak
fairness of the relay's time limit only.

Mutants (`make spec-mutants`), each caught: `no-budget` (the relay counts
nothing: `LegBounded`, 6 states deep), `reattach-unbudgeted` (a relayed
fallback carried as an account's: `AddrBounded`, 9), `cut-account` (every
nf1 session budgeted, an account's too: `NoCutOnAccount`, 4), `untyped-cut`
(the cut is a plain reset: `TypedFailure`, 5), `no-expiry` (the connection
runs past `NotAfter`: `RegBounded`, 4), `keyed-route` (another route names
the anonymous agent and carries no budget: `LegBounded`, 6), `no-time-limit`
(`LeavesRelay`, 10), `join-clean-end` (the join passes the aborted agent
leg's local clean end to the client ahead of the cut's abort, which reads
it as a cut in transit: `TypedFailure`, 5; relay-core v0.16.5,
`TestNF1AnonLegTime` on a loaded runner). Witnesses, each reached: `WitnessDirectDone` (an
anonymous transfer done with its bulk direct), `WitnessCut`,
`WitnessAccountRelayed` (an account's session carries more than the leg
budget relayed and completes), `WitnessReattachCut`, `WitnessRenewed` (a
registration expired and the server registered again),
`WitnessDirectOutlivesReg` (a direct session outlives its registration).

### Environment assumptions

| assumption | source |
|---|---|
| the relay sees every byte of a relayed leg and can abort it both ways with a reason | link `ForwardConfig`/`Abort`, relay-core `session_chain.go` |
| a direct path's bytes never cross the relay | relay `client/agent` direct paths, link `spec/DirectPath.tla`; measured: 6.8 KB of 4.9 GB relayed |
| a connection's principal ends at its `NotAfter` | `core/identity` (`Principal.NotAfter`, `Hold`) |
| the budgets count per replica, as every nf1 cap (N replicas: N x) |  |

The address budget is the source's bucket at an instant: its refill
(`nf1.anon.bucket_rate`, bytes a second) is outside the model, so over a
window T the source's relayed bytes are bounded by the bucket plus the rate
times T ("1 MiB, then 1 KiB/s"); the traces run with no
refill, where the two agree.

### NF1Anon traces

`make spec-traces` runs relaycoretest's `TestNF1Anon*` with `-tags
relaytrace`: `core/nf1anon` (`trace_on.go`) writes one source's steps on
one relay to `nf1anon-<source>-<n>.ndjson` (its limits first, then
Register, Leave, Expire, Open, Relay of n bytes, Cut, TimeCut, End, each
under the registry's trace lock inside the step), and
`TraceNF1Anon.tla` (`TraceNF1AnonLog.tla`) checks each against the model
with `TypeOK` and every invariant above. The relay sees its side only: End
is the model's Punch, GiveUp or Done; Leave (the agent left, or its next
connection took the registration over) is Expire after the Ticks it skipped;
a Relay line of n bytes is n Relay steps (`RelayN`). Rejected fixtures, one
per invariant and one unknown step (`spec/testdata/reject-nf1anon-*`): a
leg over its budget, the address over its budget across two legs, a cut on
an account's session, an untyped cut, an open after the registration
ended, a step the model has no action for, a refilling bucket. Gaps
(`COVERAGE=1`): an account's legs are not wrapped, so not traced (`Open`
with an account's server is taken only by the fixtures); Punch, Direct,
Lose and Reattach are the peers' (the relay sees a re-attach as a new open).

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Open`, `Relay`, `TimeCut` (`serveNF1Session`, the budget) | `frontend/connect/nf1.go` |
| `Open` from a browser (the WebSocket's session into `serveNF1Session`) | `frontend/connect/nf1ws.go` |
| the budgeted leg, both legs aborted | `frontend/connect/nf1anon.go` |
| `Register`, `Expire`, the budgets, the recorder | `core/nf1anon/` |
| `Register`'s stream, `Expire`'s end | `grpcauth/nf1anon_interceptor.go` |
| `Open`'s other routes refused (`Reach`, `A2AReaches`) | `core/session/agent_reach.go` |
| the trace check | `spec/TraceNF1Anon.tla` |

## ParkedAddr.tla: an address with no account that stays

`ParkedAddr.tla` models the class of `nf1` addresses that a person's own
computer keeps registered: the computer's key
names the address, a paired phone reaches it with small messages and a direct
path's signalling. The main risk is a cheap lasting address in bulk, so the
model is of what the class may cost others: its places on the relay, a
source's places, the bytes of a key (a bucket, whatever the number of its
sessions and registrations), what a key the relay does not know costs, and
the end of every registration (nobody reached it, a report, the operator).
The holders are arbitrary; who holds a key is `NF1Claim.tla`'s.

| action | Go |
|---|---|
| `Park(k, s)` | `nf1anon.Registry.Register` of a declaration with `agentservices.ParkedHeader` (`parked.admit`): the key's own earlier registration is replaced, not counted; past a limit refused with `LIMIT_EXCEEDED` |
| `Die(k)`, `Notice(k)`, `Leave(k)` | the agent's connection ends unseen; the transport's keepalive ends it here; the agent leaves (`Register`'s release) |
| `Carry(k)` | a relayed leg to a parked address (`Registry.Leg`, `Leg.Take`): the key's bucket, and the time it was last reached |
| `Tick` | time: a registration ends at its lifetime and the next one of a key that nobody reached for `nf1.parked.idle` is refused, the key forgotten |
| `Report(k)` | `Registry.Bar`: the takedown of the agent `nf1:<rid>` |
| `Off` | `nf1.parked.enabled` off: read at start, so every connection ended with the relay that had it on |
| `Share`, `ShareEnds` | a share's address registers and leaves: the anonymous class of `NF1Anon.tla` |

Invariants (`ParkedAddr.cfg`: three keys, two sources, two places and one a
source; `make spec`, 408,548 states, 13 s on 6 workers): `ClassBounded`,
`SourceBounded`, `ShareKeepsItsPlace` (no share is refused for a parked
address), `OwnGhostNeverRefuses` (a key is never refused for its own
connection that died unseen), `BudgetHolds` (no bulk, by no number of sessions
or registrations), `IdleEnds`, `ReportEnds`, `OffEnds`, `NewKeysCost`.
`ParkedAddrHome.cfg` has four keys and two places a source of three in the
class, a home with several devices (nightly; 2,965,440 states, 55 s).

Mutants, each caught: `no-source-max`, `shared-class` (one count for parked
addresses and shares), `ghost-counts`, `report-forgotten` (a new registration
of a reported key is taken), `report-later` (the report leaves the connection),
`new-key-free`, `refill` (a new registration has a full bucket), `uncounted`,
`idle-stays`, `off-keeps`. Witnesses, each reached: `WitnessSourceFull`,
`WitnessCut`, `WitnessIdle`, `WitnessTakesOver`, `WitnessBothFull`,
`WitnessMoved` (a known key comes from another network at no new key's cost).

Outside the model: the bucket's refill (64 bytes a second) and the refill of a
source's new keys (one an hour), so both bounds are for an instant; that a relay that restarts knows no key, so
`nf1.parked.new_keys` is no less than `nf1.parked.source_max` (`TestNF1ParkedDefaults`,
`TestParkedHomeComesBackAfterARestart`); the class's
limits count per replica, as every nf1 cap.

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Park`, `Leave`, `Carry`, `Tick` | `core/nf1anon/` |
| the registration's stream, its end | `grpcauth/nf1anon_interceptor.go` |

## NF1Cap.tla: the owner's daily cap on an nf1 address's relayed bytes

`NF1Cap.tla` models the cap an address's owner sets on what strangers'
sessions may relay through the relay each day (.
An address
served with an account: its owner pays for every relayed byte of its
sessions, whoever opens them (`OpenMeter`), so a leaked address could cost
the owner bytes bounded only by the session caps and the balance. The
relay counts every relayed byte of a session whose client is not the
owner's own account (no credential, or another account's) against the
address (its rid, never the agent's connection) for the current UTC day,
carries what fits, and past the cap refuses new opens and cuts the open
relayed legs both ways with `limit_exceeded`. The owner sets the cap on its
agent (its label `nfltr.nf1.relay_cap.<service>`); the relay learns a change (the
agent's label update on its replica, a re-read of its record elsewhere)
and applies it to every open session's next write. The peers are
arbitrary: a client writes whatever it likes and opens as many sessions
(and relayed legs: the control session, a re-attach) as it likes. Direct
bytes never cross the relay.

| action | Go |
|---|---|
| `SetCap(c)` | the owner sets the agent's label (`--relay-cap`; a LabelUpdate, or a reconnection) |
| `Learn` | `nf1cap.Registry` takes the agent's label: at each open of the address (`serveNF1Session`) and at most every `nf1.relay_cap_refresh` on an open leg's write |
| `NewDay` | the UTC day's end: the address's counter starts at zero |
| `Reconnect` | the serving agent's next connection: the counter is the rid's and lives on |
| `Open(s, c)` | `serveNF1Session`: a stranger's open of an address at its cap is refused (`ERROR_REASON_LIMIT_EXCEEDED`) before the agent is dialled |
| `Relay(s)` | the counted onward leg (`frontend/connect` `capped`, `Address.Take`): what fits today is carried, then both legs are aborted with `ERROR_REASON_LIMIT_EXCEEDED` |
| `Punch(s)`, `Direct(s)` | the peers' direct path: the relay sees none of it |
| `Reattach(s)` | another relayed leg of the session (a re-attach, the control session): a new nf1 open, counted like the first |
| `Done(s)` | the transfer's clean end |

Invariants (`NF1Cap.cfg`: one session, caps 0 and 1 unit a day, two units
per transfer, one cap change, one day boundary, one reconnection, the
smallest size that catches every mutant; `make spec`, 4,724 states (1,851
distinct), depth 11, under a second; `COVERAGE=1` takes every action;
`NF1CapLarge.cfg`, two sessions, caps 0..2, two changes, nightly:
7,660,996 states (1,904,758 distinct), depth 20, 10 s on 2 workers):
`CountedOnce` (the counter is exactly the sum of strangers' relayed units
today: every one counted once), `CapBounded` (strangers' relayed units
today never exceed the day's bound: the cap the relay knows, or after a
lowering what was counted already), `BoundSound` (that bound is no larger
than the relay's cap or what it counted), `NoCapOnOwner` (the owner's own
sessions are never refused or cut for the cap), `TypedFailure` (a refused
or cut session ends with `limit_exceeded`, the same at both ends of a
cut). Liveness (`NF1CapLive.cfg`, `make spec-liveness`): `LearnsCap` (the
relay comes to apply the owner's cap) under weak fairness of `Learn`.

Mutants (`make spec-mutants`), each caught: `no-cap` (`CapBounded`),
`count-owner` (the owner's sessions counted: `NoCapOnOwner`),
`uncounted-reattach` (a second relayed leg carried free: `CountedOnce`),
`stale-cap` (an open session keeps the cap it opened under:
`CapBounded`), `untyped-cut` (a plain reset: `TypedFailure`),
`double-count` (both sides of the join count a byte: `CountedOnce`),
`reset-on-reconnect` (the counter keyed by the agent's connection:
`CountedOnce`), `no-learn` (the cap read only at the agent's connection:
`LearnsCap`). Witnesses, each reached: `WitnessCut`, `WitnessRefused`,
`WitnessDirectPastCap` (a stranger's transfer completes direct with the
address at its cap), `WitnessOwnerPastCap` (the owner's own transfer
relays in full past the cap), `WitnessLoweredCut` (a session opened under
a higher cap cut after the lowering), `WitnessNextDay`.

### Environment assumptions

| assumption | source |
|---|---|
| the relay sees every byte of a relayed leg and can abort it both ways with a reason | link `ForwardConfig`/`Abort`, relay-core `session_chain.go` (as `NF1Anon.tla`) |
| a direct path's bytes never cross the relay | relay `client/agent` direct paths, link `spec/DirectPath.tla` |
| the client's principal (its account, or none) is the data connection's, fixed for its sessions | `frontend/connect` `serveData` (`Caller`) |
| the agent's labels are set only by its own authenticated connection | relay-core `core/session` `UpdateAgentLabels`, the agent record (`directory.Value.Labels`) |
| the counter is per replica and in memory, as every nf1 cap (N replicas: N x; a replica restart starts the day again) |  |
| the day is the relay's clock's UTC day | `time.Now().UTC()` |

### NF1Cap traces

`make spec-traces` runs `core/nf1cap`'s tests and relaycoretest's
`TestNF1RelayCap` with `-tags relaytrace`: `core/nf1cap` (`trace_on.go`)
writes one address's steps on one relay to `nf1cap-<rid>-<n>.ndjson` (the
default cap first, then Learn, Open (admitted or refused), Relay of n bytes
with the counter after it, Cut, End, NewDay, each under the registry's lock
inside the step), and `TraceNF1Cap.tla` (`TraceNF1CapLog.tla`) checks each
against the model with `TypeOK` and every invariant above. The relay
records only the legs it counts (strangers'); End is the model's Punch;
the owner's label change is `SetCap`, taken unlogged before the Learn that
reads it; a Relay line of n bytes is n Relay steps (`RelayN`) whose
counter must be the line's (`CountedOnce`). TLC's integers are 32 bits:
the traced tests set a default cap below 2^31. Rejected fixtures, one per
invariant the trace can break and one unknown step
(`spec/testdata/reject-nf1cap-*`): a leg past the cap, an open admitted at
the cap, a lowered cap not applied to an open leg, a cut under the cap, a
refused leg relaying, a counter that counted a byte twice, a step the
model has no action for. Gaps (`COVERAGE=1`): `Reconnect`, `Direct`,
`Reattach` and `Done` are the peers' or the agent's (a re-attach is a new
open); the owner's own sessions are not counted, so not traced
(`NoCapOnOwner` is `TestCountsAgainstCap`'s); the cut's reason is a Go
constant (`TestNF1RelayCap`).

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Open`, `Relay`, `Learn` at the open (`serveNF1Session`) | `frontend/connect/nf1.go` |
| the counted leg, both legs aborted | `frontend/connect/nf1cap.go` |
| the counter per rid, the day, `Learn`, `Reconnect`, the recorder | `core/nf1cap/` |
| the trace check | `spec/TraceNF1Cap.tla`, `spec/TraceNF1CapLog.tla` |

## KeyAccount.tla: accounts of a key-file relay

`KeyAccount.tla` models the key file of a relay without a database
(`keyfile`:
each line is a
machine (an id the file assigns, never reused), a name, an account and the
key its certificates certify. A machine joins only with a single-use code
(`MintCode`, `Enrol`:
a code
minted without `--account` makes it its own account, whose id is that
first machine's; `--account X` joins the account of X, a machine the file
holds. The provider's owner is the line's account, so relay-core Reach
(owner == owner) lets the machines of one account, and only they, reach
each other's agents; a name resolves within the caller's account. A reload
reads the file (`ReadFile`) and then applies it (`Apply`: lines another
process removed leave, an edited line's name and account change) or is
refused (`Refuse`) when it would change a kept machine's account; both
steps run under the key manager's lock, which every `Enrol` holds, so no
enrolment lands between a reload's read and its apply; revoking an account's first machine leaves the
account to the others. `Reissue` renews or rotates a machine's key, and
`Authenticates(m, k)` is the provider's certificate check (the line is
live and binds the leaf's key). The API key cut removed the
key lines and their actions `Generate` and `Join` (`keys generate`): no
line holds a bearer secret, and the provider authenticates certificates
only.

| action | Go |
|---|---|
| `Revoke(m)` | `KeyManager.Revoke` (`nfltr-relay machines revoke`) |
| `ReadFile` | `KeyManager.Reload`: `read` of the file, under `km.mu` (relay-core ddeb3b0; before it, the read came first: mutant `reload-outside-lock`) |
| `Apply(m, n, a)` | `KeyManager.Reload`: the store swapped to what was read (machines not read revoked, `OnRevoke`), records renamed |
| `Refuse` | `KeyManager.Reload`: a read that does not load, or changes a kept machine's account, changes nothing |
| `MintCode(c, n, j)` | `KeyManager.MintCode` (`nfltr-relay machines code`; the self-hosted relay's first start for `admin`: `admin-enrol-code`) |
| `Enrol(c, m, k, n)` | `KeyManager.EnrolNamed` (n the name asked for, else the code's; `KeyManager.Enrol` asks for none) (the relay's enrol route: the code's file removed, the machine's `spki:` line written, the CA signs) |
| `Reissue(m, k)` | `KeyManager.Rebind` (the reissue route: renew, or rotate to a new key's `spki:`) |

`Owner(m)` is `Provider.Authenticate`'s owner (`Machine.AccountOf`) and
`Resolve(c, n)` is `Policy.ResolveMachine` (`Store.resolve`). Invariants
(`make spec`): `AccountStable` (a machine's account never changes after
enrolment), `AccountRooted` (every account is the id of a machine
enrolled as its own), `NamesUnique` (per account, among live machines),
`SameAccountReaches` (one owner exactly for one account),
`ResolveOwnAccount` (a name resolves to at most one machine, of the
caller's account), `EnrolCodeSingleUse`, `CertBoundToLine` (a certificate
authenticates only its live machine's current key: neither a revoked line
nor a rotated-away key admits it) and `EnrolledAsCoded` (the code's
account, or its own). A machine may ask for its name at enrolment
(`KeyManager.EnrolNamed`): `NamesUnique` holds for that name as for the
code's. `KeyAccount.cfg` (3 ids, 2 names, 3 codes, 1 key:
1,027,969 states (206,568 distinct), `COVERAGE=1` takes every action) checks
the accounts; `KeyAccountCert.cfg` (3 ids, 2 names, 1 code, 2 keys: 255
states (99 distinct), every action taken) the certificates. Mutants
(`make spec-mutants`), each caught: on `KeyAccount.cfg` `revoke-reassigns`
(the first machine's revoke orphaning the others), `reload-account` (a
reload changing an account), `owner-own-id` (every line its own account:
the key file before it held accounts), `resolve-global` (a name looked up across
accounts), `code-dup-name`, `requested-name-unchecked` (the code's name
checked free instead of the name the machine asked for at enrolment),
`reload-outside-lock` (a reload's read before
the key manager's lock: an `Enrol` between its read and its apply, and the
apply revoked the machine just enrolled; nfltr
`TestOrgNameIsTheAccountMachineName` under load, guard
`TestReloadDuringEnrolRevokesNothing`, caught by
`ReloadRevokesNoEnrolled`: a machine leaves the file only by a revoke); on `KeyAccountCert.cfg` `code-reuse`,
`cert-after-revoke`, `cert-any-key`, `code-join-outside` (`--account`
naming a machine the file does not hold). Witnesses, each violated:
`WitnessOutlivesFirst` (two machines of an account whose first machine was
revoked), `WitnessNameReused` (a revoked machine's name taken again in its
account at once), `WitnessNameInTwoAccounts`, `WitnessCodeJoins`, `WitnessRevokedDuringReload`
(`KeyAccount.cfg`); `WitnessRotatedAway`, `WitnessCertOfRevoked`
(`KeyAccountCert.cfg`). Tests: keyfile `TestKeyFileAccounts`,
`TestLoadRefuses`, `TestEnrolCodeSingleUse`, `TestCertBoundToLine`,
`TestCodeJoinsAccount`, `TestTokenIsNotACredential` (no token
authenticates, not even a machine's public key DER).

**The admin's sign-in** (.
`SignIn(t, m,
k)`: on a relay run with `--sign-in`, the enrol route takes an ID token `t`
instead of a code; `t` is `<<relay, key>>` as the relay sees it (`"me"`:
its IdP's `iss`, its client id in `aud`, the admin e-mail, a good signature
and times; `"other"`: any of those fails; the key its nonce names, `None`
for none). With `t` for this relay and naming the CSR's key `k`, the relay
spends the first start's admin code (`AdminCode`, for `Admin` in its own
account) for `k`, as `Enrol`. `members` is the organisation's membership:
the root's (nfltr `spec/identity`), which no action here changes.
Invariants: `SignInForThisRelay`, `SignInBoundKey` (the machine's line
binds the key the token's nonce names), `SignInOnce` (one machine, so a
replay admits no second key), `SignInGrantsNoMembership`.
`KeyAccountSignIn.cfg` (3 ids, 2 names, 2 codes, 2 keys, the 6 tokens:
318,550 states (70,998 distinct), `COVERAGE=1` takes every action).
Mutants: `signin-other-relay` (no `iss`/`aud` check), `signin-no-key` (a
nonce naming no key taken), `signin-replay` (the sign-in mints its own
admin code each time; caught by `EnrolCodeSingleUse` and, without it, by
`SignInOnce`), `signin-grants-org` (the sign-in makes a member). Witnesses
`WitnessSignedIn`, `WitnessSignedInRotated`. The sign-in's spend is
`KeyManager.Enrol`, so its trace line is an `Enrol` (accepted as one).

| action | Go |
|---|---|
| `EnrolBy(c, m, k, n, reuse)` | `Enrol`'s step, named n (asked for, else the code's), with the code's reuse as a parameter (`Enrol`: mutant `code-reuse`; `SignIn`: mutant `signin-replay`), `KeyManager.Enrol` |
| `SignIn(t, m, k)` | The relay server's `internal/adapters/inbound/relay/keyfile_signin.go` (the enrol route with `token`: `provider/oidc` verifies `t`, `appenrol.CheckNonce` the key, then `KeyManager.Enrol` with `admin-enrol-code`) |

| assumption | source |
|---|---|
| An ID token's signature, `iss`, `aud` and times are the IdP's: only it holds the JWKS's private keys | OpenID Connect Core 1.0, "ID Token Validation" |
| The nonce is copied into the ID token unchanged | OpenID Connect Core 1.0, "ID Token" (`nonce`) and "Authentication Request" |
| A CSR's signature shows its sender holds the key | RFC 2986 §3 |
| The clock is within a minute (the token's `exp`) | `provider/oidc` `ClockSkew` |

### KeyAccount traces

`make spec-traces` (and `scripts/spec.sh katraces` alone, minutes: one
TLC run per trace) runs the keyfile tests with `-tags relaytrace`
(`KEYACCOUNT_TESTS`, default all): `keyfile` (`trace_on.go`) writes one
store's steps to `keyaccount-<n>.ndjson`: Load (a line the file held at
start, with its key, or one an edit of the file added: a reload's new
line), LoadCode (a code minted before the start and not spent), Revoke, MintCode, Enrol (with the account and name the machine
got), Reissue, Auth (the provider's answer for a certificate that chains
to the CA). A reload's `ReadFile` and `Apply` are not traced: under the
lock they are one step of the store, recorded as its effects (a Load per
new line, a Revoke per line gone). A Generate line (a key line's, gone with the key cut) is an
unknown step and refused. A step that changes the store is
written under its write lock and an Auth under its read lock, inside the
step. `TraceKeyAccount.tla` (`TraceKeyAccountLog.tla`) checks each with
`TypeOK` and every invariant above; an Auth that admits needs a
certificate the CA signed (Enrol, Reissue or a Load). Not modelled, so
not traced: a line rekeyed by a file edit (outside the model). Rejected
fixtures (`spec/testdata/reject-keyaccount-*`), one
per invariant the new actions guard and one unknown step: a code used
twice (also one a restart found), a certificate after its revoke, a rotated-away key, an enrol
outside the code's account, a name twice in an account.

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Revoke`, the line's account | `keyfile/keymanager.go`, `keyfile/store.go` |
| `ReadFile`, `Apply`, `Refuse` | `keyfile/keyfile_reload.go` |
| `Owner`, `Resolve` | `keyfile/provider.go` |
| `MintCode`, `Enrol`, `Reissue`, `Authenticates` | `keyfile/machine_cert.go` |
| the recorder | `keyfile/trace_on.go`, `keyfile/trace.go` |
| the trace check | `spec/TraceKeyAccount.tla` |

## AccountLimit.tla: an account's own connection limits

`AccountLimit.tla` models one relay replica's limiter of visitor
connections per account (`platform/connlimit` `Accounts`), past
the per-source flood floor (`connlimit.Wrap`): once an E2EE share's agent's
owner is known, a connection counts against that account in total and
against (account, source address): open connections and a token bucket of
new ones, under the limits of the plan revision the replica holds. The plan
is one value in the accounts store (the relay server's global settings); a
change is a new revision that the replica applies when the accounts
journal says so (the relay server's `spec/Journal.tla` bounds when). Counts are
per replica, in memory; a replica is modelled alone, as two replicas are
two copies of this model sharing only the plan.

| action | Go |
|---|---|
| `ChangePlan(p)` | the accounts service saves the global settings' `conn_limits` (the relay server's `UpsertGlobalSettings`, `GlobalSettingsChanged`) |
| `Apply` | The relay server's `reloadGlobalSettings` -> `Accounts.SetPlan` |
| `Refill(a)`, `RefillSource(k)` | time passing in a `rate.Limiter` (`platform/ratelimit`) |
| `Admit(a, s)` | `Accounts.Admit` admitting (`TCPDispatcher.AdmitVisitor` from `frontend/sni` `routeE2EE`); `Limiter.Ready` gives a bucket the held plan's rate and burst first |
| `AdmitControl(a, s)` | `Accounts.AdmitSpare` admitting: a direct path's control session (`pb.TCPData.nf1_control`), which may come before the session it is for (`frontend/connect` `serveNF1Session`: its opens, its address's limits; `TCPDispatcher.AdmitControl`) |
| `Count(a, s)` | the counting both admissions share (`Accounts.admit`) |
| `Refuse(a, s)` | `Accounts.Admit` refusing: `refuseTLS` (a TLS alert), `VisitorRefused` |
| `Close(a, s)` | the release `Admit` returned (`sync.OnceFunc`), deferred in `routeE2EE` |

Invariants (`AccountLimit.cfg`, `make spec`: 2 accounts behind 1 source,
limits 1..2, 2 revisions: 1,306,766 states (175,146 distinct), 6 s;
`COVERAGE=1` takes every action; `Refuse` only stutters in the correct
model): `LimitHolds` (every admission is within the held revision's
limits: open per account, open per account and source, both buckets),
`NoAccountStarvesAnother` (a refusal is explained by the refused account's
own counts), `ControlLeavesRoom` (right after a control session is admitted
a session of the same account and source still is), `ControlLeavesHalf`
(right after one, at least half of each burst is left: control sessions
spend only its first half), `CountsMatch` (the limiter's counts are the
live connections). `AccountLimitBurst.cfg` checks the same with 1 account,
2 sources and limits 3..4 (567,996 states, 90,108 distinct, 4 s): at a
burst of 2, half of it and one token are the same.
Liveness (`AccountLimitLive.cfg`, `make spec-liveness`): `PlanReaches`
(every revision is applied, under weak fairness of `Apply`). Mutants
(`make spec-mutants`), each caught: `count-by-ip-only` (the per-source key
without the account: `NoAccountStarvesAnother`), `cache-stale-plan` (a
bucket keeps the burst it was made with: `LimitHolds`), `release-twice`
(a second Close releases again: `CountsMatch`), `control-takes-last` (a
control session admitted as a session is: `ControlLeavesRoom`; the first
session of an address with one place was refused for its own direct path),
`control-leaves-one` (a control session leaves one token, not half of the
burst: `ControlLeavesHalf` in `AccountLimitBurst.cfg`; ten visitors of one
address at once spent its burst of 20 on their control sessions, and the
tenth was refused).
Witnesses, each violated:
`WitnessRefused`, `WitnessLowered` (a plan lowered under more open
connections than its new limit: they stay), `WitnessShared` (both
accounts' visitors behind one address at once), `WitnessControl` (a control
session is admitted). Tests: `connlimit`
`TestAccountsOpenLimits`, `TestAccountsNoAccountStarvesAnother`,
`TestAccountsPlanReachesBuckets`, `TestAccountsRefusalSpendsNothing`,
`TestAccountsSpareLeavesRoom`, `TestAccountsSpareLeavesHalfTheBurst`;
`relaycoretest` `TestNF1ControlLeavesTheSessionItsPlace` (every count an nf1
open meets), `TestNF1CrowdKeepsHalfTheBurst` (every rate);
`core/session` `TestAdmitVisitorCountsTheAgentsAccount`. No trace recorder
yet (each `Admit` and release is one step under one mutex of one process;
open item).

Environment assumptions:

| assumption | source |
|---|---|
| a `rate.Limiter` whose burst is lowered caps its tokens at the new burst at its next read | golang.org/x/time/rate `advance` (`tokens > burst`) |
| `sync.OnceFunc` runs its function once however often called | Go `sync` docs |
| the global settings change reaches every replica (journal poll, bus, the service's POST) | The relay server's `spec/Journal.tla` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Admit`, `AdmitControl`, `Refuse`, `Close`, `Apply` (`SetPlan`) | `platform/connlimit/account.go` |
| a bucket's limits replaced (`Ready`) | `platform/ratelimit/ratelimit.go` |
| `AdmitVisitor`, `AdmitControl`, the account | `core/session/visitors.go` |
| the refusal at the share | `frontend/sni/gate.go` |

## Failover.tla: an agent and its clients with several relays

`Failover.tla` is a design (.
The endpoint's half is
code (`Accept`, the Welcome's `relay_id`, and
its recorder, code map below); the agent's and the client's are not yet
(the Go column names what is to be written), and
no `TraceFailover.tla` checks the recorder yet. It is here because relay-core owns what the
design rests on: the directory record a connect claims (`Directory.tla`'s
guarantees: the newest claim wins, an older session's renewal yields), the
connect's admission, where an endpoint's ingress routes an open
(`dispatcherURL`, the replica link), and the share gate; the agent's and
the client's halves are github.com/nfltr/nfltr/relay `client/agent` and
`client/rpcclient`, modelled here as `Move.tla` and `Handoff.tla` model
theirs.

The topology is fixed: the list `a, b1, b2`, where `a` is an independent
relay (cluster A, nothing shared) and `b1`, `b2` are two endpoints of one
relay (cluster B: replicas or regions sharing one directory). The agent
learns an endpoint's relay from its Welcome (`relay_id`). It dials one
endpoint at a time; each connect names the relays it holds links to, and
an endpoint of a named relay refuses (`ALREADY_ATTACHED`) before it claims
anything. Faults (at most `MaxFaults`): an endpoint crashes (its record
stays until `Lapse`) and restarts, or the agent's path to it breaks while
clients still reach it (`Cut`, `Heal`). A client session walks the list:
`Skip` (unreachable before sending), `Send`, `Arrive` (no route: a typed
NOT_FOUND, next entry; a delivering link: the agent runs it; a stale
registration or a dead endpoint: swallowed), `Answer`, `Timeout` (no
answer is coming: reported unknown, never resent), `Rewalk` or `HoldEnds`
after a full walk. One share, issued by cluster B (`Share = TRUE`).

| action | Go |
|---|---|
| `Dial(e)`, `DialFails(e)` | relay `client/agent` relay dialer: one connect in flight, `x-nfltr-agent-relays` naming the relay ids held |
| `Detect(e)` | the agent's link liveness (`agentwire` Liveness presets), or the relay's end of the stream |
| `Accept(e)` | `core/session` connect admission: refuse `ERROR_REASON_ALREADY_ATTACHED` when the header names this relay's id, else `ClaimSession` and register; `Welcome.relay_id` |
| `Notice(e)` | the session watch ending a stale session: liveness timeout, or renewal `ErrSuperseded` (`Directory.tla` `Renew`), `DeleteSession` of its own record |
| `Lapse(c)` | the record's TTL (`Directory.tla` `Expire`) |
| `Crash(e)`, `Restart(e)`, `Cut(e)`, `Heal(e)` | the environment |
| `Skip(s)`, `Send(s)`, `Arrive(s)`, `Answer(s)`, `Timeout(s)`, `Rewalk(s)`, `HoldEnds(s)` | relay `client/rpcclient` data-connection open walk (nfltr `transportcli` dial, mappings, `tcp-connect`), `frontend` routing (`dispatcherURL`) |
| `Visit(e)`, `Revoke` | the share gate (the relay server shares) |

Invariants (`Failover.cfg`, one session, two faults, `make spec`: 712,785
states (159,931 distinct), depth 25, 38 s at load 4, 4 min at load 80;
`FailoverShare.cfg`, the share, no sessions: 206,961 (45,028), depth 20,
20 s; `COVERAGE=1` takes every action across the two: `Failover.cfg` all
but `Visit` and `Revoke`, `FailoverShare.cfg` all but the session's): `OneLinkPerCluster` (no split
brain: at most one up link per relay), `RecordFollowsAgent` (a relay's
record names every link of the agent that delivers: no lost handover),
`RunOnce` (no open run twice), `NotFoundTrue` (a `not_found` session was
never run and every entry of its last walk refused it or was unreachable),
`OpenedRan`, `ShareOneCluster` and `RevokedNotServed` (the share served by
its issuing relay only, never after its revocation). Liveness
(`FailoverLive.cfg`, `make spec-liveness`, the same 159,931 distinct
states, 8 min at load 80): `Reattaches` (once the faults
are over the agent holds a link to every relay it can reach), `StaleEnds`
(no stale registration outlives its link), `Settles` (every session ends
opened or reported: none lost silently).

Mutants (`make spec-mutants`), each caught: `failover:parallel-connect`
(duplicate registration: connects in flight together, each naming only
the relays already up), `failover:claim-before-dedupe` (the endpoint
claims the record, then refuses), `failover:renew-overwrites` (lost
handover: the left endpoint's renewal writes the record back),
`failover:stale-alt` (lost handover: an endpoint once refused as an
alternate is never dialled again, caught by `Reattaches`),
`failover:share-everywhere` (two relays serving one share),
`failover:retry-ambiguous` (an unanswered open sent to the next relay:
run twice), `failover:first-only` (reported `not_found` after the first
relay's refusal); 7 mutants and 8 witnesses: about 8 min at load 80
(`MUTANTS=failover`). Witnesses, each violated: `WitnessRefused`,
`WitnessHandover` (the agent on b2 while b1 still holds its stale
registration), `WitnessReturn` (back on b1 after it once refused as an
alternate), `WitnessRevoked`, `WitnessWalk` (opened after the first entry
refused), `WitnessAmbiguous` (reported unknown after the agent ran it),
`WitnessStale` (an open swallowed by a live endpoint's stale
registration), `WitnessNotFound`.

What modelling it settled (each now a rule of the design doc): the
endpoint cannot refuse a second session it sees in its own directory (it
cannot tell a stale one from a live one, and failover needs the newest
claim to win), so the agent names its relays; the connect check must come
before the claim; the agent must not dial in parallel while an endpoint's
relay is unknown; alternates are skipped only while their relay's link is
up; either side's liveness may pass first, and the relay's end of a
session must reach the agent (a link the relay ended delivers nothing,
`Detect` on `~reg`), else after a healed partition the agent holds a link
the relay no longer routes to (the first check's counterexample).

Environment assumptions:

| assumption | source |
|---|---|
| a cluster's directory: the newest claim names the record, an older session's renewal yields, a record goes with its own session's end or its TTL | `Directory.tla` (here) |
| an endpoint's id and certificate are authenticated by the entry's key and pin, so a relay cannot claim another's id | `nfltr/nfltr docs/guides/self-hosted-relay-identity.md` |
| an open is answered at most once, by the agent or by the hop that refused it | nfltr `docs/guides/connect-sidecar.md` ("The open is answered before any byte"), link chaining |
| a client reaches every live endpoint (client-side partitions are `Skip`'s unreachable) | modelling choice |

`Accept` assumes every endpoint of a cluster reports one id: the
directory's (`directory.RelayID`, one key written once with SET NX). A
store that loses its records (`Directory.tla` `StoreLoss`, not modelled
here) loses the id too, and a replica that starts after that reads a new
one: until the old ones restart, the cluster has two ids and an agent may
hold a link through each. A move's reconnect (`Move.tla`) is a connect of
the agent's link to this cluster: the agent must not name the cluster it
moves within, or the new endpoint refuses it.

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Accept`: the refusal before any claim (`refuseAttached`), called first by every connect | `core/session/connect_attached.go`, `dispatcher_subscribe.go`, `dispatcher_grpc.go`, `dispatcher_tcp.go` |
| `Accept`'s `known'`: the Welcome's `relay_id` | `core/directory/relay_id.go`, `grpcfactory/client_streams.go` |
| the recorder of `Accept` (`accept`, `refuse`; for the traces) | `core/session/trace_failover_on.go` |
| `Dial`, `DialFails`, `Detect` | `relay:client/agent` |

## Takeover.tla: a second registration of an agent ID

`Takeover.tla` models the processes that register one agent ID (`nfltr up`,
`nfltr cat serve`) and the rule for a second one. The relay's half is the
existing rule: another credential is refused (`AlreadyExists`); the same
credential takes the agent over, newest wins, and the replaced stream is
told (`errReplacedSessionStatus`, which the client SDK classes as final,
`connend.FatalReplaced`). The relay cannot refuse the same credential: it
cannot tell a live holder from one that died unseen (a reboot, a lost
network) until liveness ends its session, so refusing there refuses the
restart (mutant `relay-refuses`). The machine can: the client holds a
machine-local lock of (relay, agent) while it serves, which the kernel
releases however the process ends, so a second process on the machine is
refused at start naming the holder, unless it passes `--replace`; then it
registers, the relay replaces and tells the first, and the newcomer takes
the lock once the first is gone. The client half is in nfltr
(`cmd/nfltr/internal/upcli`, `agent_hold.go`: `nfltr up` and `nfltr cat
serve` both take it in `upcli.Run`).

| action | Go |
|---|---|
| `Start(p, r)` | nfltr `upcli` `holdAgent` (`filelock.TryLock`; `--replace`: `filelock.Lock` in the background) |
| `Connect(p)` | `Dispatcher.takeOverSession` (ConnectHTTP), the AgentTunnel replace in `dispatcher_grpc.go`, the replaced TCP stream in `dispatcher_tcp_streams.go`; `AlreadyExists` for another credential |
| `Notice(p)` | the replaced stream's `errReplacedSessionStatus`; the client's `connend.FatalReplaced`, nfltr `cat serve` exit 13 |
| `Acquire(p)` | the `--replace` process's background `filelock.Lock` returning |
| `Stop(p)` | Ctrl+C: the session's end and `DeregisterAgent` (`ConnectHTTP`'s teardown) |
| `Crash(p)` | the process dies; the kernel releases its `flock` |
| `Detect` | the agent link's or stream's liveness ending the session of a holder that died or lost its connection |
| `Restart(p)` | a supervisor (systemd, launchd) starting the process again |
| `OpenStream` | a client's session reaching the agent's newest connection (`TCPDispatcher.agentStream`) |
| `GoDirect` | relay client `agent` direct paths: the session moves to a direct path, its relayed stream ends |
| `LoseConn(p)` | a relay connection ends, of an agent that serves or one that drains |
| `Reconnect(p)`, `ReconnectRefused(p)` | an agent that serves dials again (relay client `agent` `connectOnce`), naming its process and that a relay took it before; `ConnectHTTP` asks the directory whether another process was taken as new since |
| `Redial(p)` | a draining agent dials a connection that registers its instance and nothing else |
| `Exit(p)` | a draining process is killed |
| `Gone(p)` | the part `Exit` and `Crash` share: the process's relay connections and its end of a stream are gone with it, and nothing tells the client |
| `DirectLost`, `Reattach` | relay client `agent` `direct_client.go` (lost, moveRelayed), `direct_server.go` (reattach); `core/session` `instances.go` routes the open |
| `AnswerGone`, `GiveUp` | `core/session` `instances.go`; relay client `agent` `direct_client.go` ends the session after a grace of such answers |
| `Misroute(p)` | a lying relay; `direct_server.go` refuses a token it does not know |
| `EndStream` | the session's end; a replaced holder's connection then closes (relay client `move.go` `waitIdle`) |

Invariants (`Takeover.cfg`, `make spec`: two processes with one credential
on one machine, one with another credential on another; 905,499 distinct
states, 33 s at two workers; `COVERAGE=1` takes every action):
`NoSilentReplace` (a process that believes it serves is the one dials
reach, or its replaced notice is on its way, or it has no relay connection
and hears it at its next dial), `DuplicateRefused` (two live processes of one machine never
both register without `--replace`), `NoFalseRefusal` (a restart after an
unseen death is never refused for its dead predecessor's session),
`LockLive` (the lock names a live process). Liveness (`TakeoverLive.cfg`,
`LiveSpec`: weak fairness on the replaced process's `Notice` and on a
serving one's `Reconnect`; in `make spec`; no client's stream,
which changes none of its steps: 26,239 distinct states, 3 s):
`ReplacedExits` (a replaced process stops serving, also one whose notice was
lost with its connection), caught on `notice-ignored` and
`newest-dial-wins`. Mutants (`make spec-mutants`), each
caught: `silent-replace` (the relay does not tell the replaced stream:
`NoSilentReplace`), `notice-ignored` (the client redials on the notice:
`NoSilentReplace`), `no-lock` (no local check, the finding:
`DuplicateRefused`), `relay-refuses` (the relay refuses the same credential
while it holds a session: `NoFalseRefusal`). Witnesses, each violated:
`WitnessRefused`, `WitnessReplaced`, `WitnessOtherCred`,
`WitnessStaleTakeover` (a restart takes over its dead predecessor's
session), `WitnessMissed` (a process hears at its next dial that it was
replaced).

Re-attach (nfltr's `TestOrgTakeoverKeepsOpenStream` under a lost direct
path). Every agent process makes a random 128-bit instance id at start,
registers it on its relay connections and tells it to the client inside the
session's own encryption. A re-attach's open names it: the relay routes the
open to that instance or answers "gone" at once. The id routes and
authorises nothing: the relay checks that the instance serves the agent or
the address the open is for, and the process that answers still wants the
session's token inside its own TLS. A share's session, and one of an address
served with no account, tells no id: one process serves a share, so its
re-attach goes where any open does, and nothing re-attaches the other
(relay client `agent` `DirectClient.StartUntold`, `TestShareSessionTellsNoInstance`).
An organisation session's ends agree in their TLS whether the id is told
(`InstanceALPNSuffix`), and one with an end of the release before has none.
Who makes them agree on none gains nothing: the id is a route, no authority,
and without it a re-attach goes where any open does.

- `ReattachReachesHolder`: one open reaches a holder whose relay connection
  is up, and an honest relay ends no stream whose holder lives. Mutants:
  `route-to-newest` (the open goes to the agent's newest connection),
  `close-idle` (a replaced process counts only relayed sessions, so with a
  stream on a direct path it lets its relay connection go), `redial-unnamed`
  (a connection dialled during the drain does not register the instance),
  `gone-final` (the first "gone" ends the stream, while its holder is
  dialling the relay again).
- `GoneEndsPromptly`: a stream whose holder is gone ends after `Grace`
  answers. Mutant: `gone-stalls` (the client goes on as if it had no answer).
- `OnlyTheHolder`: no other process is ever at the stream's other end, also
  when the relay lies (`Misroute`). Mutant: `accept-unknown`.
- `NameStaysWithNewest`: the agent's name is the newest process's (of its
  credential) or nobody's. A replaced process that dials the relay again in its drain
  registers its instance alone (mutant `redial-takes-name`), and one that
  never heard that it was replaced gets that word at its next dial, not the
  name (mutant `newest-dial-wins`, the code before).

A notice that is lost. A process whose relay connection ended before the
takeover, or with the notice in flight, hears nothing. It dials again to go
on under its name, and the last dial had it: the new process was then the
replaced one, and exited. The relay cannot tell a live holder from one that
died unseen, so it goes on taking every new process. It can tell a dial that
is no new process: the agent says so (`agentwire.ReconnectKey`), beside the
random instance of its process (`x-agent-instance`, as an AgentTunnel's).
The directory keeps, for each agent and credential, the last process the
relay took as new (`directory.ProcessIndex`: a hash of its instance and the
place of its session in the agent's order), and the relay answers another
one's reconnect with `errReplacedSessionStatus`. A process of another
credential takes nobody over, so it is no reason for that answer. The process then drains what it holds, as
one told in time. What this does not cover:

- An agent, or a relay, of a version before this sends no process, or looks
  at none: the last dial has the name, as before.
- The record is as lasting as the directory. A single relay keeps it in
  memory: after its restart the first reconnects are taken as before, the
  last one wins, and the record starts again with the next new process.
  Replicas share it, so a reconnect that reaches another replica is refused
  as on the same one.
- The look at the record and the claim of the name are one step in the model.
  On one replica they are (`beginConnect`); a new process's claim on another
  replica can fall between them, some milliseconds, and the reconnect then
  wins as before.

"Gone" is the relay's word, not the machine's: a relay that lies ends a
stream it could as well have cut, and no other process gets it. The client
reports it as the relay's word, apart from the machine's own refusal.
Witnesses: `WitnessReattachOlder` (a re-attach reaches a replaced holder),
`WitnessRedialled` (a holder dialled again between two asks), `WitnessGone`,
`WitnessMisrouted`. Tests of the re-attach: `relaycoretest`
`TestReattachReachesItsProcess` and `TestReattachReachesItsProcessNF1` (the
two ends and the relays, on one replica and on two), `core/session`
`TestInstanceOpensOnlyItsAgent`, `TestInstanceIsForASessionsOpens`,
`TestDrainingProcessTakesOnlyItsSessions`,
`TestInstanceRecordOutlivesItsTTL`, `core/directory` `TestInstanceIndex`,
relay client `agent` `TestRelaySaysTheHolderIsGone`,
`TestDrainingProcessStaysInReach`. Tests of the takeover: `core/session`
`TestAgentTunnelReconnectOfTheSameProcessIsNotATakeover`,
`TestTCPTakeoverOnAnotherReplicaLetsOpenSessionsFinish`,
`TestConnectHTTPTakeover`; nfltr `upcli` `TestUpRefusesASecondHolder`,
`TestHeldExit`, `catcli` `TestServeRefusesASecondHolder`.

Traces (`make spec-traces`): the relay's half.
`core/session/trace_takeover_on.go` (`-tags relaytrace`) writes, per agent
ID of a dispatcher, `takeover-<agent>-<n>.ndjson`: each `ConnectHTTP` is a
process; its takeover decision in `takeOverSession` (`Connect`, or
`Refuse` for another credential, naming the session it replaces or is
refused for) and its end (`Notice` when replaced, else `End`) are one line
each, written under one lock with the change they record (the load of
the live session; its removal), so the file's order is theirs.
`spec/TraceTakeover.tla` checks each against `Takeover` with every
invariant: `Connect`, `Notice`, `Stop` and the refusing `Connect` are
logged; a process's `Start` (the machine lock) is not, and TLC takes it
before the process's first line on a machine of its own (the relay sees no
machines). `TestConnectHTTPTakeover` takes every logged step; every other
`ConnectHTTP` of the trace run is checked too. Rejected fixtures
(`spec/testdata/reject-takeover-*.ndjson`): `silent-replace` (a session
taken over without naming the live one: `NoSilentReplace`'s bug),
`relay-refuses` (the same credential refused: `NoFalseRefusal`'s bug),
`notice-untold` (a replaced notice no takeover sent). Open: the client's
half (`Start`, `Acquire`, and so `DuplicateRefused`, `LockLive` on real
machines) is not recorded; nfltr's lock tests check it, a recorder there
would merge with this one by vector clock.

Environment assumptions:

| assumption | source |
|---|---|
| a `flock` lock is released when its process ends, however it ends | flock(2); Windows `LockFileEx`: released when the handle closes at process exit |
| a dead holder's session ends once liveness notices | `Handoff.tla` (the agent link's liveness), `Directory.tla` (a record's TTL) |
| the replaced stream's status reaches its client unless the client is gone | gRPC stream status semantics |
| a holder that can reach the relay dials again within the client's grace for "gone" (`GiveUp`) | relay client `agent`: a draining process's redial delay is bounded below the grace; a serving one's first redials are (`relayoutage.RedialDelay`), and one that cannot reach the relay for longer loses its sessions to the grace |
| a silent holder's registration ends with its relay connection | the relay's keepalive; until then an open that names it has no answer, and the client's own bound ends the stream |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Connect`: same credential takes over, another refused; one step, so connections of an agent are set up one at a time (`beginConnect`) | `core/session/dispatcher_session_takeover.go` |
| `Connect`, `Notice`: the AgentTunnel replace | `core/session/dispatcher_grpc.go` |
| `Notice`: the replaced TCP stream | `core/session/dispatcher_tcp_streams.go` |
| `Reattach`, `AnswerGone`, `Redial`: an open that names an instance; a connection for an instance alone | `core/session/instances.go` |
| `Reconnect`: the last process taken as new | `core/directory/process_index.go` |
| `Connect`, `Reconnect`, `Notice`, `Stop`: `ConnectHTTP`'s takeover and teardown, traced | `core/session/dispatcher_subscribe.go`, `core/session/trace_takeover_on.go` |

## AgentReplace.tla: which stream a new session takes while an agent's connection is replaced

`AgentReplace.tla` ( found by
a sibling audit of agent routing) models the connections of one agent ID on one
relay, each one relay SDK `connectOnce` carrying its connection id
(`x-nfltr-conn`) on its `ConnectHTTP` and primary `ConnectTCP` streams,
which reach the relay in either order, and the stream every new session
takes (all callers choose it in `agentStreamOrSignal`: onward, shares, SNI
E2EE, A2A, `DialHTTP`, `ServeLinkTCP`, nf1, `attach`'s re-pick: one
`Open`). The rule: a commit (Takeover.tla's `Connect`) makes the
connection current and yields the replaced connection's primaries; only a
primary of the current connection takes new sessions; with none (the
window) the open waits for the next registration, bounded, then answers
offline; a replaced connection's late `ConnectTCP` is refused. The design
is specified before its code.

| action | Go |
|---|---|
| `Start(c)` | relay client `client/agent` `connectOnce` (a fresh connection id) |
| `Connect(c)` | `Dispatcher.takeOverSession`'s commit: the connection becomes current, the replaced one's primaries `TCPDispatcher.yield` |
| `Register(c)` | `TCPDispatcher.RegisterStream`, `enterRotation`; a replaced id refused with `errReplacedSessionStatus` |
| `Stop(c)` | the client's close: Ctrl+C, or the replaced client once its sessions ended (`connend.FatalReplaced`) |
| `Die(c)` | the client dies unseen |
| `Detect(c)` | the stream's liveness (`DeadAfter`) |
| `RelayEnd(c)` | a yielded primary's end: once idle or at `keepReplaced` (`sendLoop`; how long: `ReplacedDrain.tla`) |
| `Clear` | the agent's per-connection entry dropped once it has no stream and no `ConnectHTTP` here |
| `Open` | a new session's open, every caller class |
| `Place(c)` | `agentStreamOrSignal` returning a stream, `attach` |
| `Wait` | `streamFor`'s `waitAgentStream` (the registration signal) |
| `Timeout` | its bound, `agentStreamWait`: the dial fails offline (`DialError`) |
| `Reset` | the open's answer went back |

Invariants (`AgentReplace.cfg`, `make spec`: three connections; 39,626
distinct states, about 1.5 min at load 23; `COVERAGE=1` takes every
action): `PlaceCurrent` (a new session reaches only the current
connection's stream; before the agent's first commit here, a connection no
commit replaced), `CurrentNotYielded`, `NoFalseOffline` (an open answers
offline only when no live connection of the agent was coming),
`UpIsCurrent`. Liveness (`AgentReplaceLive.cfg`, `make spec-liveness`):
`OpenAnswers`, `ReplacedEnds` (a replaced connection's streams end, its
client obeying its notice or not). Mutants (`make spec-mutants`), each
caught: `route-by-id` (the code before: the agent ID's newest primary,
`PlaceCurrent`), `no-wait` (the window answered offline at once,
`NoFalseOffline`), `yield-all` (a commit yields a newer connection's early
stream too, `CurrentNotYielded`), `no-yield` and `late-old-kept` (a
replaced primary never ended by the relay, a replaced connection's late
`ConnectTCP` kept: `ReplacedEnds`). Witnesses, each violated:
`WitnessWindow`, `WitnessEarly` (a stream registered before its
connection's commit), `WitnessLateRefused`, `WitnessOffline`,
`WitnessServedAfterReplace`, `WitnessCleared`. A client below generation 4
sends no id: its connections are one connection here, today's routing.
Open: the code and its trace recorder (
`trace_agentreplace_on.go`, `spec/TraceAgentReplace.tla`).

Environment assumptions:

| assumption | source |
|---|---|
| both streams of one connection reach the same relay | one `grpc.ClientConn`, one HTTP/2 connection; the load balancers balance connections, not streams |
| a live connection's streams complete within `agentStreamWait` of its commit (`Timeout` waits for no pending one) | the time between two streams of one connection |
| the primary `ConnectTCP`'s context derives from the `ConnectHTTP` one (the same id) | relay `client/agent` `runWithReconnect` |
| a stream that ends resets the sessions it carries | `AgentLink.tla` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Connect`: the commit | `core/session/dispatcher_session_takeover.go` |
| `Register`, `Place`, `RelayEnd`: the rotation, the stream choice, the yield | `core/session/dispatcher_tcp_streams.go` |
| `Register`: the primary `ConnectTCP` | `core/session/dispatcher_tcp.go` |
| `Place`: an nf1 open's choice | `core/session/nf1.go` |

## HTTPPool.tla: the HTTP keep-alive pool to an agent

`HTTPPool.tla` models the
relay's keep-alive pool of HTTP sessions to one agent (`agentHTTP`'s
`http.Transport`, `frontend/http/agent_http_link.go`) against what the
directory names for the agent: its current primary stream
(`TCPDispatcher.Streams`) and that primary's agent-link connections. The
finding: after the agent replaced its QUIC connection (a closed socket, a
partition) or its primary (a restart, a takeover), the pool, one per agent,
kept writing requests on sessions of the old connection, which the relay
held open until its liveness (`DeadAfter`, 15 s) or, for a live old
process, for as long as requests kept the sessions busy.

The design: (1) the pool's key is the agent's route, its current primary's
number (`HTTPRoute`), read with the routing under `d.Mu`: a session of a
primary that is no longer current is never taken again; (2) a session that
rides another route than its key's (the dial raced a primary's change) is
closed after its request (`agentHTTP.ServeHTTP`), never pooled; (3) a QUIC
connection bound with a token retires the token's other QUIC connections
(`agentLink.bind` closes them, their sessions with them, pooled ones
included): the agent's quiclink Node holds one connection to its relay and
dials another only once its own is unusable, so the old one is dead on the
agent's side. A TCP bind retires nothing: a token's link/TCP connections
grow side by side. A relay draining retires nothing (its connections finish
to the drain deadline). No timer: the directory's change drives all three.

| action | Go |
|---|---|
| `Register(g)`, `Changed` | `RegisterStream` -> `enterRotation`: a newer primary is `Streams[agent]`, its route `tcpAgentStream.route` |
| `PrimEnd(g)` | `unregister` -> `leaveRotationLocked` (the latest primary left takes its place); its link's connections in their resume grace (`Handoff.tla`) |
| `Bind(c, g, t)`, `CloseSess` | `agentLink.bind` (link/TCP `ServedPeer`, QUIC `quicPeer`): a QUIC bind closes the token's other QUIC connections; `unbind` follows their end |
| `Lose(c)` | the agent's end of a connection goes unseen (a closed socket, a lost close, a crash) |
| `Close(c)` | the relay's end closes: QUIC's idle timeout, link's liveness, the grace's end, the agent's close |
| `Key(r)` | `agentHTTP` `ServeHTTP`/`Rewrite`: `HTTPRoute` into the request's host, the transport's pool key |
| `Take(r, s)`, `Wrote` | `http.Transport` takes an idle session of that key |
| `Dial(r, c)`, `KeepReq` | `DialContext` -> `TCPDispatcher.DialHTTP` -> `onwardLocal` -> `agentLink.open` (quiclink `pickServed`: any open connection of the token) |
| `Respond(r)` | the response; `ServeHTTP` closes a session whose `Route()` is not its key's |
| `Fail(r)` | a request on a closed session: the reverse proxy's 502, or the transport's retry of a replayable request on a reused one |
| `IdleEnd(s)` | `IdleConnTimeout` (90 s) |

Invariants (`HTTPPool.cfg`, `make spec`: two primaries, two connections,
two requests; 160,565 distinct states, 16 s on one worker; `COVERAGE=1`
takes every action): `NoStaleDispatch` (a request is written only on a
session of a connection the directory names for the agent, its current
primary's and not replaced, unless a route changed after the request read
its key: that race is a request's a moment before the change, and it ends
as one would, the session closed (3) or abandoned (1)), `NoLiveCut` (a
replacement closes only connections the agent no longer holds). Mutants
(`make spec-mutants`), each caught: `pool-by-agent` (one pool per agent,
every session back in it: the code before; a new primary registers and
the next request takes the old one's session), `no-retire` (a QUIC bind
leaves the old connection open: the finding), `no-single-use` (a session
dialled across a primary's change pooled under the older key: taken once
the newer primary ended), `retire-any` (a TCP bind retires the token's
other connections: `NoLiveCut`). Witnesses, each violated: `WitnessReuse`
(a pooled session reused), `WitnessReplaced` (a QUIC connection replaced),
`WitnessRace` (the race `NoStaleDispatch` allows is reached),
`WitnessGrowth` (two live connections of one primary). Tests:
`frontend/http` `TestAgentHTTPLinkNewPrimaryTakesTheNextRequest`,
`TestAgentHTTPLinkQUICReplacedTakesTheNextRequest` (both failed before).
Open: no trace recorder yet (the pool is net/http's; a recorder would log
`HTTPRoute`, `DialHTTP`'s route and `bind`'s retirements, merged with the
Handoff trace's).

Environment assumptions:

| assumption | source |
|---|---|
| the agent holds one QUIC connection to its relay and dials another only once its own is unusable (closed, or told to go away) | link `peerlink/quiclink` `Node.pick` (`peerConns.c`, `usable`); relay `client/agent` `agent_link.go` (`dialQUICNode`) |
| a token's link/TCP connections may be several at once | link `peerlink` `Node` pool; `agentLinkMaxConns` |
| a closed session's pending and next reads fail at once; net/http drops an idle connection whose read fails, and retries a replayable request on a reused one that failed before a response | quic-go stream semantics; `net/http` `persistConn.readLoop`, `shouldRetryRequest` |
| a newer primary of an agent takes its new sessions (`Streams`) | `enterRotation` (`Handoff.tla`, the relay server's `spec/Replicas.tla` R9) |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Key`, `Take`, `Dial`, `Respond`: the pool key, the single-use close | `frontend/http/agent_http_link.go` |
| `HTTPRoute`, `DialHTTP` | `core/session/agent_http_link.go` |
| `Bind`: a QUIC bind retires the token's other QUIC connections | `core/session/agent_link.go` |
| `Register`, `PrimEnd`: the route, `Streams` | `core/session/dispatcher_tcp_streams.go` |

## AnonShare.tla: an anonymous share's claim, burn and expiry

`AnonShare.tla` models one anonymous share session: the sender opens a
session at the relay and shows a QR or a code; a receiver claims it; both
run one PAKE through the relay's mailbox (its cryptography is
`spec/proverif/anon_share.pv`'s; here it succeeds exactly when the claimant
holds the password); the receiver sees name and size and taps Accept; the
bytes flow until the end or the deadline. The relay sees only ciphertext,
so it cannot see a failed guess: the first claim burns the code (one claim
per session, ever), and a failed PAKE closes the session for good. The
sender runs its PAKE at most once whatever the relay does
(`AnonShareRelay.cfg`: the relay hands out claims at will), and the
honest receiver runs its PAKE once per code and never retries (`Probe`:
the relay plays the sender to it), so a hostile relay gets one guess per
party, two per code, never more. The end is an
authenticated END inside the AEAD that the receiver checks against what it
got, answered by an authenticated ACK; a CLOSE is the relay's to forge, so
a CLOSE before END (receiver) or ACK (sender) reads "incomplete". Expiry: `Unclaimed` ticks unclaimed
(10 min); after the claim the share's join life `Claimed` (1 h), past which
it lives on only while it moves (owner: every path completes):
`Quiet` ticks (2 min) with no unit delivered end it (`QuietDue`, the relay's
`mv` is its last progress: the claim or a delivery), `Life` ticks (24 h)
after the claim at the latest (`CapDue`). The relay enforces the progress
rule; `Life` both the relay (on the session) and the sender (on its own
state: its unclaimed deadline). Configs: `Claimed` 3, `Quiet` 1, `Life` 4 (the
smallest that lets two units keep a session moving up to its cap, so
`no-cap` is reachable).

| action | Go |
|---|---|
| `Claim(r)` | `core/anonshare` `Rendezvous.ClaimSID` / `ClaimChannel` (the first claim moves the box from open to claimed; every later one is `ErrUsedOrWrong`) |
| `Pake` | `core/anonshare` `Sender.Exchange` (one run per `Sender`, then `ErrBurned`; a wrong confirmation is CLOSE failed and `ErrWrongGuess`) and `ReceiveSession` |
| `Probe` | `core/anonshare` `ReceiveSession` (a run against the relay posing as the sender; the CLI never retries a code) |
| `Accept` | nfltr's `anoncli` `Incoming.Accept` (the control session's WORD carries its answer) |
| `Cancel` | `core/anonshare` `Session.Close` (declined, cancelled) |
| `Deliver` | `core/anonshare` `Session.SendWord` / `Session.RecvWord` (one WORD; the files go over nf1, `send/share`) |
| `End` | `send/share`'s end over nf1 (xfer's OK), then `core/anonshare` `Session.Close(ReasonDone)` |
| `Finish` | `send/share`'s verdict on the receiver's OK |
| `CloseToReceiver`, `CloseToSender` | `core/anonshare` `Session.RecvWord` / `Session.RecvAddress`: a CLOSE is its error (`ErrIncomplete`, `ErrPeerFailed`) |
| `Tick` | time |
| `ExpireSender`, `ExpireRelay` | `core/anonshare` `Sender.Exchange`'s unclaimed deadline; `Rendezvous.Sweep` (`box.due` and `Rendezvous.timeout`: the ceiling `dl`, claim + 24 h (an app's box: `Limits.AppLife` alone, send `spec/PeerLife.tla`), and `box.quietAt`: past claim + `Claimed`, `claimedQuiet` (2 min) since `box.moved`, set at the claim and at each 64 KiB of body bytes written to the ends, `RelayEnd.written`: a party's small frames on their own timers are no progress) (the deadline heap, popped at OPEN, CLAIM, each frame and a 1 s timer armed while it holds a session; `TestTimerFreesIdleRelay`) |
| `Push`, `Deliver` | `core/anonshare` `RelayEnd.Send` (waits for room: at most `Window` (1) record per direction, counted until its write returned) and `RelayEnd.Recv`; `Deliver` is the write to the receive stream returning (the next `RelayEnd.Recv`, or the stream's end); `RelayEnd.Room` lets the route stop reading a sender's body (PIPE) |
| `Detach(e)`, `Attach(e)` | an end's stream: `End.Attach` and every `Send`/`Recv` in flight |
| `AbandonRelay` | `Rendezvous.Sweep`: an end detached for `Abandon` (60 s), or a held record not written to the receiver for `Abandon` (`NoProgress`), closes the session as abandoned |
| `StallRelay` | `Rendezvous.Sweep`: a claim with no two confirmations through the relay in `Handshake` (45 s) closes it |
| `EvictRelay` | `Rendezvous.evict` (each sweep tick, and `Sweep`): past `Limits.Stalled` (100) confirmed transfers whose held record waited `StallAfter` (5 s), the oldest stalled ones close with the budget notice; a record waiting less is a flowing transfer and never chosen; `Rendezvous.track` keeps the held ends in progress order, so it walks only the stalled ones |
| `Free(st)` (in each relay close) | `Rendezvous.free`: the queue dropped, `bySID`, the tokens and the timers forgotten in the same step; the channel quarantined |
| `Session` | every step above (the quarantine's variables unchanged) |
| `Reuse` | `Rendezvous.timeout` of a freed box: `Quarantine` (10 min) after the end its channel leaves `byCh`, and `Open` may draw it again |
| `StaleCode` | `Rendezvous.ClaimChannel` of a quarantined channel: `ErrUsedOrWrong`, nothing burned |
| `Cancel`, `Finish` at the relay | `End.Send` of a CLOSE: the `sid` and channel are forgotten at once and the closer's queue dropped; the frames before the CLOSE still reach the peer (the spec's `Finish` follows the last `Deliver`), and reading the CLOSE frees the rest (an absent peer: `AbandonRelay`) |

Invariants (`AnonShare.cfg`: an honest receiver `r` holding the password, a
guesser `g`, `Unclaimed` 2, `Claimed` 3, `Quiet` 1, `Life` 4, two units;
`make spec`, 449,654 states (104,589 distinct), seconds;
`AnonShareRelay.cfg`, the relay hostile: 3,823,618 states (592,522
distinct)): `OneReceiver` (at most one party
ever gets a byte, one that held the password, after Accept), `OneGuess`
(the sender runs the PAKE once), `OneGuessPerParty` (and the honest
receiver once), `EndIsAll` (the receiver completes only with every unit),
`AckedIsComplete` (the sender reports success only after the receiver
completed), `RelayOneClaim` (an honest relay admits
one claimant ever), `BurnedStays` (a burned code is never claimable again),
`NoLateDelivery` (no unit after the deadline), `ExpiryBounded` (no live
session outlives its deadline; a claimed one its `Life`), `QuietBounded`
(F3: a claimed session's age is at most the later of its join life and
`Quiet` past its last progress: refresh only on progress), and the action
property `MovingNotExpired` (F3: the relay expires a claimed session only
at its `Life` or quiet past its join life, never one still moving). Liveness (`AnonShareLive.cfg`, `make
spec-liveness`, and `make spec`: 44,585 distinct states,
seconds): `UnclaimedEnds`, `RelayFrees` (an unclaimed session
expires), `LiveEnds` (every live session, open or claimed,
flowing or stalled, is freed: no share hangs at the relay), under weak
fairness of time and the timers. Mutant `stall-holds` (a held unit not
written stops the clock but never abandons the session: `LiveEnds`; no
invariant sees it, nothing grows past its bound).

Mutants (`make spec-mutants`), each caught: `two-claims` (the relay admits
a second claim: `RelayOneClaim`), `no-burn` (the relay
reopens after a failed PAKE: `BurnedStays`), `skip-pake` (Accept and
data before the PAKE: `OneReceiver`), `late-deliver` (no timer while
bytes flow: `ExpiryBounded`), `no-expiry` (an unclaimed session never
expires: `ExpiryBounded`; `UnclaimedEnds` in the liveness config),
`sender-rearm` (the sender runs a second PAKE when a hostile relay hands
it another claim: `OneGuess`), `receiver-retry` (the receiver runs again on
the same code: `OneGuessPerParty`), `close-is-end` (a CLOSE before END/ACK
taken as the end: `EndIsAll`; in the code today, a CLOSE before
xfer's OK, which plays END/ACK's part), and F3's: `hard-life` (the relay
ends a claimed session at its join life however it moves, the bug F3
removed: `MovingNotExpired`), `refresh-always` (the relay extends a
session without progress: `QuietBounded`), `no-cap` (no 24 h cap:
`ExpiryBounded`). Witnesses, each reached:
`WitnessDelivered`, `WitnessBurned`, `WitnessExpiredUnclaimed`,
`WitnessExpiredClaimed` (expired mid-transfer), `WitnessSecondClaim` (a
hostile relay admits two claimants), `WitnessAcked`, `WitnessIncomplete`,
`WitnessTwoGuesses` (a hostile relay's two guesses, one per party),
`WitnessPastJoinLife` (a moving session lives past its join life),
`WitnessQuietEnd` (a quiet one ends before its cap).

The flat mailbox (`Window` 1, `Abandon` 1, `HsLimit` 1 in the
configs, 5,934 distinct states, every action taken under `-coverage 1`):
`WindowBounded` (the relay queues at most `Window` units per direction:
the sender waits for room), `FreedAtEnd` (a session the relay no longer
serves holds no queue and no channel: a close, a burn, an abandon or the
deadline frees both in the same step), `AbandonBounded` (no known end
stays detached past `Abandon` while the session lives), `HandshakeBounded`
(no claim stays unconfirmed past `HsLimit`). Mutants: `no-window`
(`WindowBounded`), `keep-queue` and `keep-channel` (`FreedAtEnd`),
`no-abandon` (`AbandonBounded`), `no-hs-deadline` (`HandshakeBounded`).
Witnesses: `WitnessWindowFull`, `WitnessAbandoned`, `WitnessStalled`,
`WitnessCloseFrees` (a close drops units the receiver never took).
The pipe: the relay holds
one unit per direction until its write returned (`Window` 1, the unit
leaves `q` at `Deliver`), and a held unit not written for `Abandon` ticks
is no progress: the relay abandons the session even with both ends
attached (a receiver that stopped reading). `ProgressBounded` (no live
session holds a unit unwritten past `Abandon`); mutant `no-progress`;
witness `WitnessNoProgress` (abandoned with both ends attached).
The stalled-transfer cap: the relay bounds its memory (a
stalled transfer holds about the window its throughput needs, ~2 MiB of
kernel buffers and ~350 KiB of Go heap, until `Abandon`) by closing the
oldest stalled transfers past `Limits.Stalled` early (`EvictRelay`; the
model lets any stalled session be the one, at any time; which is the
oldest is the code's, `TestStalledCapClosesOldest`). Action property
`EvictsStalledOnly` (only a live session with a held unit not written
for a tick is evicted, never a flowing one); mutant `evict-flowing`
(`EvictsStalledOnly`; Go mutants of the same name, `no-evict` and
`evict-newest`); witness `WitnessEvicted`.

The channel's quarantine (`Quarantine` 1 in the configs,
15,154 distinct states): a freed channel goes to no new share for
`Quarantine` ticks after the session ends (`Reuse`), so a stale code typed
within that time (`StaleCode`) is refused instead of reaching, and
burning, a new share: `StaleRefused`. Mutant: `no-quarantine` (the channel
handed out at once, as a CLOSE did before). Witness: `WitnessReused` (the
channel does go to a new share after the quarantine). Go test:
`TestStaleCodeAfterCloseNeverReachesANewShare` (`no-quarantine`).

### Environment assumptions

| assumption | source |
|---|---|
| the PAKE succeeds only for a claimant holding the password, and a failed run tells the relay nothing it can test offline | `spec/proverif/anon_share.pv` (CPace, draft-irtf-cfrg-cpace) |
| each side's timer fires at its deadline (a monotonic clock) | Go `time` monotonic readings |
| a guess right with one of the two runs is the residual risk: about 2^-32 per code (2^-33 per party, three words of 2048) | design "Code" |

Go tests (`core/anonshare`): the invariants as tests over the in-memory
`Rendezvous`, each failing under the mutant of the same name when the
check is removed from the code (checked by hand at the commit):
`TestShareOneReceiver` (`two-claims`), `TestShareWrongGuessBurns`
(`no-burn`, `sender-rearm`, `skip-pake` as a skipped confirmation),
`TestShareUnclaimedExpires` and `TestShareClaimedExpires` (`no-expiry`,
`late-deliver`, the latter against a relay that would forward late),
`TestShareReplayedRecordRefused` (a replayed record); the flat mailbox
(`core/anonshare/testdata/anonshare-mutants.txt`, `make test-go-mutants`):
`TestWindowHoldsSender` (`no-window`), `TestAbandonFreesAtOnce`
(`no-abandon`, `keep-queue`), `TestHandshakeDeadline` (`no-hs-deadline`),
`TestCloseFreesChannel` (`keep-channel`), `TestAttachedEndIsNotAbandoned`
(`no-expiry`), and `TestRelayTotalHoldsSender`, `TestRelaySessionsCap`,
`TestFrameAllowList`, `TestCodeGrowsADigit`. CPace itself:
`TestCPaceCFRGVectors` (draft-irtf-cfrg-cpace-21 Appendix B.3). The hooks
the frozen v1 wire keeps: `TestPAKEExtensionIgnored` (`small-ad`: a later side's PAKE
extensions, up to 2 KiB of AD bound in ISK, confirm with v1),
`TestRecordsCarrierFree` (`carrier-bound`: records open over any carrier),
`TestVerifyKeyReserved` (`verify-is-path`). The model abstracts the PAKE
messages' bytes (it has no AD), so a longer AD bound changes no action.
Record size: receivers and the relay
take record bodies up to 1 MiB (`MaxRecvRecord`; REC frame body 1 MiB + 77
bytes), v1 senders send 64 KiB (`MaxRecord`). The models count frames and
records, not bytes (a REC is one message, Window one frame), so the larger
max changes no action; `EvictRelay` still takes only a stalled transfer,
now with the cap counted per 64 KiB record held (`TestStalledBigRecordCounts`,
`evict-count`). The stream count (PAKE extension `extMaxStreams`, v1
sends 1 and uses the lower) is more AD bytes, which the model abstracts;
records' nonces come from their own record number
(`TestRecordNonceFromSequence`, `nonce-arrival`). No trace recorder yet.

### Code map

| what | files |
|---|---|
| CPace, the session, the relay's mailbox | `core/anonshare/cpace.go`, `core/anonshare/session.go`, `core/anonshare/rendezvous.go` |

## AnonCarrier.tla: an anonymous share's carrier switching between QUIC and TCP

`AnonCarrier.tla` models one party's carrier to the relay: a party opens its carrier by a
race, QUIC to the relay's UDP port against the HTTPS stream after a short
head start (RFC 8305's connection race); the first to come up wins and the
other is cancelled before it asks the relay for the end. The relay holds
one carrier per end; a newer one ends the older, whose unread frames are
lost. A carrier breaks (UDP cut, a phone's Wi-Fi gone) and the party races
again; the new carrier is a reconnect, and the model's sender resends from
its oldest unacked record (the deleted record layer did; the control
session's frames now rely on the hop's resume, CarrierResume.tla). Every record is sealed with the
session's next `pn`, across carriers; the receiver drops a `pn` not above
the last it opened and delivers by `dseq`. UDP may be blocked for the whole
share. The receiver's own carrier is the same mechanism and is a reliable
FIFO here.
A QUIC session that comes up after the HTTPS stream won (the race's QUIC
side late: a lost handshake packet; or one of `MaxSpares` retries, backed
off, while the carrier is TCP) is a spare. To a relay that
drains carriers it takes the end over mid-share: the party writes DRAIN as
the TCP carrier's last frame and nothing more until the relay has read that
carrier to its end and closed it, then both go on on QUIC from where the
TCP carrier left off (CarrierDrain.tla models the frames of that switch;
here it is one step of the race's carriers). A takeover is no reconnect:
nothing is resent.

| action | Go |
|---|---|
| `Race` | `core/anonshare` `HTTPMailbox.dial` (`raceCarrier`: QUIC at once, the HTTPS stream after `QUICHeadStart` or QUIC's failure; Select before a migration: `dialTCP` alone, `selectLoop` watching it) |
| `Measure` | `core/anonshare` `HTTPMailbox.selectLoop` (the party's own `tcpinfo` of its TCP carrier past `selectWarmup`: `pathBad`) and the relay's `NoticeMigrate` (`serveDown`'s `tcpinfo` of the carrier it sends on) |
| `Up` | `core/anonshare` `raceCarrier`'s winner (`carrierRace.win`: the first of the QUIC session and the TCP connection), its carrier request, the relay's `serveCarrier` ending the end's older carrier; `HTTPMailbox.run` counting the reconnect (`broke`) |
| `Cancel` | `core/anonshare` `carrierRace.win` refused to the loser (its TCP dial or its QUIC session closed before any request) |
| `Send` | `core/anonshare` `Session.SendWord` (the next sequence number under the direction's control key) |
| `RelayRead` | `core/anonshare` `serveUp` |
| `Break` | a carrier's QUIC connection or TCP stream breaking (`HTTPMailbox.read` returns broke) |
| `SpareDial` | `core/anonshare` `raceCarrier` (the race's QUIC side still dialling after the HTTPS stream won) and `HTTPMailbox.spareLoop` (a retry: `quicRetryFirst`, doubled, `quicRetries` at most; `quicSession`) |
| `SpareUp` | `core/anonshare` `quicSession` up, `offerSpare` keeping it (`HTTPMailbox.spare`) |
| `SpareFail` | `core/anonshare` `quicSession` failing (`quicDialBound`, UDP blocked), or `takeover` refused or its session gone (`Die`): `spareLoop` dials again after its wait |
| `SpareDrop` | `core/anonshare` `offerSpare` closing a spare nothing takes (closing, one held, no drain), `HTTPMailbox.Close` (`takeSpare`), `dialUpgrade` (a reconnect takes the spare: here it races afresh) |
| `Takeover` | `core/anonshare` `HTTPMailbox.takeover` (the spare's request answered: `next` set, `drain` writes DRAIN; only after the first `REC`, `offerSpare` and `read`: the handshake's frames are not records, the model starts after it) |
| `DrainEnd` | `core/anonshare` `serveUp` reading DRAIN, `serveCarrier` closing the drained carrier and serving the new one; `HTTPMailbox.run` (`errDrainedEnd`: no break counted, nothing resent) taking `next` (`dialUpgrade`, `waitTakeover`) |
| `DrainBreak` | a carrier breaking while it drains (`HTTPMailbox.read` broke before the drained carrier's end): the reconnect races |
| `Recv` | `core/anonshare` `Session.RecvWord` (a replayed or reordered word is `ErrRecord`) |
| `AckNow`, `SAck` | abstracted: the control session has no acks (the hop's resume, `resume.go`, acks the relay's carrier) |
| `SDone` | `core/anonshare` `Session.Close` |
| `Finished` | the end of the session (no step) |

Invariants (`AnonCarrier.cfg`: three records, a window of two, two breaks,
two spares, UDP open or blocked; `make spec`, 706,377 distinct states,
17 s): `InOrder`
(no loss, no duplicate, no reorder), `NonceUnique` (`pn` never resets: no
nonce sealed twice), `DoneTrue`, `OneCarrier` (the party holds one carrier
and it is the one the relay holds), `SwitchKept` (with no break the relay
reads every record once, in order, across a takeover: the switch loses,
duplicates and reorders nothing, the record layer never heals it),
`FallbackFree` (the HTTPS stream of a race comes up whenever due: a spare's
dial never holds it, so UDP blocked costs the head start alone).
Liveness (`AnonCarrierLive.cfg`, `make
spec-liveness`): `Completes` (every share completes whatever broke and
whether UDP passes: the drain never strands it), `NoOrphan` (in the end
the carrier is the only connection: every spare, drained or losing leg
closed; also `AnonCarrierSpare.cfg`, two records, one break, one spare,
for `make spec-mutants`).

Mutants (`make spec-mutants`), each caught: `pn-order-only` (the carrier's
order taken as the record order: `InOrder`), `pn-reset` (a carrier's own
`pn` from 0: `NonceUnique`), `loser-open` (the race's loser left
connected: `OneCarrier`); liveness: `both-win` (both racers ask for the
end: the relay ends the first, whose frames the party never resends),
`switch-no-rewind` (a carrier of the other kind not counted as a
reconnect) (`Completes`). The takeover's: `drain-drops`
(the TCP carrier ended at the takeover, its unread frames lost:
`SwitchKept`), `switch-dup` (the takeover counted as a reconnect, the Conn
resending what the relay read already: `SwitchKept`), `retry-blocks` (the
race's HTTPS stream waits for a spare's dial: `FallbackFree`), `spare-leak`
(a spare nothing takes left open: `NoOrphan`, `AnonCarrierSpare.cfg`).
Witnesses, each reached: `WitnessSwitched` (done after both kinds were
up), `WitnessBlockedDone` (done with UDP blocked), `WitnessQuicDone`,
`WitnessResent`, `WitnessTakenOver` (done on QUIC after a takeover, no
break), `WitnessRetried` (a takeover by the second spare),
`WitnessDrainedInFlight` (a drained carrier with frames still in it).

Select (one migration a leg;
`AnonCarrierSelect.cfg`, the same sizes with `Select = TRUE`, 221,888
distinct states, 8 s; `AnonCarrierSelectLive.cfg` for `Completes` and
`NoOrphan`): the leg starts on the HTTPS stream alone (`Race` dials no QUIC
before a migration) and migrates once to QUIC by the takeover when the side
sending on it measures the path bad (`Measure`, not fair: a clean path
stays on TCP). Invariants `OneMigration` (at most one takeover a leg) and
`NeverBack` (no TCP-only dial after a migration: a reconnect races as
without Select); `SwitchKept`, `InOrder`, `Completes` as above. Mutants:
`remigrate` (a second spare after a migration: `OneMigration`), `back` (the
reconnect after a migration TCP-only: `NeverBack`), `fail-drops` (a failed
QUIC dial ends the TCP carrier: `SwitchKept`), and `drain-drops`,
`switch-dup` again under Select. Witnesses: `WitnessSelectClean` (done on
TCP with UDP open, never measured bad), `WitnessSelectMigrated` (done on
QUIC after one migration, no break), `WitnessSelectFailStays` (measured bad,
the QUIC dial failed, done on TCP).

### Environment assumptions

| assumption | source |
|---|---|
| a QUIC stream delivers its bytes in order or the connection ends; a lost UDP packet is retransmitted by QUIC, a connection cut loses what was in flight | RFC 9000 2.2, 10 |
| a TCP/TLS stream delivers its bytes in order or breaks | RFC 9293 3.10, RFC 8446 5 |
| UDP may be blocked end to end (a firewall), for the whole share; then QUIC never comes up and TCP does | RFC 8305 5 (racing), RFC 9308 3 (UDP blocking) |
| the relay ends an end's older carrier before it serves the newer (`serveCarrier`: `old.stop()`, `<-old.done`) | `core/anonshare/serve.go` |
| a takeover's relay reads the old carrier to DRAIN and closes it before it serves the new one (a relay with `Rendezvous.Drain`: it says "drain" in open's and claim's answers) | `core/anonshare/serve.go` (`handoff`), CarrierDrain.tla |
| AES-256-GCM with a never-reused nonce | NIST SP 800-38D |

### Code map

| what | file |
|---|---|
| the race, the QUIC carrier's client | `core/anonshare/quic.go`, `core/anonshare/client.go` |
| the relay's QUIC carriers, one end's carrier | `core/anonshare/quic.go`, `core/anonshare/serve.go` |

Its state (every buffer, queue and state of the carrier code, with its
variable here): the "Carrier state map" under CarrierDrain.tla.

## CarrierDrain.tla: a QUIC takeover drains the TCP carrier

`CarrierDrain.tla` models a share party's carrier to the relay taken over
by a QUIC session that came up after the HTTPS stream won the race
(`core/anonshare` `offerSpare`). A raw mailbox consumer (the SDK's frames,
no record layer) has nothing that resends a frame the switch drops, so the
party drains the old carrier first, as HTTP/2's GOAWAY (RFC 9113 section
6.8): it writes nothing more there after its DRAIN notice; the relay reads
the old carrier up to DRAIN, finishes the frame it is writing and closes
it (TLS close_notify, then FIN, after its last frame); the party reads the
old carrier to that end and only then opens the new one, which the relay
serves from the box where the old left off. Both directions are modelled.
The party's reader keeps what its consumer has not taken (a backlog: the
consumer may wait in a Send for the new carrier), and the share can end
while it drains: the relay's last frame down is the peer's CLOSE, after
which it writes END and refuses a new carrier (the box is freed). What
the backlog holds then still reaches the consumer, before the end. The
order is relay-driven: the party asks for the new
carrier on the spare while the old one flows both ways; the relay, taking
the request, answers and goes on serving the old carrier; the party, on
the answer, writes its DRAIN up as the old carrier's last frame; the relay
reads the old carrier to it, closes it after the frame it is writing and
only then serves the new one (`NoStall`: the party never
waits for an answer with no carrier to write on; the order before drained
first and then waited for a late or lost answer, a 5 s stall; stopping
the old carrier's writes at the request deadlocked two parties taking
over at once, each relay reader waiting for room in a box only the
other's stopped writer drained: the box's room is not modelled, the
fault table's `takeover/raw` caught it). A request whose session dies
before the party read the answer leaves the old carrier as it was. Only a relay whose 101
says `Carrier-Drain: relay` is taken over (one without it ends the old
carrier when a new one comes: mutant `no-wait`). The new
carrier may break under a Send, which then waits for the next carrier
holding its consumer (a Conn reads in the goroutine that sends): the
reader watches the carrier while it hands the backlog over, so the
reopen never waits for that consumer. The party's last frame up is its
CLOSE; a break under it loses it, and the Send writes it again on the
next carrier (nothing else resends a CLOSE; the peer, a receiver, waits
for it).

| action | Go |
|---|---|
| `PSend` | `core/anonshare` `HTTPMailbox.Send` |
| `RSend` | `core/anonshare` `serveDown` |
| `Takeover` | mutant `drain-first` only: the code before (`HTTPMailbox.drain` before the request) |
| `RRead` | `core/anonshare` `serveUp` (DRAIN: `errDrained`, then `serveCarrier` closes the carrier; the new carrier's `serveCarrier` waits for that before it reads or writes) |
| `REnd` | `core/anonshare` `serveDown` (END once `take` answers the box's end) |
| `PRead` | `core/anonshare` `HTTPMailbox.read` (to the old carrier's end; a drained carrier's frames into `backlog`) |
| `Deliver` | `core/anonshare` `HTTPMailbox.Recv` (`read`'s and `run`'s `deliverBacklog`) |
| `ConsumerEnd` | `core/anonshare` `HTTPMailbox.Recv` (the frames channel closed: `run` returned) |
| `NewAsk` | `core/anonshare` `HTTPMailbox.takeover` (from `offerSpare` and `read`'s first REC: `upgrade` writes the request, `Carrier-Drain: takeover`) |
| `Accept` | `core/anonshare` `serveCarrier` (`handoff`: the 101 while the old carrier is served; a freed box refuses it) |
| `PAnswer` | `core/anonshare` `HTTPMailbox.takeover` (the 101 read: `next` set, then `drain` writes DRAIN up) |
| `Die` | `core/anonshare` `HTTPMailbox.takeover` (no answer: the spare closed, the old carrier kept), `handoff` (the new carrier gone before the old one closed: it ends, the old one served as it was) |
| `Break`, `BreakClose` | the new carrier breaking under `HTTPMailbox.Send` of a record or of the CLOSE (its write fails: `kill`, then the Send waits for `Reconnects`) |
| `Reopen` | `core/anonshare` `HTTPMailbox.read` (`deliverBacklog` returns at the carrier's `dead`), `run` (the next carrier, counted: `broke`), `HTTPMailbox.Send` (a CLOSE written again on it) |
| `Redrain` | `core/anonshare` `HTTPMailbox.takeover` of the reopened carrier (a spare after the reopen), `read` (`deliverBacklog` returns at its `drainc` and the reader reads it to its end into `backlog`) |
| `Finished` | (every frame arrived each way, or the consumer saw the end) |

Invariants (`CarrierDrain.cfg`: three frames each way and the party's
CLOSE, 8961 distinct states): `Kept` (what each side delivered is 1..n in order: no frame lost,
duplicated or reordered), `Whole` (the consumer sees the end only after
every frame the relay sent down), `NoStall` (the party never waits for
the new carrier's answer with no carrier to write on). Liveness (`CarrierDrainLive.cfg`, in `make spec`):
`Completes` (every frame each way, or the end with every frame down),
`CloseArrives` (the party's CLOSE reaches the relay unless the share ended
first; the relay's own end is not fair: a peer may never close).
Mutants (`make spec-mutants`): `kill` (the takeover closes the old carrier
at once, the code before: a relay's app benchmark moved 73 of 400 short)
and `no-wait` (the new carrier opens before the old one's end: the relay
ends the old carrier it still holds), each caught by `Kept`;
`drop-backlog` (`run` closed the frames without the backlog when the
share ended during the drain, the code before: about one QUIC takeover in
300 under load ended "the share is closed" a record or more short, and
the hosted relay's admission benchmark arrived short), caught by `Whole`;
`drain-first` (the order before: the party drained the old carrier and
then waited for the answer, a late or lost one stalled the share 5 s;
it replaces `abandon`, moot now that no request is given up while the old
carrier flows), caught by `NoStall`; `backlog-first`
(`CarrierDrainLive.cfg`: the reader handed the drained carrier's backlog
over before it watched the new carrier, so a break under the party's Send
waited for a consumer that was that Send: the fault table's
`quic/Sw/mid` hung 24 s until the relay's bound), caught by `Completes`;
`close-lost` (`CarrierDrainLive.cfg`: a CLOSE the break lost was not
written again, the Send returning at the reopen as for a record the Conn
resends: the receiver waited for the share's end; the fault table's
`close/Sw/*` rows), caught by `CloseArrives`; `backlog-blocks`
(`CarrierDrainLive.cfg`: the reopened carrier drained in turn while its
reader still handed the backlog over, the reader waiting for a consumer
that waited in a Send for the carrier only that reader brings: the fault
table's `quic/Sw/mid` hung under load, make ci's test-race), caught by
`Completes`. The first
CarrierDrain delivered every frame read at once, with no consumer between
reader and Recv and no end of the share, so it could not see this.
Witnesses: `WitnessDrainedInFlight` (frames were on the old carrier at the
takeover, and all arrived), `WitnessNoTakeover`, `WitnessEndedWithBacklog`
(the share ended while the reader held frames its consumer had not
taken), `WitnessAnswerLate` (frames arrived both ways while the request
waited for its answer), `WitnessBrokeWithBacklog` (the new carrier
broke under a Send while the reader held frames its consumer had not
taken), `WitnessCloseResent` (a break lost the CLOSE and the relay took
it after all), `WitnessResumed` (the request's session died after the
relay took it and every frame arrived on the old carrier),
`WitnessRedrainedWithBacklog` (the reopened carrier drained while its
reader held frames for a consumer waiting in a Send). Go tests:
`TestRedrainWithBacklog` (red with `backlog-blocks`), `core/anonshare` `TestTakeoverDrains` (raw frames both
ways across a takeover; red with `kill`), `TestTakeoverSlowAnswer` (the
same with the spares' requests answered after `quicDialBound`; red
before: a frame lost), `TestTakeoverEndKeepsBacklog`
(the box ends while the receiver drains, its consumer reading nothing
until the mailbox ended: every REC, then CLOSE; red before), and the Go
mutants `takeover-kills` and `drop-backlog` in
`testdata/anonshare-mutants.txt`.

### Environment assumptions

| assumption | source |
|---|---|
| a carrier delivers its frames in order until it closes; a TLS close_notify then FIN after the last frame delivers every frame before it (no reset: the relay read the party's input up to DRAIN) | RFC 8446 6.1, RFC 9293 3.6 |
| a party's frames after DRAIN are none: Send holds the mailbox's send lock while it writes and takes the next carrier after the drain | `core/anonshare` `HTTPMailbox.Send`, `drain` |

### Code map

| what | file |
|---|---|
| the party's drain, its read to the old carrier's end, the takeover | `core/anonshare/client.go`, `core/anonshare/quic.go` |
| Select: the TCP-only dial, the path's measurement, NoticeMigrate (AnonCarrier.tla `Measure`) | `core/anonshare/quic.go`, `core/anonshare/select.go`, `core/anonshare/serve.go` |
| the relay's read to DRAIN and the close after its last write | `core/anonshare/serve.go`, `core/anonshare/wire.go` |

### Carrier state map

Every field of every struct in the carrier code (`core/anonshare`
`client.go`, `quic.go`, `serve.go`, `ws.go`; `rendezvous.go`'s
`box` and `RelayEnd`) with the model variable it is in CarrierDrain.tla
or AnonCarrier.tla, or why it is safe to abstract.
`make check-spec-drift` (`TestCarrierStateMap`) fails on a field without a
row, a row naming no field, or a variable its spec does not have.

| state (Go) | model |
|---|---|
| `HTTPMailbox.cur` | `CarrierDrain.pw`, `CarrierDrain.pr`, `AnonCarrier.cur` (the carrier the party writes and reads; nil while it reconnects or drains: `pw` = 0) |
| `HTTPMailbox.ferr`, `HTTPMailbox.ended` | `CarrierDrain.pend` (the mailbox ended: END read, a refusal, the new carrier refused) |
| `HTTPMailbox.serr`, `HTTPMailbox.closing` | `CarrierDrain.cs` (N+2: this side's CLOSE went out; Send answers closed after it, the reader drops frames) |
| `HTTPMailbox.closeF` | `CarrierDrain.cs` too (the CLOSE that went out, written again into each reopened carrier: `Reopen`'s CLOSE resend, `CloseArrives`) |
| `HTTPMailbox.closeN` | abstracted: how many carriers the CLOSE went into (awaitEnd re-sends it until END, closeTries at most); CarrierDrain.tla's `Reopen` re-sends it unbounded |
| `HTTPMailbox.alt` | abstracted: the relay's alternative-path offers (AltPaths), an untrusted hint; a chained claim's `AltRelay` offer is `HTTPMailbox.home` |
| `HTTPMailbox.nmu`, `HTTPMailbox.nctx`, `HTTPMailbox.nend` | `CarrierNet.cur` (the context of the network the carrier and the dial under way are on: it ends as `Hear` ends them; `nmu` guards it) |
| `HTTPMailbox.nsrc` | `CarrierNet.cur` (its `on`: the address the route to the relay left from as the carrier was dialled) |
| `HTTPMailbox.renet` | abstracted: a change since the reopen loop last looked: the wait before its next dial starts again at the shortest, a delay the model does not have |
| `Client.Net` | `CarrierNet.net`, `CarrierNet.due` (the device's word of its network: the route's source address, and each change told) |
| `Client.at` | abstracted: the relay's address as the last connection had it, which only names the route `Client.Net` is asked for; unknown reads as a route that moved |
| `HTTPMailbox.home` | abstracted: a chained claim's way to the code's relay itself, the next carrier's once the chained one broke (spec/AnonChain/AnonChain.tla `Redial`, the switch); a carrier like any other here |
| `HTTPMailbox.claimed` | abstracted: the carrier the claim came up on, taken by `run` as its first (ClaimCarrier.tla `Read`: the connection that brought the answer is the end's); from there `HTTPMailbox.cur` |
| `HTTPMailbox.opener` | abstracted: the opener's wire range a claim answered, read once by the receiver's PAKE pick (spec/WireVersion.tla orng, Claim); no carrier behaviour |
| `HTTPMailbox.signal` | abstracted: the open's or claim's "signal" (the free relay paused: the client sends no files on the relay), read by the client's stripes; no carrier behaviour |
| `Client.Wire`, `Client.MinWire` | abstracted: the range this client sends at open and claim and the relay list's minimum it refuses below before any request (spec/WireVersion.tla rng, rmin); no carrier behaviour |
| `Client.Pin` | abstracted: the relay's identity-key pin from the signed relay list (spec/RelayList.tla `Dial`'s pin); checked per connection before any request, a refused relay gets nothing, so no carrier behaviour |
| `QUICCarriers.conns`, `QUICCarriers.tlsOf` | abstracted: the QUIC session's TLS state, handed to the identity proof (spec/RelayList.tla `Dial`); no carrier behaviour |
| `quicStream.conn` | abstracted: the QUIC connection a stream rides, read only for its TLS state by the identity proof (spec/RelayList.tla `Dial`) |
| `Client.Dialed` | abstracted: an observer told each carrier dial's outcome (broke, err); it opens, closes and orders nothing, and leaves the ladder (spec/AnonCarrier.tla Race) as it is |
| `Client.Select` | abstracted: configuration, the constant `Select` of AnonCarrier.tla (the leg starts on TCP and migrates once) |
| `Client.Moved` | abstracted: an observer told why a Select carrier moved to QUIC, once; it opens, closes and orders nothing |
| `box.wire` | abstracted: the opener's wire range, kept for the claim's check (spec/WireVersion.tla orng); fixed at open, no carrier behaviour |
| `box.claimID`, `Client.ClaimID` | abstracted: the claim's random id (ClaimCarrier.tla `owner`), which asks for the end again while its claimer sent no frame; it names an end, as the token does, and no carrier behaviour depends on it |
| `HTTPMailbox.frames` | `CarrierDrain.back` (the hand-over from the reader to the consumer: a frame read, not yet taken) |
| `HTTPMailbox.backlog` | `CarrierDrain.back` (what a drained carrier read that the consumer has not taken) |
| `HTTPMailbox.spare` | `AnonCarrier.spare`, `AnonCarrier.cars` (a QUIC session up beside the TCP carrier: it enables `CarrierDrain`'s `NewAsk`) |
| `HTTPMailbox.retrying` | `AnonCarrier.tries` (a `spareLoop` dials spares while the TCP carrier flows; one a mailbox; its count of dials is `tries`) |
| `HTTPMailbox.next` | `CarrierDrain.new` ("answered": the takeover's carrier, taken by the reconnect once the old one is read to its end: `pw` = 2) |
| `HTTPMailbox.tkDone`, `HTTPMailbox.tkStop` | `CarrierDrain.new` ("asked"/"accepted": the takeover in flight; stopped, `Die`) |
| `HTTPMailbox.rdrain` | abstracted: a constant of the share (the relay drains carriers itself); without it there is no takeover, `CarrierDrain`'s `new` stays "none" |
| `HTTPMailbox.sel` | abstracted: a constant of the share, AnonCarrier.tla's `Select` (`Client.Select` to a relay that drains) |
| `HTTPMailbox.bad`, `HTTPMailbox.why` | `AnonCarrier.bad` (`Measure` taken: the path was measured bad, and why, for `Client.Moved`) |
| `HTTPMailbox.moved`, `HTTPMailbox.quicc` | `AnonCarrier.took` (> 0: a carrier of the end ran over QUIC; with Select only the takeover gets there before a migration: `OneMigration`, `NeverBack`) |
| `HTTPMailbox.noQUIC`, `HTTPMailbox.noquicc` | abstracted: a report to the app that `Measure` was taken (`AnonCarrier.bad`) and the spare's dial failed (`SpareFail`); it changes no carrier, frame or end (`NoQUIC`) |
| `HTTPMailbox.quicUp`, `HTTPMailbox.quicFirst`, `HTTPMailbox.recut` | abstracted: rerace. A carrier that TCP won to a relay without drain, whose race's QUIC dial reached the relay, is cut once on a bad path: a `Break` of the TCP carrier (the Conn resends, as after any unresumed cut). The next `Race` then waits for QUIC and dials TCP only once QUIC failed. The reconnect goes to the same relay (`recut`): a chained carrier is not switched to the code's relay (AnonChain `Switch` is for a break, not this cut). It never adds a second carrier of a race (`both-win`) and never cuts one a takeover could move (rdrain) |
| `HTTPMailbox.abandoned` | `CarrierDrain.new` ("asked": the request out, its answer not read), `AnonCarrier.lost` (a request whose session died counts as a break) |
| `HTTPMailbox.pt`, `HTTPMailbox.pgen`, `HTTPMailbox.pc`, `HTTPMailbox.pmu`, `HTTPMailbox.left` | `ShareGone.view`, `ShareGone.t` (the timer runs while told detached; `pgen` drops a timer stopped too late; `left`: `PeerLeft` fired) |
| `box.pause` | `SharePark.rpk`, `SharePark.rc`, `SharePark.keep`, `SharePark.told`, `SharePark.hs` (each end's pause at the relay, its refusal, the token kept for it once the share ended, and where the pairing's bound starts again) |
| `HTTPMailbox.pause` | `SharePark.run`, `SharePark.view`, `SharePark.pt`, `SharePark.gr`, `SharePark.wt`, `SharePark.aw`, `SharePark.un` (this side's pause, what it read of the other's or the relay told before the pairing, the timer that ends the share by itself, and where the waits of the pairing start again) |
| `HTTPMailbox.pdet` | `ShareGone.view` (what the relay said last of the other end, judged again as a pause begins or ends) |
| `HTTPMailbox.parks` | abstracted: a constant of the share (the relay said at the open or the claim that it holds a paused share) |
| `HTTPMailbox.words`, `clientCarrier.asks` | `SharePark.pend` (the words the relay may not have): a carrier without the hop's resume writes the sealed words the relay did not read again, before any other frame; SharePark.tla's `up` loses none (`TestPauseWithoutResume`) |
| `HTTPMailbox.gen`, `HTTPMailbox.gch` | `AnonCarrier.lost` (a break counted) |
| `HTTPMailbox.recs` | abstracted: a takeover only after the first REC (the handshake's frames are not records); the models start after the handshake |
| `HTTPMailbox.resends`, `HTTPMailbox.recSent`, `HTTPMailbox.gap`, `HTTPMailbox.gapOnce` | abstracted: a mailbox with no Conn on it (a raw consumer) fails Recv and every Send but a CLOSE's with `errHopGap` after an unresumed cut once a REC went either way (TestUnresumedCutEndsRawLoudly); under a Conn the cut is counted and the Conn resends (AnonAck.tla) |
| `HTTPMailbox.boundc`, `HTTPMailbox.boundOnce` | abstracted: Bind's wait for the relay's NoticeBound (W2), told again on each of the sender's carriers; signalling, no frame order or data |
| `HTTPMailbox.bindKept` | abstracted: the BIND went on a carrier that resumes, which writes it again ahead of what follows it, so BindAhead needs no NoticeBound; on another it waits for it |
| `HTTPMailbox.kind`, `HTTPMailbox.tok`, `HTTPMailbox.quicPort` | abstracted: fixed at the mailbox's creation (the relay, the kind, the bearer token, the UDP port); no step changes them |
| `HTTPMailbox.cp` | abstracted: the relay the mailbox talks to, fixed at creation but for a chained claim's one switch to the code's relay (`toHome`, AnonChain.tla `Redial`); an atomic pointer, so a leftover QUIC dial reads the old or the new relay whole, a carrier like any other |
| `QUICCarriers.grantOf` | `QUICBudget.win` (the QUIC session's grant, looked up by its carrier requests to charge their keep to: `QUICBudget.keep`) |
| `carrierOpt.keep`, `carrierHop.keep` | `QUICBudget.keep` (the carrier's keep charged past keepFree on QUIC, tcpKeepFree on TCP; a TCP carrier's grant is a connection of the model whose window stays 0: its keep alone) |
| `carrierOpt.first` | abstracted: FrameClaimed, the claim's answer, the first frame down on the connection that claimed (ClaimCarrier.tla `Take`); read by the claimer before the mailbox starts, no frame of the box |
| `HTTPMailbox.sctx`, `HTTPMailbox.cancel` | abstracted: the consumer's Close ends the mailbox; the models end with the share (`Finished`), a Close is no step of theirs |
| `HTTPMailbox.upd` | abstracted: wakes waiters when `cur` or `ferr` changes; no state of its own |
| `HTTPMailbox.wg`, `HTTPMailbox.once`, `HTTPMailbox.cmu`, `HTTPMailbox.ssem`, `HTTPMailbox.qmu`, `HTTPMailbox.gmu` | abstracted: Go synchronisation (the run goroutine's start and end, locks); each model action is one step under them |
| `clientCarrier.rwc`, `clientCarrier.w` | `CarrierDrain.up`, `CarrierDrain.down` (the carrier's bytes each way; `w` holds one frame and Send flushes it: a frame is in `up` once Send returned) |
| `clientCarrier.quic` | `AnonCarrier.cars` (the carrier's kind) |
| `clientCarrier.sel` | abstracted: the relay's `NoticeMigrate` handed to `selectLoop`, one of `AnonCarrier`'s `Measure` (who measured is not modelled) |
| `tcpHold.conn` | abstracted: the HTTPS stream's connection a Select dial made, kept for its TCP_INFO (`Measure`'s input) |
| `tcpHold.raced` | abstracted: the hold is a race's TCP side (rerace measures it), not Select's: no `SelectHeader` is sent, so the relay never tells it `NoticeMigrate` |
| `clientCarrier.dead` | `CarrierDrain.new` ("broke": the carrier died under a Send), `AnonCarrier.cars` (its state) |
| `clientCarrier.drained`, `clientCarrier.drainc` | `CarrierDrain.old` ("draining": the party's DRAIN went out on it) |
| `clientCarrier.stop` | abstracted: ends the carrier request's context with the carrier; nothing the models see |
| `clientCarrier.once` | abstracted: kill runs once |
| `upProgress.Reader`, `upProgress.alive` | abstracted: the relay's carrier read deadline restarted at every read that got bytes (carrierSilence of no bytes at all, not of no whole frame) |
| `clientCarrier.wmu` | abstracted: one writer at a time on `w` (Send, the party's ping, DRAIN; no ping after DRAIN) |
| `carrierRace.won` | `AnonCarrier.won` |
| `carrierRace.nonce` | abstracted: to a relay that drains, both sides of a race ask, named by the nonce, and the relay switches the first and refuses the other: one carrier per race, tested (TestRaceOneCarrier), not yet modelled (the AnonCarrier spec still has the race won at the connection: the answer-level race is a gap of that spec) |
| `quicStream.Session`, `quicStream.rd` | `CarrierDrain.up`, `CarrierDrain.down` (the QUIC carrier's stream; `rd` holds what followed the 101) |
| `quicStream.n`, `quicStream.once` | abstracted: the carrier's own QUIC connection (its Node), closed once with it |
| `QUICCarriers.node`, `QUICCarriers.tr`, `QUICCarriers.ln`, `QUICCarriers.srv` | abstracted: the relay's QUIC listener; each session's carrier request is served as the HTTPS stream's (`serveCarrier`) |
| `QUICCarriers.budget` | abstracted: the receive budget is QUICBudget.tla's (its windows bound what a sender may have in flight, not which frame arrives) |
| `QUICConfig.PacketConn`, `QUICConfig.TLS`, `QUICConfig.Other`, `QUICConfig.Budget` | abstracted: configuration |
| `QUICConfig.ALPNs`, `QUICConfig.Peer`, `QUICConfig.Session`, `QUICCarriers.session` | abstracted: another protocol's sessions on the socket (the clients' data connection over QUIC, `platform/connectquic`): its connections are named apart from every carrier's and its sessions are taken before the carriers see them, so no carrier request comes of one; no carrier behaviour |
| `QUICCarriers.waits` | abstracted: a QUIC connection that opens no carrier's session within `openWait` is closed before any carrier is on it (QUICBudget.tla `Close`); the session's arrival stops the timer, so it ends no carrier |
| `QUICConfig.Named`, `QUICCarriers.named` | abstracted: a share sender's agent link on the socket (SharePort.tla `ClassOnly`): its connections are named by their bind token, never by an address, and a session one opens is reset before the carriers see it; no carrier behaviour |
| `sessionListener.ch`, `sessionListener.done`, `sessionListener.once`, `sessionListener.addr` | abstracted: hands each QUIC session to net/http as a connection; holds no frame |
| `Client.Base`, `Client.HTTP`, `Client.Dial` | abstracted: configuration (the relay, its HTTP client, a test's dialer) |
| `Client.tune` | abstracted: a test's own timings and hooks (nil outside tests: PingEvery, QUICHeadStart and the package's waits) |
| `Client.h1`, `Client.h1once`, `Client.h1race` | abstracted: the HTTP/1.1 transport, without keep-alive (opens and claims, each closed once answered, `TestOpenClaimKeepNoConnection`; each carrier dials, and its race's TCP side is claimed at that dial: one carrier per race, `TestRaceOneCarrier`) and whether the carrier dialer can be refused once up (a dialer that cannot dials only after QUIC failed: the race's `Cancel` either way) |
| `Client.HomeBase`, `Client.HomePin` | abstracted: where the code's relay is and the key it proves, from the caller's signed list, set before the claim and never changed; the move itself is AnonChain's Switch (spec/AnonChain/README.md) |
| `errRetry.status`, `errNotSwitched.status` | abstracted: an answer's HTTP status (which refusal), not state |
| `progress.Reader`, `progress.silent`, `progress.d` | abstracted: the silence bound (a carrier silent for three pings is a break: `AnonCarrier`'s `Break`, `AnonAck`'s `LoseData`); every byte read resets it |
| `HTTPMailbox.heard`, `progress.heard` | abstracted: a clock reading (when a carrier's last bytes came, `Heard`); written at each read, read only by the mailbox's caller, and no carrier step depends on it |
| `wsConn.Conn`, `wsConn.ws` | `CarrierDrain.up`, `CarrierDrain.down` (the WebSocket carrier's bytes, as the HTTPS stream's) |
| `hijackHook.ResponseWriter` | abstracted: hands the hijacked connection over; no state |
| `readThrough.Conn`, `readThrough.r` | `CarrierDrain.up` (the WebSocket carrier's bytes up, read through the hijack's reader: the bytes the server read before the switch come first) |
| `carrierHold.stop`, `carrierHold.done` | `CarrierDrain.rh`, `AnonCarrier.rcur` (the carrier the relay holds for the end; stop ends it, done once it has) |
| `carrierHold.race`, `carrierOpt.race`, `carrierOpt.lost` | abstracted: the race's name at the relay (claim refuses the race's other side), as the nonce's row |
| `carrierOpt.takeover` | `CarrierDrain.new` (a request in `Accept`: the relay serves the old carrier to the party's DRAIN, then this one: `handoff`) |
| `carrierOpt.sel` | `AnonCarrier.bad` (the relay measures the carrier it sends on, `watchCarrier`, and writes `NoticeMigrate` once: the party's migration starts) |
| `RelayEnd.cur` | `CarrierDrain.rh`, `AnonCarrier.rcur` |
| `RelayEnd.r`, `RelayEnd.b`, `RelayEnd.me`, `RelayEnd.tok` | abstracted: the end's identity (its relay, box, side and token) |
| `HTTPMailbox.hout`, `RelayEnd.hop` | `CarrierResume.base`, `CarrierResume.acc`, `CarrierResume.rcv` (what a side wrote, kept until the other side's ACK: the party's up, the relay's down in its `down`; the relay's count of the frames it queued in its `upN`) |
| `HTTPMailbox.hin` | `CarrierResume.rcv` (the frames the party counted: taken by its consumer or its backlog) |
| `HTTPMailbox.hsent`, `HTTPMailbox.hbytes`, `HTTPMailbox.ackc`, `carrierHop.wake` | `CarrierResume.acks` (the last ACK written; the reader's ask for the next, every hopAckEvery frames or hopAckBytes: when an ACK is sent is the model's free choice, its value cumulative) |
| `clientCarrier.resume`, `carrierOpt.resume` | abstracted: a constant of the carrier (asked with `Carrier-Resume`, a WebSocket's `WSProtoResume`, or a chained claim's `Resume`, to a relay that drains: AnonChain/ChainClaim.tla); without it (a relay that does not drain or is from before, a `Client.Dial` of its own) CarrierResume does not apply and a cut loses what was in flight (the Conn resends: AnonAck.tla; a raw consumer fails with `errHopGap`) |
| `clientCarrier.from`, `clientCarrier.skip` | `CarrierResume.skip` (FROM read on this carrier; the resent frames still to skip) |
| `carrierHop.relief`, `box.hops` | `CarrierWindow.fin` (the relay ended a party's carrier after what it wrote on it, for the two-way wait: `relayHop.held` and `relayHop.waiter` are the model's `Holds` and `Waits`, read by `box.hopJam` through `box.hops`; `relief` tells the waiting writer) |
| `box.q` | `CarrierDrain.rs`, `AnonCarrier.box` (the frames the relay holds for an end: the next carrier is served from where the last left off) |
| `box.gone` | `CarrierDrain.cl` (the end's CLOSE taken: its stream no longer counts) |
| `box.freed` | `CarrierDrain.rs` (N+2: the box ended, END on the held carrier, a new carrier refused) |
| `box.out`, `box.outN` | abstracted: a frame being written stays held until its write returned (`serveDown`; one a carrier, a pool's carriers one each, counted toward `Window`); the models' `RSend` is that write, and a carrier that breaks under it loses the frame (`AnonAck`'s `LoseData`) |
| `box.st`, `box.reason`, `box.err` | abstracted: AnonShare.tla's session states and the end's reason; the carrier models see only the end (`REnd`) |
| `box.attGen` | `ShareGone.ag` (the end's attaches from none; `ShareGone.att` is `box.att > 0`) |
| `box.prog`, `box.stall`, `box.idle`, `box.att` | abstracted: AnonShare.tla's progress, stall and abandon bounds (the box's lifetime), not the order of frames |
| `box.moved`, `box.movedN` | `AnonShare.mv` (the claimed share's last progress, the claim or each `MaxRecord` of body bytes written to the ends; past the join life `claimedQuiet` without it ends the share) |
| `box.seen` | abstracted: AnonShare.tla's handshake order (PAKE, CONFIRM), before the carrier models start |
| `HTTPMailbox.life` | abstracted: how long the relay says an app's box lives (`Limits.AppLife`, send `spec/PeerLife.tla`), read by the app alone; no carrier step reads it |
| `box.app`, `Client.App` | `AppPool.named`: the box counts against the apps' part; not the order of frames |
| `box.at`, `Client.At` | `CodeJoin.sh`: the share's code placement as its open named it (its `relay`, `digits`); a claim naming another spends nothing |
| `box.paid`, `box.flowed` | abstracted: until when the share's bytes are paid for at its part of `Limits.Rate`, and the last second it moved any (`Rendezvous.pace`); a leg or a WORD is held that long before it is carried, a delay every step already allows, never a drop, a reorder or an end |
| `box.cap`, `box.tier` | abstracted: the share's cap and its Plus pass's tier (spec/PlusPass.tla: cap by tier, no day budget with a pass), not the order of frames |
| `box.sigOnly`, `box.signals` | abstracted: a free share opened while the free relay is paused, and why: an allowance of bytes (SignalBytes, refilled at SignalRate) past which a frame or a leg ends the session with ErrPaused, one more relay close as the share cap's cut is; not the order of frames (the allowance: `RelayBudget.sig`) |
| `box.v`, `box.pass`, `box.share`, `box.gen`, `box.lease`, `box.renewAt` | abstracted: the verifier that spent the share's Plus pass, the pass, share id and tenure at the issuer, its lease's end and next renewal (spec/PlusPass.tla `lease`, `carry`, `Renew`, `Lapse`), not the order of frames |
| `box.may`, `box.booked`, `box.renewed`, `box.used` | abstracted: the bytes the share's Plus pass may carry in this tenure, those booked at the issuer, the renewal on its way that books more (spec/PlusPass.tla `may`, `Book`), and the sender's word that the transfer used the pass up (`EndShare`'s `f`); a leg or a WORD waits until its bytes are booked, a delay every step already allows, never a drop or a reorder |
| `box.bound`, `box.rid` | `ShareAddr.rb` (the relay holds the rid the sender's BIND bound to the box, W2; dropped with the box: `BindWithBox`) |
| `box.relayed`, `box.relaying` | abstracted: a count of the bytes `Take` already charged and whether they reached `RelayedFrom`, read only by `OnRelayed` (the relay's metrics); no action reads them, so no model state depends on them |
| `box.claimer` | abstracted: the source whose budget of failed claims an hour the claim counts to (and its IPv6 site's; `Limits.FailedClaims`, limits.go), until the sender's CONFIRM or the box's end settles it; it refuses a later claim before that claim's code is looked up, so no model action or state of this box depends on it |
| `box.from`, `box.site`, `box.waits` | abstracted: the opener's source, and its IPv6 site (a /48), the share is counted to and whether it waits for a receiver there (`Limits.Held`, limits.go), taken at the open, `waits` given up at the claim and `from` and `site` when the box is freed; they refuse an open before a box exists and never a claim, so no model action or state depends on them |
| `box.reported`, `box.reports`, `box.peers` | abstracted: each end's one REPORT taken, how many it sent, and the share's nf1 peers' public sources (`BoundShare.Peers`), read only by `OnReport` (the relay's metrics); a REPORT is never forwarded or charged, and one no app sends (over `maxReport` bytes, past `maxReports` an end) ends the box as any frame a share never sends does (AnonShare.tla `Free`), so no model action or state depends on them |
| `box.kind`, `box.sid`, `box.channel`, `box.tok`, `box.dl`, `box.claimed`, `box.bytes`, `box.src`, `box.want`, `box.key`, `box.idx`, `box.wake` | abstracted: AnonShare.tla's identity, budgets, deadlines and the relay's timer heap; `wake` a wake-up |

## CarrierNet.tla: a device that changes its network has a carrier again

`CarrierNet.tla` models a share party's carrier while its device changes
networks. A phone leaves the Wi-Fi between the code and the Accept: the
carrier's connection carries nothing from then on, neither end is told, and
the receiver's ACCEPT was heard once the silence bound ended it, 45 s after
its last byte. The party now hears of the change (`Client.Net`) and ends
what the route has left; CarrierResume.tla says what the next carrier does
with the frames of the one before.

| action | Go |
|---|---|
| `Move` | the device's network changed (`Client.Net` tells it, or nothing does) |
| `Back` | the device has a network again |
| `Join` | a change that leaves the route to the relay as it was |
| `Hear` | `core/anonshare` `HTTPMailbox.netChanged` (a carrier that stays is pinged at once: a reset ends it) |
| `Dial` | `core/anonshare` `HTTPMailbox.run`, `HTTPMailbox.onNetwork`, `HTTPMailbox.useQUIC` |
| `Up` | `core/anonshare` `HTTPMailbox.run` |
| `SpareUp` | `core/anonshare` `HTTPMailbox.spareLoop` |
| `Silence` | `core/anonshare` `carrierSilence`, a dial's own bound |

Invariants (`CarrierNet.cfg`: three changes, 489 distinct states): `Prompt`
(the silence bound ends a carrier only where a change was not told),
`NothingLeft` (the changes told and acted on: no carrier, dial or spare of
a network before), `KeepsLiving` (no change ends a carrier whose route
stands). Liveness: `Recovers` (the changes over, a carrier lives, told or
not). Mutants (`make spec-mutants`): `deaf` (nothing ends at a change, the
code before), `keeps-dial` and `keeps-spare`, each caught by `NothingLeft`;
`cut-always`, caught by `KeepsLiving`. Witnesses: `WitnessHeardAndBack`,
`WitnessUntoldWaited`, `WitnessKeptAcrossJoin`. Go tests: `core/anonshare`
`TestNetworkChangeDropsTheSpare`, anoncli
`TestNetworkChangeBeforeTheAccept`; Go mutants `net-deaf`, `net-spare-kept`,
`net-cut-always`, `net-kept-unasked` and `net-dial-kept`.

### Environment assumptions

| assumption | source |
|---|---|
| a connection made from an address the route to the relay no longer leaves from carries nothing | RFC 9293 3.3.1 (a connection is its two addresses and ports); a host with both networks up may still pass it, and then loses only one round trip or two to the next one |
| a network left is not the one the device is on when the burst of changes settled (`Move` counts up). Back on it within that moment, 0.1 s, a dial begun on the one between may hang for its own bound | `relay/client/agent` `netSettle` |

### Code map (drift check)

| what the spec models | file |
|---|---|
| a change of the device's network, for the carrier, its dial and its spare | `core/anonshare/network.go`, `core/anonshare/client.go`, `core/anonshare/quic.go` |

## CarrierResume.tla: a cut carrier loses no frame (the hop's resume)

`CarrierResume.tla` models one direction of a share party's carrier hop
to the relay cut while frames are in flight (a silence bound, a network
gone; the starved takeover tests lost raw frames that way: "frame 1293
lost or out of order"). A raw mailbox consumer has no record layer to
resend one. To a relay that drains carriers (`Rendezvous.Drain`, open's
and claim's "drain") a party's carrier request says `Carrier-Resume: 1` (a
WebSocket's its subprotocol, a chained claim its `resume`: AnonChain/ChainClaim.tla);
on that carrier both sides keep every frame they write (not a NOTICE, not
END) until the other side's cumulative ACK covers it, and each starts the
carrier with FROM(b): the frames after the b-th follow, the first of them
possibly ones the reader has, which it skips. This is XMPP stream
management's resumption (XEP-0198: the handled-stanza counter `h`, `<a
h=.../>`, and on resumption the resend of what `h` does not cover) on
one hop. The other direction is the same code reversed. The reader counts
a frame once its consumer (or its backlog) took it: a frame it holds when
the carrier dies is dropped uncounted and resent. A writer keeps at most
`hopKeep` bytes; past it the oldest go, and a cut then shows a gap (FROM
beyond what the reader counted), which ends the share loudly (`NoticeLost`,
`errHopGap`), never a silent loss. A resumed reconnect lost nothing, so it
is not counted (`Reconnects`): the Conn does not rewind for it. A relay
that drains cuts a carrier for its takeover, any relay's or party's
silence bound cuts a starved one (`Cut(why)`). The hop resumes only where
the relay drains (`drains`, chosen at `Init`; a later change reverted
the resume between relays on every relay: it protects no production path, every
data path runs under a Conn that resends end to end, and it cost the
relay 2-4x the memory per share, or 30x the throughput when bounded). On a relay that does
not drain (production's) a cut is unresumed: no FROM, the writer forgets
what it kept, and a raw consumer (no Conn) ends loudly with `errHopGap`
once a frame went (`ucut`, `gap`): every frame or that error, never a
silent gap.

| action | Go |
|---|---|
| `Accept` | `core/anonshare` `HTTPMailbox.Send` (`keep`, `hopOut.add`), `serveDown` (`hopOut.add` before the write) |
| `Write` | `core/anonshare` `HTTPMailbox.Send`, `serveDown` |
| `Read` | `core/anonshare` `HTTPMailbox.read` (`hopRead`: FROM, the skip), `serveUp` (FROM, the skip) |
| `Take` | `core/anonshare` `HTTPMailbox.took` (the consumer or the backlog took it), `serveUp` (`RelayEnd.Send` queued it: `upN`) |
| `Ack` | `core/anonshare` `clientCarrier.ping` (ACK every `hopAckEvery` and at its pings), `serveDown` (an ACK before its next frame, or woken by `serveUp`) |
| `TakeAck` | `core/anonshare` `hopRead`, `serveUp` (`hopOut.ack`) |
| `Cut` | the carrier dying (`clientCarrier.kill`: the party's silence bound, a write error, `drain`'s takeover; the relay's read deadline) |
| `Reopen` | `core/anonshare` `HTTPMailbox.resend` (from `run`, while it reads the new carrier), `serveDown` (its first writes); unresumed (a relay that does not drain): `HTTPMailbox.run`'s reopen (`lost`: `gap` closed for a raw consumer, `broke` counted for the Conn) |
| `Finished` | (every frame arrived, or the share ended at a gap) |

Invariants (`CarrierResume.cfg`: three frames, two cuts, nothing dropped,
both relays (draining or not), 6698 distinct states; `CarrierResumeSmall.cfg`: one frame kept): `Kept`
(what the consumer took is 1..n in order: nothing lost, duplicated or
reordered), `NoSilentGap` (a gap only after the writer dropped a frame no
ACK covered or an unresumed cut), `ResumeOnlyWhereDrains`. Liveness (`CarrierResumeLive.cfg`, in `make spec`): `Completes`. Mutants
(`make spec-mutants`): `no-resend` (the new carrier goes on where the old
one was, the code before: what the cut held is lost) and `trim-on-write`
(a frame forgotten once written, no ACK), each caught by `NoSilentGap`;
`no-skip` (the resent frames the reader has delivered again), caught by
`Kept`; `resume-everywhere` (the resume between relays on a relay that does not
drain), caught by `ResumeOnlyWhereDrains`; `silent-gap` (an unresumed cut
that does not end the raw consumer: the code before), caught by
`Kept`; `count-at-read` (counted when read: the one held for the consumer
when the carrier died is never resent; keeping it instead held the
consumer, and so its Send, for the new carrier's resend, two Conns
deadlocked), caught by `Kept` and `Completes`. Witnesses:
`WitnessResent` (every frame arrived across a cut, a resent one skipped),
`WitnessHeldAcrossCut` (a cut dropped the frame the reader held, and
every frame arrived), `WitnessSilenceResumed` (on a relay that drains,
every frame arrived across a silence cut, a resent one skipped),
`WitnessUnresumedGap` (on a relay that does not drain, a cut ended the
raw consumer with `errHopGap`, nothing dropped past K), `WitnessGap` (`CarrierResumeSmall.cfg`: a gap after
a drop). Go tests: `core/anonshare` `TestCutKeepsRawFrames` (raw frames
both ways, a party's carrier cut every 40 ms: each once, in order; red
before), `TestCutUnderConn` (the record layer over the same cuts),
`TestDeadCarrierFrameUncounted`, `TestCloseDuringResend` (outside the
model: Close ends a carrier still writing its resend; it hung before),
the starved `TestTakeoverDrains` and `TestTakeoverSlowAnswer`, and the Go
mutants `no-resend`, `relay-no-resend`, `no-skip`, `relay-no-skip`,
`trim-on-write`, `count-at-read`, `resumed-counted` and
`close-spares-resend` in `testdata/anonshare-mutants.txt`.

### CarrierResume.tla: the inductive invariant

TLC checks `Kept` and `NoSilentGap` at N = 3, K = 3, MaxCuts = 2 (the
bounds table above). `CarrierResumeInd.tla` gives both an
inductive invariant, `IndInv`, which Apalache 0.63.0 checks for every N,
K and MaxCuts and every offset (acc, base, pos, rcv, skip, held and the
frames' numbers are unbounded SMT integers): `Init` implies it, and one
step of `Next` from any state it allows keeps it; `KeptInd` (it, the
consumer's frames 1..rcv, `Len(got) = rcv`) is kept the same way, so
`Kept` holds in every reachable state. What it says: the held frame is
rcv + 1 and nothing is skipped while one is held; a cut carrier holds
nothing; FROM only at the carrier's head, then consecutive frames up to
pos - 1; the reader's next data frame, after the duplicates it skips, is
the one after what it read; on a relay that does not drain, no skip and
the reader never ahead of the writer; and until a drop or an unresumed
cut, neither base, an ACK nor a FROM is past rcv (`NoSilentGap`).
Mutants, each breaking the step: `no-skip`, `count-at-read`, `silent-gap`
(`Kept`'s part), `no-resend`, `trim-on-write` (`NoSilentGap`'s part).
Result: proved for unbounded sizes and offsets, with one bound left:
Apalache's sequences have a fixed capacity, so the step is checked from
states whose carrier, ACK queue and consumer frames are at most 4 long
(`Cap`; `IndInv` relates neighbouring frames only, which is why 4 is
taken as enough, not proved). `make spec-apalache`
(`scripts/spec-apalache.sh`, the scheduled spec-full job, about 1 min).
`Completes` (liveness) and `ResumeOnlyWhereDrains` are not in it.

### Environment assumptions

| assumption | source |
|---|---|
| a carrier delivers its frames in order until it dies; a cut loses any suffix of what was in flight either way, never a frame in the middle | RFC 9293 3.10, RFC 9000 2.2 (a stream's bytes in order) |
| only one carrier of an end is read and written at a time: the relay serves a new one once the old one ended (`serveCarrier`: `old.done`, `handoff`); the party reads the next once the old one's read returned (`run`) | `core/anonshare` `serveCarrier`, `HTTPMailbox.run` |
| cuts are finite (`MaxCuts`; `Completes` needs it): a carrier lives long enough to carry its resend and a frame more. Cut faster than that, the hop makes no progress until the relay's stall bound ends the share (a cut every 80 ms under `-race`; `cutEvery` cuts a carrier only once it took a frame) | the silence bound (45 s in production), a network change |

### Code map (drift check)

| what the spec models | file |
|---|---|
| the keep, the ACKs, FROM and the resend, both sides | `core/anonshare/resume.go`, `core/anonshare/client.go`, `core/anonshare/serve.go` |

## CarrierWindow.tla: two-way bulk passes the relay's bounded keep

`CarrierWindow.tla` models both directions of the hop's resume at once,
under the relay's bounded keep. `CarrierResume.tla` has one direction and
a writer that forgets its oldest frame past K; the relay forgets none:
once its keep's charge is used it writes no more on a carrier until the
party's ACK frees a frame (`keepRoom`; QUICBudget.tla `Keep`, `TKeep`),
so its keep is a window of W frames. A party's ACK travels up the same
carrier as its own frames, behind the ones written before it, and the
relay reads a carrier in order: a frame the box has no room for (its
window is one frame a way) holds the ACKs behind it. With bulk both ways
the four waits close a ring (`Jam`): each relay writer waits for its
party's ACK, each ACK sits behind a frame its reader holds, each box
waits for the other writer. No frame ends it, and nothing is lost, so the
share stood still until a silence bound cut a carrier, and after the cut
it stood again: the party's ACK went once (`asent`), on the carrier that
died. The relay sees the ring when its fourth wait starts (`box.hopJam`)
and ends one party's carrier after what it wrote on it (`Relief`: a FIN,
never a cut, so the frames written are read); the party reads to that
end and opens its next carrier (`End`), and every resumed carrier starts
with FROM and then the ACK of all its side took (`Reopened`), ahead of
any frame, so the relay reads it whatever follows. That first ACK also
covers one lost with a cut carrier (`Cut`).

| action | Go |
|---|---|
| `Send` | `core/anonshare` `HTTPMailbox.Send` (a party's frame up its carrier, at most what the carrier's flow control holds unread) |
| `Ack` | `core/anonshare` `clientCarrier.ping` (the ACK of what its consumer took, once: `hsent`) |
| `TakeAck` | `core/anonshare` `serveUp` (`hopOut.ack`: the relay's keep frees) |
| `Queue` | `core/anonshare` `serveUp` (`RelayEnd.send` queued the frame in the box: `upN`; it holds the frame while the box is full, `relayHop.held`) |
| `Keep` | `core/anonshare` `serveDown` (`RelayEnd.Recv`, then `keepRoom` and `hopOut.add`: at most the keep's charge unacked, `relayHop.waiter` while it waits) |
| `Resend` | `core/anonshare` `serveDown` (a resumed carrier's first writes: what the relay keeps) |
| `Take` | `core/anonshare` `HTTPMailbox.took` (the party's consumer took the frame: `hin`) |
| `Relief` | `core/anonshare` `box.hopJam` (called as each of the four waits starts), `keepRoom` (`carrierHop.relief`), `serveCarrier` (`downRelief`: `lingerClose`'s FIN) |
| `End` | `core/anonshare` `HTTPMailbox.read` (the carrier's end after its frames), `HTTPMailbox.run` (the reopen) |
| `Reopened` | `core/anonshare` `HTTPMailbox.resend` (FROM, then `ACK(hin)`, then what the relay has not acked), `serveDown` (FROM, `ACK(upN)`, its keep) |
| `Cut` | the carrier dying with what is on it (`clientCarrier.kill`, the relay's read deadline) |
| `Finished` | (every frame arrived both ways) |

Invariants (`CarrierWindow.cfg`: three frames each way, a keep of one
frame, a carrier that holds two, one cut; 13537 distinct states):
`NoLoss` (no party reads past its next frame, relief or cut), `Bounded`
(the relay keeps at most W frames a flow: the relief does not buy
progress with memory). Liveness (`CarrierWindowLive.cfg`, in `make
spec`): `Completes` (every frame arrives both ways). Mutants (`make
spec-mutants`), each caught by `Completes`: `no-relief` (the relay waits
on in the ring: the code before), `no-lead-ack` (a resumed carrier
starts without the ACK: the ring closes again after a relief or a cut,
the code before for a cut) and `relief-cuts` (the relief cuts the
carrier at once: what the relay wrote on it is lost with it, resent, and
the ring closes again with nothing read). Witnesses: `WitnessJam` (the
ring is reachable), `WitnessRelief` (every frame arrived after a
relief), `WitnessCut` (every frame arrived across a cut). Outside the
model: which party's carrier ends (the first whose writer waits), and
the party's wait before its next carrier (`retryFirst`). Go tests:
`core/anonshare` `TestBothWaysBulkPassesTheRelaysWindow` (bulk both
ways, no cut, the silence bound out of reach: red before, to the
deadline), `TestBothWaysBulkResumesAfterBothPause` (the ring certain:
both parties write while neither reads, then both read),
`TestResumedCarrierLeadsWithItsAck`, `TestCutKeepsRawFrames` (the same
ring between its cuts: its flake), and the Go mutants `no-relief` and
`no-lead-ack` in `testdata/anonshare-mutants.txt`.

## QUICBudget.tla: the share relay's one receive budget over its QUIC carriers

`QUICBudget.tla` models the share relay's budget over its QUIC carrier
connections (`core/anonshare/budget.go`): the relay's box (`BoxBudget`:
GOMEMLIMIT, else 35 % of MemTotal, less 15 % of it and the relay's idle
RSS) charged by carrier. A share is charged its TCP carrier's stalled
worst case, 1.5 MiB (`shareReserve`, the model's `TCPCost`): its base,
415-431 KiB of RSS a stalled transfer in check-scaling gate 6 (`TBase`),
and its carrier's keep (the hop resume's frames written, not yet acked)
up to `tcpKeepFree`, the reader's ACK interval, 1.06 MiB, which a stalled
receiver's socket takes and no ACK frees (`TKeepFree`, `TFill`;
`TestShareReserveCoversTCPKeep` checks the bytes): the admission cap `Sessions` is at most the box over it,
and the QUIC legs get only what the full cap leaves (`Limits.QUICPool`,
the model's `Reserve`), so a QUIC leg never takes room a share would be
admitted to. A new connection (a QUIC leg, its stripes together) is
charged 3.25 MiB (`legCost`, the model's `Init`: what check-scaling's
stalled QUIC transfer held of the relay's RSS, 2.83-3.11 MiB with the
hop's resume keeping what it wrote to the stalled receiver, rounded up to
256 KiB; its first window of 128 KiB in it) before its handshake or refused there (CONNECTION_REFUSED: the
party's race, or a migration's spare, stays on the HTTPS stream; never an
error, never a refused share); the relay tells a TCP leg it measured bad
to move to QUIC (`NoticeMigrate`) only when `QUICCarriers.Room` says the
pool holds one more leg now (`Rendezvous.QUIC`): without room the leg
is not told and stays on TCP; its window grows toward 16 MiB only while its reader
keeps up, each growth asked of the pool first (quic-go's
`AllowConnectionWindowIncrease`, quiclink's `ConnWindow`); a share whose
receiver stopped reading is stalled and its sender is not read
(`RelayEnd.Room`, `RelayEnd.Send`), so it never gets more; a connection's
end gives its charge back. The relay's keep on a leg (the hop resume's
frames written and not yet acked, `resume.go`) past the receiver's first
window (`keepFree`, 1 MiB, in the charge) is asked of the pool before the
write, twice its bytes (the keep and quic-go's copy in flight;
`keepCharge.fit`): refused, the relay writes no more on that leg until the
party's ACK frees some (`keepRoom`: backpressure, nothing dropped); a
stalled receiver sends no ACK, so its keep stays.

| action | Go |
|---|---|
| `Notice` | `core/anonshare` `serveDown`'s `NoticeMigrate`, asked of `Rendezvous.QUIC`'s `QUICCarriers.Room` first |
| `Accept` | `core/anonshare` `quicBudget.connContext` (quic-go `Transport.ConnContext`: the first window, or the connection refused) |
| `Grow` | `core/anonshare` `quicBudget.grow` (quiclink `Config.ConnWindow`, quic-go `AllowConnectionWindowIncrease`) |
| `Stall`, `Unstall` | `core/anonshare` `RelayEnd.Room`, `RelayEnd.Send` waiting on the peer's full queue: `serveUp` reads no more of the sender (quic-go sends no window update) |
| `Keep` | `core/anonshare` `keepRoom`, `keepCharge.fit` (serveDown, before a kept frame's write; a TCP carrier's keep too, on a grant of its own: `keepChargeOf`) |
| `KeepAck` | `core/anonshare` `hopOut.ack` (serveUp, the party's ACK), `keepCharge.fit` giving back the surplus |
| `TFill`, `TDrain` | `core/anonshare` `keepRoom` (a TCP carrier's keep up to `tcpKeepFree`, uncharged: in `shareReserve`); `hopOut.ack`, the carrier's end |
| `Join`, `Leave` | `core/anonshare` `RelayEnd.join` (a `PoolHeader` join: under `Rendezvous.Pool`, `QUICCarriers.chargePool`'s `poolCost` before the 101, else 409 `errPoolRefused`) and its leave (the pool carrier's end) |
| `TKeep`, `TKeepAck` | `core/anonshare` `keepChargeOf`'s own grant for a TCP carrier (`Rendezvous.QUIC`'s pool; a relay with none takes no `TKeep`: its keep stays at `tcpKeepFree`), `keepRoom`/`keepCharge.fit` past `tcpKeepFree`; `hopOut.ack` and `keepCharge.done` (the carrier's end) give it back |
| `Close` | `core/anonshare` `quicBudget.release` (the connection's context ended: closed, broken, or its handshake failed) |

Invariants (`QUICBudget.cfg`: three connections, each beside a share on
TCP, a box of 36 units of 256 KiB of which the shares' reserve holds 18
(six a share: two base, a keep's free floor of four), a leg charged thirteen and
its window growing to fifteen, its keep to two past the first window;
`make spec`, 206400 distinct states, 17 s):
`WithinBudget` (granted <= the pool), `WithinBox` (what the shares on TCP
hold, their keeps' free floors included, and what the legs hold stay
inside the box), `Accounted` (the count is every
open connection's window: no leak), `StalledNoGrowth` (a stalled share's
window stays), `NoticeWithRoom` (no leg is told to move to QUIC while
the pool cannot hold it); `WithinBox` and `Accounted` count the keeps too. Mutants (`make spec-mutants`), each caught: `admit-over`
(a connection admitted past the budget: `WithinBudget`), `grow-over` (a
growth not asked of the budget: `WithinBudget`), `stalled-grows` (a
stalled share's window grows: `StalledNoGrowth`), `leak` (a closed
connection's window kept: `Accounted`), `tcp-cost` (a QUIC leg charged a
TCP share's 1.5 MiB: `WithinBox`), `notice-no-room` (a leg told to move
without room: `NoticeWithRoom`), `keep-unbudgeted` (a keep grown without
the pool's grant: `WithinBudget`), `share-tcp-base` (a share charged its
TCP base alone, 512 KiB, its carrier's keep uncharged: `WithinBox`). Witnesses, each reached:
`WitnessFull`, `WitnessRefused`, `WitnessGrown`, `WitnessStalledHeld`,
`WitnessTold`, `WitnessNoRoom`, `WitnessKept`, `WitnessKeepHeld`,
`WitnessTKept`, `WitnessTFree`, `WitnessJoined`, `WitnessPoolFull`. The pool: a share's end's
pool carriers (`Join`, `Leave`; one share stands for each, the charge
being per connection), each charged `PoolCost` (256 KiB, `poolCost`)
before its 101, at most `PoolMax` (`Rendezvous.Pool` less the first
carrier; 1 in the model); mutants `pool-uncapped` (`TypeOK`), `pool-over`
(`WithinBudget`), `pool-uncharged` (`Accounted`); Go mutants
`pool-uncharged` (`TestPoolCharged`), `pool-uncapped`, `pool-no-first`
(`TestPoolRefusedLeavesCarrier`); `make spec` with the pool (`PoolMax` 1),
1585008 distinct states, 75 s on 4 workers with `-coverage 1`.
Go tests: `core/anonshare` `TestQUICBudget*`, `TestQUICPoolCharges`,
`TestBoxBudgetFormula` (a Go mutant of each of `admit-over`, `grow-over`,
`leak`, `quic-leg-tcp-cost`, `quic-pool-takes-share-room`, and
`migrate-without-room` (`TestMigrateNoticeAsksRoom`), and
`keep-unbudgeted` (`TestQUICKeepCharged`), `tcp-keep-uncharged`
(`TestTCPKeepCharged`) and `share-tcp-base`
(`TestShareReserveCoversTCPKeep`) fails one; `tcp-no-keep` (the relay keeps
nothing: `TestTCPCarrierCutResumesExact`, a TCP carrier killed mid-transfer
loses bytes) is why the keep stays and is charged; `stalled-grows` by removing
`Room` alone is equivalent: `Send` waits on the same full queue).

### Environment assumptions

| assumption | source |
|---|---|
| a QUIC receiver's connection window bounds what the peer may send beyond what was read; it grows only by a MAX_DATA the receiver sends | RFC 9000 4.1, 4.2 |
| quic-go calls `AllowConnectionWindowIncrease` before every growth of a connection's window, auto-tuning's and a stream's minimum alike, and grows only on a read | quic-go `flow_controller_connection.go`, `flow_controller_base.go` |
| `Transport.ConnContext`'s error refuses the connection before its handshake; its context ends when the connection does, a failed handshake included | quic-go `transport.go`, `server.go` |

### Code map

| what | file |
|---|---|
| the box, its formula, the caps inside it and the QUIC pool | `core/anonshare/budget.go`, `core/nf1anon/nf1anon.go` |
| the relay's QUIC carriers' windows | `core/anonshare/quic.go` |

## SharePort.tla: a share sender's agent link on the share relay's one UDP port

`SharePort.tla` models one UDP socket of a share relay and what shares it:
the share carriers, QAD, the clients' data connection and the agent link of
a share's sender, one QUIC Node told apart by the ALPN of the TLS handshake
(RFC 7301; `dataplane.AgentLinkALPN`). Without it a sender's bytes reach
such a relay over TCP alone, whose window one lost packet in 200 keeps at
0.2-0.3 MB/s at 165 ms. The sender's race is RelayLeg.tla's (relay's spec):
QUIC first, TCP after its head start, the one that takes the race sends the
bind hello and the other is closed before one. New here is what the shared
socket adds. The relay offers it in a word an agent from before it does not
read (`dataplane.AgentLinkShared`): one that read the older word would dial
the port with the carriers' ALPN. Every connection is charged to the
carriers' one pool (QUICBudget.tla) before its handshake; one past it is
refused, and that sender takes TCP. The agent link's drain leaves the
socket's Node to the others. A connection of the link that dies ends its
leg, not the share: the next leg starts at the count the receiver took
(link's pathswitch), and a share whose legs die too often ends with an
error, never with a short file under its name.

| action | Go |
|---|---|
| `Flip` | the environment: a network that drops UDP, or passes it again |
| `Arrive` | `core/anonshare` `quicBudget.connContext` (the connection charged, or refused before its handshake) |
| `Choose` | `core/anonshare` `ListenQUIC`'s `ServedPeer` (`QUICConfig.Other`, `Named`, `Peer`, else a carrier; an ALPN none of them names ends the handshake); `core/session` `ShareLink.Peer`, `agentLink.verify` (a token no live primary holds) |
| `Leave` | `core/anonshare` `quicBudget.release` |
| `QDial` | relay `client/agent` `linkPlan` (a share takes a shared offer, any other agent none), `dialQUICFirst`, `agentLinkALPNs`; `core/session` `agentLink.ask` (the offer) |
| `QUp`, `QFail` | relay `client/agent` `dialQUIC`: the handshake done or refused; no answer, remembered as UDP's failure (`quicAnswered` tells them apart) |
| `TDial`, `TUp`, `TWin` | relay `client/agent` `agentLink.connect`: TCP after QUIC's head start, its grace, `linkRace.take`, QUIC's connection closed |
| `QTake`, `QBind` | relay `client/agent` `dialQUIC`: `linkRace.take`, then the hello; `core/session` `agentLink.quicAgent`, `bind` |
| `QGive` | relay `client/agent` `linkRace`: a QUIC connection whose hello failed gives the race back |
| `Send` | `core/session` `agentLink.open` on `quicNode()`, or on the TCP Node: a session is on one connection |
| `Recv` | the receiver's `client/pathswitch` reader: in order, from the count it took |
| `Cut` | a link's connection ended (its idle timeout, a reset); the sessions go on by the frame streams, or by a new link |
| `Finish`, `GiveUp` | the receiver's end: the file verified and named, or the share's error |
| `Drain` | `core/session` `agentLink.drain`: `quicNode` and `ask` give the shared Node no more; the Node's own drain is `QUICCarriers.Close` |

Invariants (`SharePort.cfg`: a share of two bytes, a pool of one, one other
connection of any kind: 333264 distinct states; `SharePortTwo.cfg`: two
others and a pool of two: 533226; `make spec`), with the liveness property
`Ends` (the share ends, whole or with an error, UDP blocked or not):
`Prefix` (nothing lost, twice or out of order), `OneTransport` (one bound
connection, and each leg's frames on one), `ClassOnly` (a connection is
served by what its ALPN names, or refused), `AskedAsAgent` (the sender's is
never taken for a carrier's), `WithinPool`, `Accounted`, `OthersGoOn` (the
agent link's drain ends no other connection), `WholeIsWhole`,
`OldKeepsTCP`. Mutants (`make spec-mutants`), each caught: `loser-carries`
and `hello-first` (`OneTransport`), `unknown-served` and `forged-bound`
(`ClassOnly`), `admit-over` (`WithinPool`), `leak` (`Accounted`),
`drain-node` (`OthersGoOn`), `cut-as-whole` (`WholeIsWhole`), `stale-leg`
(`Prefix`), `old-word` (`AskedAsAgent`), `no-tcp-fallback` (`Ends`).
Witnesses, each reached: `W_QUIC`, `W_Fallback`, `W_DiedOnQUIC`,
`W_PoolFull`, `W_Error`, `W_Refused`.

Go tests: `core/session` `TestShareLinkOffer`, `TestShareLinkBinds`;
`core/anonshare` `TestQUICCarriersNamed`; relay `client/agent`
`TestAgentLinkSharedPort`, `TestAgentLinkRaceLoserNeverBinds`; the share
engine's loss matrix and stopped-device tests, whose relays serve this port
(`relaycoretest`, `memnettest.Net.ShareQUIC`).

### Environment assumptions

| assumption | source |
|---|---|
| a TLS server that finds no protocol of its own in the client's ALPN ends the handshake (`no_application_protocol`) | RFC 7301 3.2, RFC 9001 8.1 |
| a client address is validated before the relay sends it more than three times what it received | RFC 9000 8.1; quic-go `server.go` |
| UDP on a network may be dropped at any time, and an idle QUIC connection then ends by its timeout | RFC 9000 10.1 |

### Code map

| what | file |
|---|---|
| the agent link on a shared socket: its offer, its names, its drain | `core/session/agent_link_share.go`, `core/session/agent_link.go` |
| the socket's protocols and their pool | `core/anonshare/quic.go`, `core/anonshare/budget.go` |

## PlusPass.tla: the anonymous Plus pass

`PlusPass.tla` models the Plus pass
(`core/pluspass`): Privacy Pass's
publicly verifiable token (RFC 9578 type 0x0002, blind RSA RFC 9474). The
issuer verifies a store purchase and blind-signs at most a tier's budget of
passes per purchase and key epoch, which for Plus is a calendar month, since
a month's key signs new passes in that month only (20 of 50 GB, 1 TB; one-off:
one of 250 GB, its own key, issued only within 7 days of the purchase: one
phone move). Relays are ephemeral:
they live hours to months and may vanish without draining, so a pass names
no relay and any listed relay takes it; the issuer holds the one spent set.
A relay refuses a pass of a tier its config does not take ("not here",
`ErrNotHere`, notice 19, before the issuer is asked: nothing spent); else
it asks the issuer to spend the pass for the share (a share id the client
picks, the same on every retry of that share). The issuer checks the
signature and the key's epoch, then its record of the pass
(the holder lease; Gray and Cheriton, "Leases", SOSP 1989): none is a
spend, and the calling relay holds the share under a lease; a record of
another share, or of a share that finished, is refused (spent); the one
peer the holder named, calling under a live lease, is ok again
(idempotent); any other relay is refused as held (`ErrHeld`, notice 20: the
pass kept); a record the holder released, whose lease expired, or that the
calling relay itself holds with no peer (it lost the answer, or its end of
the share was lost), is taken over by the calling relay, which replaces the
chain (a new tenure: a fencing token, Chubby's sequencers, so a renewal or
end of an older tenure changes nothing). A retry never burns a second pass. Every record change is appended and fsynced, then applied and
answered. A relay carries a share while its own lease is live: it renews
(`Renew`; the holder may name its peer once), stops when a renewal is
refused or its lease lapses, and at the share's end tells the issuer
how many bytes it carried and whether the client that holds the pass said
that the transfer used it up (`anonshare.Report.Used`: spent for good; else
released). So a transfer that failed, was refused, cancelled or lost its
network costs no pass, and its next try takes the same one
(`FailureKeepsPass`). A client that never says so is bounded by what relays
carried: the issuer keeps for each pass the bytes of its ended tenures and
those booked in the tenure that holds it, and grants none once they are
`Key.Bound`, twice the tier's cap (`CarriedBound`). A relay books bytes
before it carries them (`Book`: `pluspass.Reserve`, 1 GiB, with the spend,
then with a renewal once half of that is left; a leg waits for it), and its
end replaces the booking by what it carried. A relay that dies, a lost
answer or a lost end leaves the booking counted, so the issuer's count is
never under what was carried (`NeverUnder`), in any order of crashes and
retries, and over it by at most one booking each.
The relay's lease (`pluspass.RelayLease`, 60 s, timed from the renewal's
send) is shorter than the issuer's (`pluspass.IssuerLease`, 90 s, timed
from its receipt) by more than the clock skew allowed (`pluspass.Skew`,
10 s), so the issuer's lease expires only once no relay's is live
(`Expire`'s guard); a relay renews every `pluspass.RenewEvery` (20 s), and
`pluspass.RenewRetry` (5 s) after a call the issuer did not answer. A
peer's leg is the holder's (it dials the peer), so it opens only while that
tenure's share is carried. The relay opens the share only on an ok; an issuer that does
not answer is a refusal (fail closed, `ErrIssuerDown`): nothing opened, and
the client retries the same pass and share. The issuer may crash (its
memory is its file read back, and every held record's lease restarts); a relay may vanish at any step (its calls
may still reach the issuer; their answers reach no one) or restart (with
other tiers, and another id at the issuer). An expired key's records are dropped (bounded memory). The
adversary presents any pass, issued or forged, for any share at any relay,
any number of times. The issue request keeps `reissue` reserved (501,
`ErrNoReissue`): with no home relay nothing needs reissuing.

| action | Go |
|---|---|
| `Issue` | `core/pluspass` `Issuer.Issue` (the store's answer, the one-off window `OneOffWindow`, the blind signatures, `Ledger.Take`; a request sent again: PlusLedger.tla) |
| `Ask` | `core/anonshare` `Rendezvous.OpenWire` (`pluspass.Verifier.Check`: the key, the signature, the expiry, the relay's tiers: `pluspass.ErrNotHere` -> `anonshare.ErrNotHere`), then `Verifier.Spend` (`IssuerClient`) |
| `Serve` | `core/pluspass` `Issuer.Spend` (`ServeSpend`; `Spent.spend`: the record appended and fsynced, then applied) |
| `Write` | `core/pluspass` `Spent.put` (the record appended and fsynced, then applied) |
| `Sync` | none: the mutant `spend-before-fsync` only |
| `Renew`, `Lapse` | `core/anonshare` `Rendezvous.renew` (`pluspass.Verifier.Renew` every `RenewEvery`; a refusal or `RelayLease` without an ok ends the box), `core/pluspass` `Issuer.Renew` |
| `Book` | `core/anonshare` `Rendezvous.startRenew`, `booking` (a renewal with the bytes to book; `Take` and `send` wait for it), `core/pluspass` `Spent.renew` |
| `Expire` | `core/pluspass` `Spent.spend` (a held record's `until` past: taken over) |
| `EndShare`, `ServeEnd` | `core/anonshare` `Rendezvous.free` -> `endPass` (`Verifier.End`: the bytes the box carried, and `Report.Used`), `core/pluspass` `Issuer.End` |
| `Deliver`, `Timeout` | `core/pluspass` `IssuerClient.Spend` (an answer; no answer in `SpendTimeout`, a network error or a 5xx: `ErrIssuerDown`), `Rendezvous.OpenWire` (opens only on an ok) |
| `OpenShare` | `core/anonshare` `Rendezvous.open` (the share opens with the tier's cap and no day budget; from `Deliver` and the mutant `fail-open`'s `Timeout`) |
| `Crash` | `core/pluspass` `OpenSpent` (the file read back at the issuer's start) |
| `Vanish`, `Restart` | none: a relay process ends; `core/nf1anon` `Passes` (`nf1.anon.plus_tiers`) at its start |
| `Send`, `SendFree` | `core/anonshare` `Rendezvous.check` -> `charge` (the box's `cap` and `may`; a box with a `tier` skips the day budget) |
| `Tick` | `core/pluspass` `Issuer.Spend` (an expired key's set forgotten, the watermark fsynced first), `Spent.keep` at start |

Invariants (`PlusPass.cfg`, the spend: one pass, two share ids, two relays,
Plus 1 unit and one-off 2, three epochs, relays taking both tiers or Plus
alone, one tenure; 12,223,329 distinct states, depth 29, 7 min 45 s;
`PlusPassIssue.cfg`, the
issuance: two passes, one purchase, one relay and share id, caps 0/1/1 for
free/Plus/one-off, one pass of each paid tier per purchase and epoch, a
one-off window of epoch 0; 1,425,635 states, 1 min 59 s; `PlusPassLease.cfg`, the
holder lease: one pass and share id, two relays, two tenures, two epochs;
6,955,615 states, 4 min 37 s; `PlusPassCarry.cfg`, the units carried: a
pass of cap 2, so 4 in all, one relay, three tenures; 48,189 states, 3 s):
`CarriedBound`, `NeverUnder`, `FailureKeepsPass`, `OneChainPerSpend` (the relays carrying a pass's share
are of its record's chain, the holder and at most the one peer the holder
named; none carries a share released or ended; a share that finished
is spent for good), `NoDoubleSpend` (every
share a pass opens is one share id: its retries, at any relay, across issuer
crashes and vanished relays), `RetryKeepsPass` (a retry of a share is never
answered spent), `OnlyValid` (only an issued pass of a valid key is spent or
opens a share), `CapByTier`, `WithinBudget`, `OneOffInWindow`,
`SpentBounded` (the issuer keeps only valid keys' records),
`AcceptedTierOnly`, `SpentOnlyAsked` ("not here" spends nothing). Mutants
(`make spec-mutants`), each caught: `no-verify`, `expired-ok`, `fail-open`
(the relay opens when the issuer does not answer) (`OnlyValid`);
`no-nullifier`, `spend-before-fsync` (ok answered before the fsync; a
crash forgets it), `lose-on-restart`, `drop-early` (`NoDoubleSpend`);
`non-idempotent` (a retry answered spent) (`RetryKeepsPass`); `never-drop`
(`SpentBounded`); `any-tier` (`AcceptedTierOnly`); `not-here-spends`
(`SpentOnlyAsked`); `cap-max`, `no-cap` (`CapByTier`); `PlusPassIssue.cfg`:
`over-budget` (`WithinBudget`), `oneoff-late` (`OneOffInWindow`),
`free-plus` (`CapByTier`); `PlusPassLease.cfg`: `accept-other` (another
relay accepted while the lease is live), `takeover-adds` (a takeover joins
the chain instead of replacing it), `keep-serving` (a relay carries past
its lease), `release-after-served` (a finish taken as a release),
`spend-before-fsync`, `lose-on-restart` (`OneChainPerSpend`);
`PlusPassCarry.cfg`: `lost-tenure-free` (a dead relay's booking forgotten),
`end-uncounted` (an end's bytes forgotten), `carry-unbooked` (`NeverUnder`),
`no-bound` (`CarriedBound`), `failure-ends` (bytes carried end the pass,
finished or not: the rule before) (`FailureKeepsPass`), `same-tenure` (the
holder's retry keeps its tenure while it counts from 0 again)
(`OneChainPerSpend`). Witnesses, each reached: `WitnessPaidPastFree`,
`WitnessRefused`, `WitnessNotHere`, `WitnessDown`,
`WitnessSpentAfterTick`, `WitnessDropped`, `WitnessCrashKept`,
`WitnessVanishRetry` (a share opens at a second relay after its first
vanished mid-spend); `PlusPassLease.cfg`: `WitnessHeld`, `WitnessReplace`,
`WitnessReleased`, `WitnessEnded`, `WitnessLapse`, `WitnessAgain`, `WitnessPeer` (the
holder and its peer carry the share together); `PlusPassCarry.cfg`:
`WitnessUsedUp`, `WitnessTriedAgain`. Go mutants (`core/pluspass/testdata/pluspass-mutants.txt`,
`core/anonshare/testdata/anonshare-mutants.txt` `pass-*`), each failing its
test. Unlinkability (the issuer and the relay cannot link a pass to its
purchase): `spec/proverif/plus_pass.pv`. What the issuer learns at a spend:
the pass (unlinkable to its purchase), the time, and the calling relay.

Finding (a test bug, no protocol or code change): `TestPassSpendsOnceAcrossRelays`
failed about 1 run in 16 because its 16 concurrent shares had ids `{i, j}`, so the
winner `{3, 0}` was `sh3`, the "another share" asked after the restart; that ask was
the share's own retry at its holder, rightly ok (`RetryKeepsPass`). The ids are now
`{0xff, i, j}`. The spec already restarts the issuer from its file at every
record write (`Crash`; `Write` serves spend, takeover, peer and end; mutants
`spend-before-fsync`, `lose-on-restart`); `TestRestartAtEveryStep` checks
the code at each of those steps (Go mutants `end-not-durable`, `peer-not-durable`).

Finding (fixed by a holder lease): an ok was
idempotent per (pass, share) for 10 minutes at every relay, so one pass
opened the same share id at each listed relay. Now only the share's chain
(`OneChainPerSpend`) carries it; another relay is `ErrHeld` until the
holder releases it unserved or its lease expires, and then replaces the
chain. Left by design: a holder that vanishes after serving bytes (its
served end lost) leaves a record whose lease expires, and the share may
be taken over with its tier's cap again (bounded by one share at a time
per pass).

### Environment assumptions

| assumption | source |
|---|---|
| a blind RSA signature verifies only for a message the key's holder signed (one-more unforgeability), and the signer learns nothing of the message (blindness) | RFC 9474 sections 1, 7; Bellare et al., "The One-More-RSA-Inversion Problems" (J. Cryptology 2003) |
| a pass's fields (nonce, challenge digest, key id) are under the signature | RFC 9578 section 6 (token_input) |
| a write followed by fsync survives a crash; a torn last line is not a spent pass | POSIX fsync(2); `OpenSpent` cuts a torn last line |
| one issuer process holds the spent file (it serializes every relay's spends) | the hosted issuer runs one process; `Issuer.Spend` under `Spent.mu` |
| a relay's timer runs at most `Skew` (10 s) slow over a `RelayLease` against the issuer's, and the network delay is positive (the issuer's lease starts after the relay's) | Gray and Cheriton, "Leases" (SOSP 1989) section 3 (bounded drift); NTP; Go's monotonic clock (package time) |
| HTTP between relay and issuer may lose a request or an answer, or take any time | RFC 9110 section 9.2.2 (a POST retried by its sender); `IssuerClient`'s `SpendTimeout` |
| the issuer's clock is within an epoch's overlap of the relays' | keys overlap one epoch (`Valid`); NTP |
| the store says a purchase is active only while it is paid, and when it was bought | Google Play Developer API purchases.subscriptionsv2 / purchases.products (`purchaseTimeMillis`) |

### Code map (check-spec-drift)

| models | file |
|---|---|
| the pass, `Request`, `Finalize` | `core/pluspass/pluspass.go` |
| `Ask`, `Deliver`, `Timeout`, `Renew` | `core/pluspass/verify.go` |
| `Serve`, `Crash`, `Tick` | `core/pluspass/spent.go`, `core/pluspass/issuer.go` |
| `Restart` (`nf1.anon.plus_tiers`) | `core/nf1anon/passes.go` |
| `Issue` | `core/pluspass/issuer.go` |
| `Ask` (`OpenWire`), `Send`, `SendFree`, `Lapse`, `EndShare` | `core/anonshare/rendezvous.go` |

## PlusLend.tla: a pass lent to a paired device

`PlusLend.tla` models a Plus pass used for a send to a paired device (My
devices) that finds no direct path. There the receiver opens the share
(send `spec/OwnInbox.tla` `Asked`), so the sender's pass has to reach it. The
sender first asks as it always did. When the free plan refuses, a receiver that
knows the second question says so, and the sender asks again with one pass,
inside the pairing's encrypted session; the receiver opens the share with it
and keeps it in memory alone. The pass stays noted in the sender's store the
whole time, so nothing has to be handed back. With no pass of the sender's,
the receiver's own pays, but only for a device of the same person's (a grant of
holder "device"; never a link's). What a relay and the issuer do with a pass is
`PlusPass.tla`'s, unchanged: a pass opens one share id for good
(`anoncli.ShareID`), so a receiver that keeps one can use that one up, and a
share the sender opens later with the pass it took back is a retry.

Files for a phone whose app is closed go to its person's computer, sealed
(send `spec/PhoneBuffer.tla`), and a pass pays for that by the same rules. The
computer is the receiver, the item is one file (it counts once all of it is
there), and the computer's own pass pays only when the sender is one of its
person's own devices, whoever the phone belongs to. Where a phone names two
computers the pass is with one of them at a time.

The phone fetches the files later, a transfer of its own (`fetch`). The
computer still opens the share, so the phone is the side that lends, one pass
for each item, and the computer's own pass never pays, whoever sent the files.
The phone alone knows when they are in place. It notes which pass the last
bytes came by (`due`) before they come, drops that pass once the files are in
place (`Settle`), and then the note (`Clear`): an app that dies between the two
drops the pass named there, or finds it gone, and never takes another for it.
The computer says in its refusal that only the phone's pass helps
(`push.About.Fetch`), so a phone or a computer from before this keeps the free
limits.

| action | Go |
|---|---|
| `Ask`, `Bare`, `Lend` | nfltr `cmd/nfltr/internal/anoncli/inboxway.go` `inboxWay.askCode` (`push.Grant.AskShare`, `AskSharePass`; `sharePass.have`); for a closed phone `buffer.go` `BufferWay` (`push.AskBufferShare`); a fetch `cmd/nfltr/internal/inboxd/collect.go` `FetchWays` (`push.FetchID`) |
| `Open` | nfltr `cmd/nfltr/internal/inboxd/parked.go` `GrantServer.shareFor`, `runShare`, `waitserve.go` `shareToLeave`, `cmd/nfltr/internal/anoncli/inboxshare.go` `OpenInboxShare` |
| `GiveUp`, `Steal` | none: a receiver that does not do as the code does |
| `Carry` | nfltr `cmd/nfltr/internal/anoncli/passes.go` `relayedFiles` |
| `Finish` | nfltr `inbox.go` `InboxSend.Run`, `inboxway.go` `inboxWay.settle`, `inboxVia.end` (`recUsed`), `inboxshare.go` `InboxShare.Run` (`anonshare.Report.Used`); for a closed phone `cmd/nfltr/internal/inboxd/leave.go` `Leave.give`, `buffer.go` `LeavePass.Used`, `End` |
| `Settle`, `Clear`, `due` | nfltr `cmd/nfltr/internal/inboxd/collect.go` `Collect.settle`, `setDue`, `buffer.go` `LeavePass.Fetched` |
| `over` | nfltr `leave.go` `LeftAt.Pass`, written before a byte goes and cleared before the pass is dropped: an app that dies, or an answer that is lost, still knows whether a pass is due |
| `SendAgain` | none: the person sends the same files once more |
| `Cut`, `Limit` | none: a share or a path that ends, the network's free limit |
| `Die`, `Again` | nfltr `Passes.Take` (`PickPass`: the pass noted for this transfer first) |

Invariants (`PlusLend.cfg`: two passes of the sender's, two files, three cuts,
deaths or changes; 55,515 distinct states, 5 s): `OnePass` (one transfer has
one of the sender's passes out at most, however often it asks again),
`OnlyNeeded`, `CountedOnlyArrived`, `PaidOnce` (also when its answer was lost,
or the same files are sent again), `Kept` (the sender has every pass that no
relayed transfer finished with), `OwnPays`, `OldSeesNone`. Mutants, each
caught: `another-pass`, `forgets-which` (`OnePass`), `lend-first`
(`OnlyNeeded`), `direct-counts`, `cut-counts` (`CountedOnlyArrived`),
`counts-again`, `settles-again` (`PaidOnce`), `gives-away`, `lent-in-memory` (`Kept`), `own-first`, `stranger-pays`,
`computer-pays` (`OwnPays`). Witnesses, each reached: `WitnessLent`, `WitnessOwn`,
`WitnessBack`, `WitnessResumed`, `WitnessStolen`, `WitnessLostAnswer`,
`WitnessSentAgain`, `WitnessFetched`, `WitnessSettledLate`.

Not modelled: a transfer whose complete files by the relay passed the free
plan's size before it failed (`HeldPass.Bound`), and the units a pass carries:
`PlusPass.tla` `CarriedBound`. What relay and issuer learn is as with every
share opened with a pass, so `plus_pass.pv` is the same: the relay sees the
receiver's network, which opened the share before too.

### Environment assumptions

| assumption | source |
|---|---|
| the session the pass travels in is read by the paired device alone | send `spec/InboxGrant.tla`, the pairing's end-to-end encryption |
| the store that notes a pass is on disk before the pass is lent | `Passes.Take` saves first (rename(2), fsync(2)) |

## PlusLedger.tla: the pass issuer's grants, and a restore

`PlusLedger.tla` models what the issuer keeps on disk beside
`PlusPass.tla`'s spends: the grants of one purchase, at most a budget a
calendar month. A client blinds a batch once and sends it until it is
answered. The grant is fsynced with the batch's digest before the answer, so
a retry after a lost answer or a crash is signed again (blind RSA is
deterministic: the same signatures) and counts once. The ledger is copied
off the machine; the spent set and the signing keys never are. A lost
machine comes back by `Restore`: the ledger as copied, new keys and an empty
spent set. Every pass of the old keys is refused from then on, because its
spend may be one no copy has. An older file put back by hand is shorter than
its mark, or differs from it; the issuer then does not start.

| action | Go |
|---|---|
| `Issue` | `core/pluspass` `Issuer.Issue`, `FileLedger.Take` (the batch's digest in the grant's line) |
| `Spend` | `core/pluspass` `Issuer.Spend` (`PlusPass.tla` has its lease) |
| `Copy`, `Keep` | none: the operator's copies of the files |
| `Older` | `core/pluspass` `openMarked` (a file that does not hold what its mark names refuses the start) |
| `Restore` | the issuer service's restore command: `OpenLedger` on the copy with a new mark, new keys, a new spent file |
| `Tick` | the issuer's clock (`Issuer.Issue`'s calendar month) |

A month has its own signing key, which signs a new batch in that month only
(`SignKey.From`, `Until`), so a month's budget is its key's too. Purchases
that replaced one another (a switch between monthly and yearly) are one
purchase here: `Take` counts what the older ones took.

Invariants (`PlusLedger.cfg`: three batches of one pass, two share ids, a
budget of one a month, two months, two key generations; 287,717 distinct
states, 5 s): `SpentOnce` (a pass is answered ok for one share, whatever was
lost or put back), `LiveWithinBudget` (the passes that can still be spent are
within the budget), `SignedWithinBudget` (every pass ever signed is, but for
grants no copy had when the machine was lost: those passes are void),
`GrantKept` (a granted batch's retry is never refused while its key lives).
Mutants, each caught: `over-budget`, `unmarked` (an older file taken)
(`LiveWithinBudget`), `no-replay` (a retry counted as a new request)
(`GrantKept`), `keys-kept` (the old keys' passes taken after a restore)
(`SpentOnce`), `empty-ledger` (a restore without the copy)
(`SignedWithinBudget`). Witnesses, each reached: `WitnessReplay`,
`WitnessBudget`, `WitnessRefusedStart`, `WitnessLost`,
`WitnessAfterRestore`.

Not modelled: `Issuer.Count`, the buyer's question how many passes were
given: it reads the ledger and changes nothing, and what it tells the issuer
(the purchase, and a batch it was sent before) `Issue` told it already, so
`plus_pass.pv` is the same.

Not modelled: a whole machine put back from an image, its files and marks
together. Nothing on the machine can tell; the issuer is never restored that
way.

How this model and `PlusPass.tla` fit: each keeps what the other leaves out.

| | `PlusPass.tla` | `PlusLedger.tla` |
|---|---|---|
| a budget's period | a key epoch | a calendar month; the same, as a month's key signs new passes in that month only |
| a pass spent | its record, lease, tenures and bytes; one share for good | one share for good, no more |
| a pass may be spent | in its key's epoch and the next | while its keys' generation lives |
| the issuer's files after a crash | as fsynced | as fsynced |
| after a lost machine | not modelled | new keys and an empty spent set: the bytes carried under the old passes are forgotten with the passes |

`plus_pass.pv` has neither budget nor spend: it shows that what the issuer
signs does not lead to what relays spend, a repeated request included (the
same blinded message, from the same purchase).

### Environment assumptions

| assumption | source |
|---|---|
| a write followed by fsync survives a crash; a rename is atomic and durable once its directory is fsynced | POSIX fsync(2), rename(2) |
| a blind RSA signature of one blinded message under one key is always the same bytes | RFC 9474 section 4.3 (BlindSign is RSASP1) |
| the client keeps its blinding seed until it holds the passes | `RequestSeed`'s contract; the app keeps the seed with its passes |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Issue` | `core/pluspass/ledger.go` |
| `Older` | `core/pluspass/mark.go` |

## RelayBudget.tla: a relay's month of relayed bytes, its budget and the free relay's limit

`RelayBudget.tla` asks whether a relay's monthly relayed-byte budget
(`nf1.anon.month_relay_bytes`; 0, the default, is off) can
forget bytes it forwarded (a restart, a clock stepped back, a byte past what
its file holds) or admit a new share when the month's bytes are at or over
it. The count is the bytes `Rendezvous.charge` counts against a
share's cap (relayed frames only, a resent record once); it lives
in memory, and before it passes what the file (`nf1.anon.month_relay_file`)
holds, the relay appends and fsyncs a new line `<month> <used + chunk>`,
then applies it (the chunk is the larger of 64 MiB and a 1024th of the
budget). The write starts ahead, when less than half a chunk is left, by the
caller that got there; one runs at a time, and neither the count's lock nor
the lock of all shares is held meanwhile, so shares open and bytes the file
covers go on beside a slow disk, and only bytes past it wait
(`TestMonthSlowDiskHoldsNoOtherShare`). A frame is counted before its share
is looked at and given back when it is refused (`Month.giveBack`), so the
count is never below the bytes forwarded. A write under way when the month
turns is the old month's line. A restart reads the month's largest line back as the count (while one relay
takes over from another both write, and what the one that ends relays
meanwhile may be lost): it may count up
to a chunk the relay never forwarded (fail closed), never less. A failed
append or fsync refuses the frame that needs it and ends its share; one that
was ahead ends none. An open at or over
the budget is refused with notice 19 (`ErrNotHere`) before a pass is spent;
a share already flowing is never cut by the budget, so the month may end
past it by what flowing shares carry. The month is the clock's UTC month;
only a later month starts a count of 0, a clock stepped back keeps counting
the month it had.

The same count has a second, lower limit, `nf1.anon.month_free_relay_bytes`
(`Free`; 0, the default, is off; either limit may be set without the other).
At or over it a share opened without a Plus pass is a signalling one until
the month turns: its files go direct for as long as they take, and the relay
carries at most `SigBytes` for it (`SignalBytes`, and `SignalRate` a second
more while it lives, which the model leaves out: it has no time), its frames
and its sessions' openings together, counted in the month as every byte.
A share that opened before goes on as it opened; Plus shares, pairs and
local shares never meet the limit. An entry relay at it carries no claim to
another relay (`ChainAdmit`): it cannot tell a Plus share, so the party
claims at the code's own relay. Two cases are outside the model: a file put
back from an older copy counts from that copy (whoever restores it adds what
the relay carried since), and a clock that ran ahead into the next month and
was set back counts on in that month.

| action | Go |
|---|---|
| `Open` | `core/anonshare` `Month.admit`, from `Rendezvous.OpenWire` before the pass; `Month.FreeOver`, from `Rendezvous.openFree` |
| `SignalForward` | `core/anonshare` `Rendezvous.signalling`, then `Forward`'s |
| `Forward` | `core/anonshare` `Month.take`, from `Rendezvous.takeMonth` before the lock of all shares |
| `Reserve`, `Reserved` | `core/anonshare` `Month.reserve`: the write starts; appended and fsynced, then memory |
| `ReserveFail` | `Month.reserve`'s error: `Rendezvous.charge` frees the share; ahead, `Month.take` drops it |
| `Restart` | `core/anonshare` `OpenMonth` (the month's largest line), from `core/nf1anon` `MonthBudget` |
| `Clock` | none: the host's clock (`Rendezvous` now) |
| `Roll` | `core/anonshare` `Month.roll` |

Invariants (`RelayBudget.cfg`: a budget of 2 units, the free relay's limit 1, 1
unit a signalling share, reserved 2 at a time, 4
bytes, 3 opens, two restarts, two months with the clock stepping back; `make
spec`, 55,848 distinct states, depth 31): `CountNeverBehind` (the count is
never below the bytes forwarded in its month, also after a restart),
`FileNeverBehind` (the file never is), `NoAdmitPastBudget`,
`NoFreePastThreshold` (no free share is relayed that opened at the limit),
`PlusNeverPaused`, `SignalBounded`. Mutants (`make
spec-mutants`), each caught: `no-budget` (`NoAdmitPastBudget`); `no-pause`
(`NoFreePastThreshold`); `pause-plus` (`PlusNeverPaused`);
`signal-unbounded` (`SignalBounded`);
`apply-first` (a byte counted before its reservation is durable),
`fail-open` (a failed write forwarded anyway) (`FileNeverBehind`);
`restart-zero` (a restart starts the month at 0), `roll-back` (a clock
stepped back starts a new count), `stale-apply` (a write that ends after the
month turned applied to the new month) (`CountNeverBehind`). Witnesses, each
violated: `WitnessRefused`, `WitnessRestartKept`,
`WitnessRolledAfterFull`, `WitnessFailCut`, `WitnessClockBack`,
`WitnessForwardDuringWrite`, `WitnessTurnedDuringWrite`,
`WitnessFlowsPastBudget` (shares already flowing finish past the budget),
`WitnessPaused`, `WitnessPlusWhilePaused`, `WitnessFlowsPastFree`,
`WitnessSignalled`, `WitnessReopened` (the next month relays free shares
again), `WitnessPausedAfterRestart`.
Go: `core/anonshare` `TestMonth*` (rollover, restart keeps the count, a
power loss keeps it, a failed write ends the share, concurrent opens at the
edge, a pass kept; Go mutants `month-apply-first`, `month-restart-zero`,
`month-roll-back`, `month-no-budget`, `month-not-counted`,
`month-stale-apply`, `month-refused-kept`, `month-free-ignored`,
`month-free-stops-all`, `month-free-undated`, `paused-*`), `core/relaychain`
`TestChainBudgetPerHop`, `TestChainFreeLimitPerHop`, `core/nf1anon`
`TestMonthBudgetSettings` (Go mutant `month-no-file`); the hosted relay's
end-to-end test: a relay restarted at its budget refuses a share with
notice 19, and the next listed relay carries it.

### Environment assumptions

| assumption | source |
|---|---|
| a write followed by fsync survives a crash; a torn last line is cut at start | POSIX fsync(2); `orgaudit.AppendLines` |
| the month file is on the relay's own disk, one file per relay process | the relay's operator |
| a host's clock may step ahead or back at any time | ntpd(8) step mode; `Clock` |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Open`, `Forward`, `Reserve`, `Reserved`, `ReserveFail`, `Restart`, `Roll` | `core/anonshare/month.go`, `core/anonshare/rendezvous.go`, `core/nf1anon/month.go` |

## AppPool.tla: the part of a relay that apps have without an account

`AppPool.tla` asks whether the boxes that apps open (`send/peer`: the open
says `app`) stay within their part of the relay, its sessions at once and
its bytes a UTC day, and whether every other share is opened, refused and
carried as if they were not there. The label is honest by courtesy: a
program that leaves it out is a plain box here, which the model has as any
other. The day's count starts again on a later day and never on an earlier
one; a write that does not fit ends its box and closes the day, so that no
box is let in to be cut at its first bytes.

| action | Go |
|---|---|
| `OpenApp` | `core/anonshare` `Rendezvous.OpenApp`, `appPool.admit` (from `ServeOpen`, `app` and no pass); `meets`: for two apps that paired before (`send/peer` `Meet`), no difference here |
| `OpenPlain` | `Rendezvous.OpenWire` |
| `Claim` | `Rendezvous.ClaimChannel` (the box keeps its place) |
| `Free` | `Rendezvous.free`, every way a box ends |
| `Carry`, `Cut` | `Rendezvous.charge`, `appPool.take` (the box's frames and its relayed nf1 legs) |
| `CarryPlain` | `Rendezvous.charge` of a box without `app` (never `appPool.take`) |
| `Clock` | none: the host's clock |
| `Roll` | `appPool.roll` |

Invariants (`AppPool.cfg`: four boxes, three sessions, one of them apps', a
day of 3 units; `AppPoolOff.cfg`: no day total; `make spec`, 205,587 and
381,484 distinct states, depth 23): `AppsWithinPart`, `CountIsApps` (the
count is the apps' live boxes), `BytesWithinTotal`, `OnlyAppsUseTheDay`,
`CutClosesDay`, `NoneLate` (no app is opened on a closed day),
`PlainUntouched`, `OffIsOff`. Mutants (`make spec-mutants`), each caught:
`no-part`, `claim-frees`, `never-given-back`, `check-after`,
`open-past-total`, `stay-open`, `plain-in-pool`, `counts-plain`,
`roll-back`, `zero-is-none`, `meeting-free` (a meeting's box is not counted).
Witnesses, each violated: `WitnessPartFull`, `WitnessMeeting`,
`WitnessPlainBesideFull`, `WitnessDayFull`, `WitnessCut`, `WitnessNewDay`,
`WitnessClockBack`, `WitnessPlainOnClosedDay`, `WitnessNoTotal`. Go:
`TestAppsHoldAQuarter`, `TestAppsDay`, `TestAppsNoTotal`,
`TestAppsOnTheWire` (Go mutants `apps-*`); `send/peer` `TestFull`.

### Environment assumptions

| assumption | source |
|---|---|
| a restart begins the day's count again, as it does each network's | `core/anonshare` `appPool` (memory only) |
| a host's clock may step ahead or back at any time | ntpd(8) step mode; `Clock` |

How long such a box lives (`Limits.AppLife`) is not modelled here: it is one
more way to `Free`. What its end does to the session is send's
`spec/PeerLife.tla`. An address that is bound again after its box ended
(`Rendezvous.OnBind`) is carried under the new box's place and bytes alone.

### Code map (check-spec-drift)

| models | file |
|---|---|
| `OpenApp`, `Free`, `Carry`, `Cut`, `Roll` | `core/anonshare/apps.go`, `core/anonshare/rendezvous.go` |

## RelayList.tla: the signed relay list's client cache

`RelayList.tla` asks whether a client of the signed relay list
(`core/relaylist`) ever takes a forged, rolled-back, replayed or expired
list, or reaches a relay that answers with a key other than its pin, when
the list is signed every hour by unattended controllers. Two levels: the
OFFLINE ROOT key (pinned in apps, kept on one offline Mac) signs only a
delegation (a fleet key, an epoch, an expiry of 13 months); the fleet key
(one, shared by the controllers) signs the list (the same epoch, a seq,
an expiry of 7 days, each relay's `pin`: its Ed25519 identity key, made
on the relay at install and kept for its life). Rotation is the root
delegating a higher epoch to a new fleet key. The client takes a fetched
list only when the root signed its delegation, the delegated key signed
it, the epochs are equal, both are unexpired and it is newer than the
held list (epoch, then seq; an equal one is a replay). It never drops the
held list for its age: the held list and the built-in one stay in use for
relay fallback with no time bound. Before it sends anything on a
connection to a listed relay (TLS over TCP, or a QUIC carrier session)
the client asks for the relay's proof: the identity key's signature over
the connection's TLS exporter. The attacker replays everything ever
signed, signs with its own key, takes the relay's address (stale DNS, a
reassigned IP, even with a valid certificate) and may steal a fleet key,
never the root.

| action | Go |
|---|---|
| `Rotate` | `relaylist.SignDelegation` |
| `SignList` | `relaylist.SignList` |
| `Fetch` | `core/relaylist` `Accept` (`Verify`, `Newer`, `Expired`); nfltr `anoncli` `relaySource.adopt` |
| `Dial` | `core/relaylist` `Prove`, `CheckProof`; `core/anonshare` `Prove` (the relay), `Client.Pin`, `provedDial`, `dialQUIC` (the client); nfltr `anoncli` `relayHTTP`/`relayClient` (the held list's pin, else the built-in list's) |
| `Tick`, `Rekey`, `Hijack`, `Steal` | the environment (time; a relay re-keyed; its address taken; a controller VM stolen): no Go |

Invariants (`RelayList.cfg`: two epochs, two seqs, time 0..3, a list
living 1 tick and a delegation 2, one relay re-keyed or hijacked, a fleet
key stolen; `make spec`, 80,595 distinct states, about 12 s): `NoForged`
(the held list was signed by the fleet key the root delegated for its
epoch), `NoRollback` (never older than, nor equal to, a list held
before), `NoExpiredAdopt` (a list taken was unexpired, it and its
delegation), `NoImpostor` (the relay's address answering with the
attacker's key is reached only under a list a stolen fleet key signed
before rotation). Mutants (`make spec-mutants`), each caught:
`wrong-root` (a delegation by any key), `epoch-unbound` (a list's epoch
not its delegation's) (`NoForged`); `expired-replaces`
(`NoExpiredAdopt`); `lower-seq` (`NoRollback`); `unpinned` (a relay
reached whatever its key) (`NoImpostor`). Witnesses, each violated:
`WitnessExpiredUsed` (an expired held list still reaches the relay),
`WitnessRotated`, `WitnessRekeyed` (a re-keyed relay reached under the
list pinning its new key), `WitnessRefused` (a hijacked relay refused),
`WitnessStolenCut` (a stolen fleet key's list refused after rotation).
Go: `core/relaylist` `TestAccept`, `TestWrongRoot`, `TestWrongFleet`,
`TestEpochBound`, `TestProof`, `TestIdentityFile`,
`TestUnknownFieldsIgnored`; Go mutants `relaylist-lower-seq`,
`relaylist-expired-replaces`, `relaylist-wrong-root`,
`relaylist-epoch-unbound`, `relaylist-unpinned`, `relaylist-role-unbound`,
`relaylist-pin-required`; `core/anonshare` `TestPinnedRelayCarriers` (the
proof before anything is sent, on the HTTPS stream, WebSocket and QUIC;
Go mutants `proof-skipped-tcp`, `proof-skipped-quic`, `proof-quic-state`).

### Environment assumptions

| assumption | source |
|---|---|
| Ed25519 signatures are unforgeable without the key | RFC 8032; domain-separated messages (`Domain`, `DelegationDomain`) as signify |
| the root key never leaves one offline Mac | the list's operator |
| a TLS exporter is unique to its connection: a man in the middle has another one at each side | RFC 5705, RFC 8446 7.5 (TLS 1.3; 1.2 only with extended master secret, RFC 7627), as RFC 9266's tls-exporter binding |
| a relay's identity key never leaves it and outlives its certificates (ACME renews them, one per name, keys not reused) | `core/relaylist` `CreateIdentity` (at install, 0600), `LoadIdentity`; a relay rebuilt without its disk is re-keyed and the next list pins the new key (`Rekey`) |
| the client's clock may be wrong; nothing it holds expires by it | `Accept` checks expiry only on a fetched list |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Fetch`, `Dial` (pin, proof), delegation and list format | `core/relaylist/relaylist.go`, `core/relaylist/identity.go` |
| `Dial` (the proof on each connection) | `core/anonshare/proof.go` |

## RelayPlans.tla: the signed plans file beside the relay list

`RelayPlans.tla` asks whether a client ever uses plan limits
(free bytes a day, pass caps and allowances: the apps' built-in
`plans.json` rows) that are out of the build's hard bounds, expired, or
older than ones it took before. The plans file is signed by the fleet key
under the relay list's delegation (RelayList.tla's chain and `NoForged`,
the same `delegated` check) with a version and an expiry; prices are
never in it. The client takes a fetched file only when unexpired, newer
(epoch, then version) and within its hard bounds; it uses the held file
only while unexpired, else its built-in defaults. A fleet key may sign a
bad file (out of bounds); the attacker replays anything signed.

| action | Go |
|---|---|
| `Sign` | `relaylist.SignPlans` |
| `Fetch` | `core/relaylist` `AcceptPlans` (`VerifyPlans`, `Expired`), `Plans.Within`; nfltr `anoncli` `relaySource.adoptPlans` |
| `Use` | nfltr `anoncli` `Plans` (the held file while unexpired and within bounds, else the defaults) |
| `Tick` | time: no Go |

Invariants (`RelayPlans.cfg`: three versions, time 0..3, a file living 1
tick; `make spec`, 3,269 distinct states, about 1 s): `Bounded` (the
limits in use are within the hard bounds), `NoExpiredUse` (an expired
file is never used), `NoRollback`. Mutants, each caught: `out-of-bounds`
(`Bounded`), `expired-used` (`NoExpiredUse`), `rollback` (`NoRollback`).
Witnesses, each violated: `WitnessDefaults` (the held file expired, the
defaults used), `WitnessSigned`, `WitnessRefusedBounds`. Go:
`core/relaylist` `TestPlansAccept`, `TestPlansChain`, `TestPlansWithin`,
`TestPlansUnknownFieldsIgnored`; Go mutants `plans-unbounded`,
`plans-expired-taken`, `plans-rollback`.

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Fetch` (format, chain, expiry, version, bounds) | `core/relaylist/plans.go` |

## WireVersion.tla: the share wire's version range

`WireVersion.tla` models how the share's two apps and the relay agree on
the PAKE wire version.
Each app speaks versions lo..hi and sends that range (`w`) with OPEN and
CLAIM. The relay refuses an app whose hi is below its minimum
(`Rendezvous.MinWire`, the signed relay list's `min_app_wire`) and keeps the
opener's range with the session. A claim whose range misses the opener's is
refused before the session is touched: an older claimer gets
update-required and the code stays claimable; an older opener's share ends
with END update and the claimer is told the other side must update
(`ErrPeerUpdate`). Otherwise the claim answers the opener's range and the
claimer sends its PAKE with the highest version both speak (TLS 1.3
supported_versions, RFC 8446 4.2.1); the opener answers only a version in
its range (else CLOSE version: a relay that does not check). A claimer told
to update may update and enter the same code again.

| action | Go |
|---|---|
| `Open` | `core/anonshare` `ServeOpen` (`w`, `MinWire`), `Rendezvous.OpenWire` (the opener's range kept on the box) |
| `Claim` | `core/anonshare` `ServeClaim`, `Rendezvous.claim` (`wireMiss` before the box changes; the answer's `w`), `Client.claim` and `pickWire` (the claimer's PAKE byte) |
| `Answer` | `core/anonshare` `Sender.Exchange` (`parsePAKE` in the opener's range, its PAKE with the claimer's byte) |
| `UpdateClaimer` | the user updates the app (no Go: the app's update-required screen, `NextUpdate`) |

Invariants (`WireVersion.cfg`: versions 1..3, every range for each app,
every relay minimum, updates and retries; `make spec`, 508 distinct
states, under 15 s): `NeverLacks` (the agreed version is in both ranges and
not below the relay's minimum), `Highest` (it is the highest both speak),
`MismatchNoClaim` (the relay never takes a claim whose range misses),
`UpdateOnOlder` (update-required only on the older side, and an older
opener always gets it when the claimer is told the other side must
update), `NoGenericFailure` (with a checking relay no side ends in the
generic version failure). Mutants (`make spec-mutants`), each caught:
`pick-max` (`NoGenericFailure`), `pick-low` (`Highest`), `no-min`,
`no-relay-check` (`NeverLacks`), `claim-first` (`MismatchNoClaim`),
`wrong-side` (`UpdateOnOlder`). Witnesses, each reached: `WitnessAgreed`,
`WitnessMixed` (a v-hi pair of different ranges agrees), `WitnessClaimerOld`,
`WitnessOpenerOld`, `WitnessRelayMin`, `WitnessRetried` (an updated claimer
agrees on the same code). Liveness (`WireVersionLive.cfg`, `LiveSpec`:
weak fairness on `Open`, `Claim` and `Answer`, an app's update is the
person's choice; `make spec`, MaxV = 3, 508 distinct states, seconds):
`Negotiates` (negotiation always ends, and stays, in a session on one
version or with update-required shown; never hangs). Mutant
`silent-refuse` (the relay drops a mismatched claim without an answer:
`Negotiates`; every invariant still holds on it, `WireVersion.cfg`
passes). Go tests: `core/anonshare` `TestWire*`.

### Environment assumptions

| assumption | source |
|---|---|
| the relay passes the open and claim bodies and answers unchanged (TLS to the relay) | RFC 8446; a relay that lies about a range only makes the opener's PAKE check refuse (CLOSE version), never a key on a version one side lacks: the version is the PAKE frame's first byte and in CPace's CI |
| an app's range is fixed per build; an update only raises it | the store ships whole builds (Google Play, App Store) |
| the relay list's `min_app_wire` is under its ed25519 signature | `core/relaylist` `Verify` (RFC 8032) |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Open`, `Claim` (relay) | `core/anonshare/serve.go`, `core/anonshare/rendezvous.go` |
| `Claim` (claimer's pick), `Answer` | `core/anonshare/cpace.go`, `core/anonshare/session.go`, `core/anonshare/client.go` |
| `min_app_wire` | `core/relaylist/relaylist.go` |

## ClaimCarrier.tla: the claim is the first message on the box connection

`ClaimCarrier.tla` asks what a lost connection does to a code while it is
claimed. The claimer sends the claim on its carrier's own request, with a
random claim id; the relay claims the box for that id and attaches the
connection to its end in one step, and the end's token is the first frame
down. The two steps used to be two connections: one lost between them left a
code burned for nobody. A claimer whose connection was lost before the
answer came asks again with the same id and gets the same end; any other id
is told the code is used. A request may arrive after its claimer gave its
connection up: it takes the end only while the claimer has sent nothing on
another, and the claimer then opens again with its token.

An app from before this claims the old way (`old`, every mix of old and new
claimers): a request of its own with no id, sent once, and then its carrier
with the token it was answered. The relay serves both on the one box: the
first of either kind has the code, any other is refused, and a claim with no
id never asks for an end again, so an old claim whose answer is lost still
burns its code (`NeverBurned` is about claims with an id).

| action | Go |
|---|---|
| `Ask` | `core/anonshare` `Client.claim` (`claimOnce` with the same `Claim.ID`; `claimAgain` waits between two), `ClaimVia`'s next claim at the code's relay with the same `Client.ClaimID` |
| `Take`, `Attach` | `core/anonshare` `ServeClaim`, `Rendezvous.claim` (under its lock), then `serveCarrier` attaches; chained: `core/relaychain` `Chain.forward`, `Rendezvous.ClaimForwarded` |
| `TakeOld` | `core/anonshare` `OldClaim`, the same `Rendezvous.claim` with no id; chained: `core/relaychain` `Chain.ServeClaim`'s |
| `Read` | `core/anonshare` `Client.claimOnce` (FrameClaimed, or the refusal) |
| `Speak` | `core/anonshare` `RelayEnd.Send` of the claimer's PAKE (`box.seen`) |
| `Lose`, `Stale` | (a connection breaks; the relay finds a dead one) |
| `Reopen` | `core/anonshare` `HTTPMailbox.dial` with the end's token |
| `GiveUp` | `core/anonshare` `Client.claim` (`ErrClaimLost`) |
| `Expire` | `core/anonshare` `Rendezvous.Sweep` (`Handshake` with no confirmation, `Abandon` with no carrier) |

Invariants (`ClaimCarrier.cfg`; `make spec`, 15,600 distinct states, depth
18, seconds): `ClaimedOnce` (a code is claimed once, for one claimer),
`CarrierIsClaimers` (the end's connection is its claimer's), `ClaimAttaches`
(claim and attach are one step), `Undisturbed` (a claim that comes late takes
nothing from a share that started), `NeverSilent` (no claimer is told "used"
of a code it claimed itself), `NeverBurned` (the relay never refuses the
claimer of a box it holds for it). Liveness: `Hears` (every claimer is told),
`NoneLeft` (a claimed box no one took up closes). Mutants (`make
spec-mutants`): `claim-then-open` (`ClaimAttaches`), `any-id`
(`CarrierIsClaimers`), `no-id` (`NeverBurned`), `claim-again`
(`ClaimedOnce`), `late-takes` (`Undisturbed`), `says-used` (`NeverSilent`),
`gives-up-quiet` (`Hears`), `old-own-state` (an old claim that does not see
a new one: `ClaimedOnce`), `old-ids-match` (two claims without an id taken
for one: `CarrierIsClaimers`). Witnesses, each violated:
`W_AskedAgainAndGot`, `W_LostAfterClaim`, `W_OtherRefused`,
`W_LateTookTheEnd`, `W_OldRefusedByNew`, `W_NewRefusedByOld`,
`W_ClosedUnread`.
Go: `core/anonshare` `TestClaimAnswerLost`, `TestClaimIDOwnsTheEnd`,
`TestClaimLost`, `TestClaimNeedsACarrier`, `TestClaimEitherSideKilled` (Go
mutants `claim-any-id`, `claim-no-id`, `claim-late-takes`, `claim-no-retry`,
`claim-says-used`, `claim-any-carrier`), `core/relaychain`
`TestChainAnswerLost` (`chain-sticks`); the old claim: `TestOldAndNewClaim`,
`TestOldClaimSharesTheBudget` (`old-claim-own-state`, `new-claim-own-state`,
`old-claim-free`),
`core/relaychain` `TestChainOldAndNew`.

Abstracted: the id's 128 random bits (a guess is not modelled), the claim's
charge to its source (AnonShare.tla), the carrier after the claim
(CarrierResume.tla, AnonCarrier.tla).

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Ask`, `Read`, `GiveUp`, `Take`'s request | `core/anonshare/claim.go` |
| `TakeOld`'s request and answer | `core/anonshare/claim_old.go` |
| `Take`'s step, `Speak`, `Expire` | `core/anonshare/rendezvous.go` |
| `Take` through another relay | `core/relaychain/relaychain.go` |

## CodeJoin.tla: a code split the wrong way spends no share's attempt

`CodeJoin.tla` asks which claim spends a share's single
attempt when a code's number can be split more than one way. The number
is the relay's channel, then the relay id in `code_relay_digits` digits;
during a change of that length a receiver tries the current split, then
the previous one, and a receiver pointed at one relay (`--relay`, the
browser page's meta tag) sends every split to that relay. A wrong split
names another channel, which may hold someone else's live share. The open
records its code's placement (relay id, digits; `anonshare.At`), each
claim names the placement it assumed, and the relay spends the attempt
only on a match; any other claim is answered `ErrUsedOrWrong` and changes
nothing. A relay on no list is named by the reserved all-nines id at the
code's length (`relaylist.Nines`). The model: listed relays 2 and 12, a
lab relay, lengths 1 and 2, channels 1, 11 and 110 (1102 is 110 at relay
2 with one digit and 11 at relay 2 with two; 112 is 11 at relay 2 with
one digit and 1 at relay 12 with two), at most three shares.

| action | Go |
|---|---|
| `Open` | `core/anonshare` `ServeOpen`, `Rendezvous.OpenPass` (the box keeps `at`); `Client.OpenPass` sends `Client.At` |
| `Join` | `core/anonshare` `ServeClaim`, `Rendezvous.ClaimChannel` (a box whose `at` differs is not found); `Client.ClaimChannel` sends `Client.At`; the client's hops: `relaylist.List.Resolve` |
| `JoinAt` | `core/anonshare` `Rendezvous.ClaimChannel`: the relay's half of `Join` (the channel and the claim's `At`, not the code number); the recorder's `Join` line (`codejoin_trace_on.go`) |

Invariants (`CodeJoin.cfg`; `make spec`, 6,403 distinct states, depth 8,
2 s): `OnlyMatchingSpends` (every spend's claim named the share's relay
id and digits). Mutants (`make spec-mutants`), each caught by it:
`spend-on-mismatch` (the claim's placement unread), `no-digits` (the
relay id alone compared), `no-relay` (the digits alone compared).
Witnesses, each violated: `WitnessSpend`, `WitnessMissedLive` (a wrong
split reaches a live share and leaves it unspent), `WitnessLabSpend` (a
share at the lab relay, under its all-nines id, is claimed). Liveness
(`CodeJoinLive.cfg`, `LiveSpec`: weak fairness on each open share's
receiver trying its splits, `TryCode`; `make spec`, MaxShares = 3, the
relays, lengths and channels above, 6,403 distinct states, seconds):
`OpenEndsSpent` (every opened share's attempt is spent by its receiver's
right split; no wrong split leaves it unjoinable). Mutant `current-only`
(the relay matches only the current length, so a share opened during a
digits change is never joined: `OpenEndsSpent`; `OnlyMatchingSpends`
still holds on it). Go:
`core/anonshare` `TestWrongSplitJoinLeavesShareClaimable` (2 -> 3 and
3 -> 2 digits and the configured relay over HTTP; Go mutants
`spend-on-mismatch`, `open-drops-at`, `claim-sends-no-at`),
`TestOpenPlacementRefused` (`placement-unchecked`),
`core/relaylist`
`TestNinesReserved` (`relaylist-nines-listed`, `relaylist-nines-resolved`).

### CodeJoin traces

`core/anonshare/codejoin_trace_on.go` (`-tags relaytrace`,
`RELAYTRACE=<dir>`) writes each relay process's (each `Rendezvous`'s)
opens and claims that name a placement to `codejoin-<n>.ndjson` under the
`Rendezvous` lock, inside the step: `Open` (channel, relay id, digits) and
`Join` (channel, the claim's relay id and digits, `spent`: whether it took
the share's attempt). `TraceCodeJoin.tla` (log: `TraceCodeJoinLog.tla`)
checks each file: an open naming relay id r is `Open` at proc r (the lab
proc for the all-nines id), a join is `JoinAt` (the relay's half of
`Join`: it sees the split, not the code number) at the proc holding the
channel, and a join that spent nothing where no share is open changes
nothing. A share or claim without a placement (an older app) is not
written: it is outside the model. `make spec-traces-codejoin`
(`scripts/spec.sh cjtraces`, in make ci's spec job, about 20 s): the
placement tests (`TestWrongSplitJoinLeavesShareClaimable`,
`TestOlderAppClaimSpendsNothing`, 5 traces) accepted with no `TraceCodeJoin`
action left untaken (`COVERAGE=1`); `spec/testdata/reject-codejoin-spend-on-mismatch.ndjson`
(a claim of another placement spends) rejected; and Go mutant
`spend-on-mismatch` planted by an `-overlay` leaves a trace TLC rejects
(the recorder logs what the relay spent, not what it should have).

### Environment assumptions

| assumption | source |
|---|---|
| a receiver holds a code a sender wrote (no guessing: guessed claims are AnonShare.tla's) | `AnonShare.tla` (guessers, `OneGuess`); the budget of failed claims (`Limits.FailedClaims`) |
| a code's number is written once, by its sender, from the list it picked the relay from | `relaylist.List.Number`; nfltr `anoncli` `codeNumber` |
| an HTTP request is read whole or not at all (no partial claim) | RFC 9110 section 6.4: the claim is in the request's header section (`ClaimHeader`), which net/http reads to its end before the handler runs |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Open`, `Join` | `core/anonshare/rendezvous.go`, `core/anonshare/serve.go`, `core/anonshare/client.go` |
| `Join` (the splits) | `core/relaylist/relaylist.go` |
| the trace recorder (`Open`, `JoinAt`) | `core/anonshare/codejoin_trace_on.go` |

## ShareAddr.tla: the share code exchanged for a one-transfer nf1 address

`ShareAddr.tla` models L5's one address per engine: the share code is a
short handle. The anonshare rendezvous runs CPace (wire v4: the draft's key
confirmation and keyed sid); the sender then mints a fresh nf1
capability address for this one transfer, binds its rid to the share's
box at the relay (the relay applies the share's budget and life to the
rid instead of `NF1Anon.tla`'s and drops it with the box), and sends the
address to the receiver in an AEAD record under a key derived from the
v4 ISK. The transfer runs on nf1 only (send's engine); the box carries
signalling only (the end word, the abandon and detach notices). The
relay is the attacker: it guesses the code once (a wrong guess burns
it), hands the rid to an outsider, answers the receiver's nf1 open
itself, and may die; the nf1 path may die. Cryptography is abstract (a
party knows the address's secret only if it was given it in clear or
under a key it holds): `spec/proverif/anon_cpace.pv` proves ISK secrecy
and relay's `spec/proverif/cap_address.pv` the pin and the proof, the
two primitives this composes. The end: the receiver commits and sends its
OK on nf1 (send's `End.tla`), and keeps what it committed by its own
decision (`Keep`; `Reject` when its user cancelled before it kept: the
manifest was the offer's before a byte was written, and another program's
file in the directory is no reason). No word of the sender's is
needed for that and none missing undoes it: a receiver whose network
drops after its OK still has its files (`CommittedStays`; before this
rule its linger removed them while the sender, whose END the relay had
taken, said sent). The receiver answers on the final session, behind
its OK, that it kept; the sender says sent only when it reads that
answer there (`Answered`, `DoneKept`), and is unconfirmed when the
session ends without it, whether or not its END went. The sender's word
(the session's clean end, END over the box) only ends both sides
together. The END over the box may fail to go (a chained box that lost a
frame takes only a CLOSE), and the sender's CLOSE ends the receiver's nf1
session: it goes after the END, else only once the receiver's answer
came or the session ended. A receiver whose OK never reached the sender
keeps too, and that sender says failed (`WitnessKeptNoWord`): telling
the OK again on a new session (send's `End.tla` Retell) is not done for
a share. The timers, acks and notices
under them are `ShareDuplex.tla`'s, which is normative for the end; its
four findings are open there. `ShareAddr.cfg` (two units, the relay may
die; 694 distinct states, about a second) checks `RelayNoCap` (the relay
never learns the address's secret), `OnlyParties` (only the receiver is
admitted; the relay never stands in for the sender nor reads a unit),
`OneUse` (one transfer per address; its stripes and resumed sessions
carry the transfer's id and are the same transfer), `OneGuess` (one CPace
run on a code, however often the transfer's sessions are cut: a session
opened again, the first one too, claims nothing), `OneQuestion` (the
receiver's person is asked once, and no session opens before the answer), `OnlyNF1` (no data
unit on any path but nf1), `BindWithBox` (the relay drops the rid
bound to the box when the box ends), `NoUseAfterEnd` (no admission after a
verdict; both verdicts given, the address is burnt), the end's
`NoIncomplete`, `DoneKept` (sent only when the receiver kept),
`KeptCommitted` (it keeps only what it committed), `CommittedStays`
(what it committed never goes for a word that did not come), and
`CloseLosesNoWord` (with no END, the sender's CLOSE never ends the final
session while the receiver's answer may still come on it). `ShareAddrLive.cfg` checks
`EndsBurnt` (every share ends at both sides with its address burnt)
under weak fairness of every side's step, never of the network's or
the relay's.

Mutants (`make spec-mutants`), each caught: `cap-clear` (the address in
clear on the box: `RelayNoCap`), `seal-routing-id` (sealed under a key
from the relay's routing id, which the relay allocates: `RelayNoCap`),
`no-proof` (the server admits an open without the exporter proof: the
outsider X is admitted, `OnlyParties`), `reuse` (a second transfer
admitted: `OneUse`), `no-pin` (the receiver takes the relay's answer:
`OnlyParties`), `box-data` (the old CLI share path: a data record on the
box: `OnlyNF1`), `no-burn-on-end`, `no-burn-on-abandon` (the address
stays bound past a verdict: `NoUseAfterEnd`, and `EndsBurnt` in
`ShareAddrLive.cfg`), `fin-says-incomplete`, `fail-says-done`
(`NoIncomplete`, `DoneKept`), `end-says-sent` (the sender says sent once
its END went on the box, without the receiver's answer: `DoneKept`),
`linger-removes` (a receiver that committed ends on its bound and what
it committed goes: `CommittedStays`), `bind-outlives-box` (the relay keeps the rid bound past its
box: `BindWithBox`), `close-overtakes` (with no END on the box the CLOSE
does not wait for the clean end: `CloseLosesNoWord`), `again-claims` (a cut
session starts over from the code: `OneGuess`), `again-asks` (it starts
over from the offer: `OneQuestion`). Witnesses, each reached: `WitnessSent`,
`WitnessUnconfirmed`, `WitnessKeptNoWord` (the nf1 path died before the
sender held the OK, and the receiver kept), `WitnessRefused` (the
receiver's check against the offer failed and the sender is
unconfirmed), `WitnessClosedNoEnd` (the END did not go, the receiver
kept, then the CLOSE), `WitnessAgain` (a session opened again before any
data came), `WitnessGuessBurns`,
`WitnessAbandonBurns`.

`ShareAddrLocal.cfg` and `ShareAddrLocalLive.cfg` check the same rules for
two devices on one network with no relay (`Local`, 428 states): the box
and the nf1 sessions are streams of the one connection the claimer made
(`LocalClaim.tla`), so they die together, the "relay" of the model is a
stranger on that network, and `Bind` tells nobody (`rb` stays false).

| action | Go |
|---|---|
| `Guess`, `Confirm` | `core/anonshare` `Sender.Exchange` and `ReceiveSession` (v4: `cpace.go`, `session.go`) |
| `Mint` | the sender's `nf1.Mint` (relay `client/nf1`), served with `nfnet.ListenOptions.Share` |
| `Bind`, then `SendCap` | in the order the relay takes them: the sender writes its address right behind the BIND (`HTTPMailbox.BindAhead`), and the relay forwards nothing behind a bind that does not hold (`TestAddressNeverAheadOfItsBind`) |
| `Bind` | the BIND frame on the sender's box carrier (rid and `capaddr.RegistrationProof`); `Rendezvous` marks the rid as the box's (`core/anonshare` `FrameBind`, `Rendezvous.Bound`) |
| `SendCap`, `RecvCap` | the ADDRESS frame (key `address S->R` from the v4 schedule, `Session.SendAddress`/`RecvAddress`) carrying a carriage set with the critical `nf1-address` token; send `share.Offer`/`share.Claim` |
| `Admit` | relay `client/capaddr` `Admit` in the sender's nf1 server, plus the one-transfer check: the share's server closes its listener at the verdict (the CLI's pinned transfer id: open) |
| `Ask`, `Again` | the person's answer to the offer (`Incoming.Accept` sends ACCEPT once), and the receive's next session on the address it holds, its first one too (send `spec/Reopen.tla`; nfltr `anoncli` `Accept`'s opener; `TestStartRetryClaimsAndAsksOnce`) |
| `Impersonate` | relay `client/capaddr` `CheckAnswer` and the TLS pin (`VerifyConnection`) in the receiver's nf1 dial |
| `Move` | send `xfer` over the nf1 session (direct or the relayed leg) |
| `Commit`, `RecvOK` | send `xfer` OK (send `spec/End.tla`) |
| `Keep`, `Reject`, `Answered` | the receiver, in xfer's `End` after its commit and OK: it keeps, unless a cancel came first (the files removed then; the manifest was held to the offer before a byte was written, and what other programs put in the directory is not looked at: `TestOthersFileInTheDirectoryIsNoEnd`, mutant `others-file-ends`), and answers on the final session that it kept (`sessKept`, one byte behind the OK); nothing after that fails `Accept` or removes a file (`TestShareEndUnconfirmedWithoutTheAnswer`, `TestShareFaults` receivers-network-lost-at-the-end; mutant `linger-removes`). The sender reads that answer before it closes the session and says END, and says sent only on it (mutant `end-says-sent`). The sender's word (the final session's half close, END over the box) only ends both sides together; neither side's end waits for a step the other takes only after it: the END goes before the sender's listener closes (nfltr `anoncli` share.go `sayEnd`, `Incoming.Accept`), and no side waits for its own drain (`TestShareEndsAtItsLastByte`) |
| `SendClose` | the sender's CLOSE on the box, after `sayEnd`: after the END; with no END, at once after the receiver's answer that it kept, with nothing of the sender's closed before it, however long the session takes (`TestShareEndKeepsWhatLanded`, `TestShareEndWaitsOutABlip`; nfltr `anoncli` mutant `close-overtakes`) |
| `SenderBound` | the sender's end bound: unconfirmed with the OK (`ErrUnconfirmed`: the final session ended without the receiver's answer, the END gone or not), failed without |
| `Linger` | a receive that fails before its commit (the sender gone, the path lost): the stage is kept to resume or removed; never after the commit |
| `AbandonS`, `AbandonR` | Ctrl-C, Decline, the life or quiet bound: CLOSE on the box, the rid unbound, the server refuses the address |
| `PathDies` | the nf1 session's path ending (direct and relayed both gone) |
| `RelayDie` | the box's relay going away (`ErrRelayGone`); its end unbinds the rid (`Rendezvous.OnUnbind`, `nf1anon.Registry.BindShares`) |

### Code map (drift check)

| what the spec models | file |
|---|---|
| `Guess`, `Confirm`, the v4 key schedule the address key comes from | `core/anonshare/session.go`, `core/anonshare/cpace.go` |
| `Bind`, the rid's budget and life tied to the box, `AbandonS`/`AbandonR`'s unbind | `core/anonshare/rendezvous.go` |
| the relay's anonymous nf1 budget the bound rid is exempt from | `core/nf1anon/` |
| `SendCap`, `RecvCap`, the sealed address (`OnlyNF1`: the box carries signalling only after it; send's share package mints and sends it, outside this module's drift check) | `core/anonshare/control.go` |

## LocalClaim.tla: a code claimed with no relay

`LocalClaim.tla` models the start of a share between two devices on one
network that reaches no relay. Nothing is announced on the network: the
code's number names the sender's host there and its port. A relay lets one
claimer have a code; here the two sides do it themselves. The sender
answers every connection with the session id, and the first stream that
brings a PAKE is the claim; the others are told that the code is used. The
receiver dials the host the number names on each network it is on and
sends its PAKE to one that answered, once. The attacker is a stranger on
the network: it dials the sender with silence, junk or a guess, and
answers in the sender's place. A right guess is left out (its odds are the
code's, 2^-33 a guess); what is checked is how many there are.
`LocalClaim.cfg` (540 states) checks `OneClaim` (one PAKE answered a code,
so one guess at the sender), `OneDial` (one PAKE sent a claim, so one guess
at the receiver), `OnlyClaimer` (the address and the data streams go to the
confirmed receiver's connection alone), `BurntAfter` (no socket and no
answer once the share ended) and `JunkSpendsNothing`. `LocalClaimLive.cfg`
checks `Ends`: both sides end, whatever the stranger does. After `Confirm`
the share is `ShareAddr.tla` with `Local`. The pairing's messages are
byte for byte those of a share at a relay, so `spec/proverif` holds as it
is: the session id, which the sender draws here, is the attacker's to
choose there.

Mutants, each caught: `two-claims` (`OneClaim`), `pake-to-all` (`OneDial`),
`any-connection` (`OnlyClaimer`), `junk-spends` (`JunkSpendsNothing`),
`keeps-listening` (`BurntAfter`). Witnesses, each reached: `WitnessPaired`,
`WitnessPairedBesideJunk`, `WitnessStrangerBurns` (a stranger's guess spends
the code, as at a relay), `WitnessWrongHost` (the receiver's one PAKE went
to a stranger), `WitnessTold`.

| action | Go |
|---|---|
| `Open`, `Junk` | send's share lan package, `Listener.box`: CLAIMED to each stream, then a bounded read of its first frame |
| `Pake`, `XPake` | `Listener.box`: the first PAKE takes the share, a later one reads END "used" |
| `XAnswers`, `RPake` | `lan.Dial`: every host dialled, one connection kept, its box alone given to `ReceiveSession` |
| `Confirm`, `WrongGuess` | `core/anonshare` `Sender.Exchange` and `ReceiveSession`, unchanged |
| `RFails` | `lan.Dial`'s bound, `ErrUsedOrWrong`, or `ReceiveSession`'s failure |
| `Data` | `Listener.data`: a data stream of the claimed connection, then nf1's proof (`ShareAddr.tla` `Admit`) |
| `End` | `Listener.Close`, and its timer for a code nobody claimed |

### Code map (drift check)

| what the spec models | file |
|---|---|
| the code's form for one network, reserved in the grammar (`newerCode`, `newerPath`), and its words; the claim itself is in send's share lan package, outside this module's drift check | `core/anonshare/code.go` |

## ShareGone.tla: the other side leaves mid-transfer

`ShareGone.tla` models how a share ends when the other side leaves
before the end (its process killed, its network gone), beside
the deleted ShareEnd.tla's end after the OK. The relay knows a fact, not a guess:
whether the peer's end has a carrier attached (`box.att`). A killed
process's carrier is detached once the relay's read of it fails or falls
silent (a killed QUIC carrier sends neither FIN nor RST, so no side may
infer the leave from the transport). The relay tells this side each
change on this side's carrier (`NoticePeerDetached`,
`NoticePeerAttached`, with the peer end's attach generation), the
current state first on every new carrier, and a re-attach even when the
end is detached again by the time it writes (a quick break never hides
one). This side owns the policy: told detached, it starts a timer of N
(`PeerLeftAfter`, 20 s); told attached, it cancels it; at N it ends with
`ErrReceiverLeft` (the sender) or `ErrSenderLeft` (the receiver); both
directions are the same rule, one side is modelled. A peer that has not
attached a carrier yet (its first still dialling: a browser throttling its
WebSocket reconnects after a lost relay, while its new code is already
claimed) has not left: the relay tells nothing until it attaches
(`box.attGen` still 0). AckWait (60 s) and
the relay's own close of a detached end (`Abandon`, a minute) stay the
backstops for a notice that never came. Time is ticks: a notice on a
live carrier arrives within a tick (milliseconds against N), and a timer
fires at its time, before a peer step at the same instant. `ShareGone.cfg`
(N = 2, AckWait 3, the peer's carrier breaks twice, this side's once,
one notice lost; the peer attached at the start or not yet; 18540
distinct states) checks `LeftOnlyGone` (a re-attach before N never ends
the share: "left" only while the peer's end has been detached N, after it
attached once), `GoneByN` (N past the relay's detach this side
has ended, unless its own carrier broke or a notice was lost since) and
`KilledEnds` (a killed peer always ends this side: by N, or by AckWait
when the notice is lost), under weak fairness of the relay's and this
side's steps and time, and of the relay finding a killed peer's carrier
gone, never of the peer or the network. Mutants: `no-cancel` (a
re-attach does not cancel the timer: `LeftOnlyGone`), `coalesce` (the
relay compares the state alone, so detached, attached, detached between
two writes is never told attached: `LeftOnlyGone`), `no-fallback` (a
detached notice lost and no AckWait: `KilledEnds`), `never-attached`
(a peer whose first carrier is late is told detached: `LeftOnlyGone`).
Witnesses:
`WitnessLeft` (a killed peer ends this side by the notice),
`WitnessReattachDone` (a re-attach at N - 1, then the share completes),
`WitnessBackstop` (the notice lost, AckWait ends it),
`WitnessLateFirstDone` (the peer's first carrier attaches N late, then
the share completes).

Environment assumptions: the carrier is ordered and reliable (TCP, a
QUIC stream): a notice on it is lost only with the carrier, whose break
(`OwnBreak`) forgets the peer's state until the relay tells it again on
the next carrier; the relay's attach count is its own (one mutex); the
relay finds a dead carrier within its read silence (`carrierSilence`,
3 pings) or QUIC's idle timeout, so the end comes N after that.

| action | Go |
|---|---|
| `Detach` | `RelayEnd.Attach`'s detach: the end's last carrier gone (`box.att` to 0) |
| `Kill` | the peer's process killed: its carrier stays attached until the relay reads it gone |
| `Reattach` | `RelayEnd.Attach`: the end's first carrier, or its first again (`box.att` from 0, `box.attGen` + 1) |
| `Tell` | `serveDown` writing `NoticePeerAttached` / `NoticePeerDetached` (`RelayEnd.peerTell`) |
| `Deliver` | `HTTPMailbox.read` taking the notice: `peerNotice` starts or cancels the timer |
| `OwnBreak` | this side's carrier breaking: `peerNotice` forgets the state (`peerReset`) |
| `LoseNotice` | a relay that never wrote the notice |
| `Progress` | the peer's ack moving forward (AckWait restarts) |
| `Complete` | the share completing |
| `PeerLeft` | the timer firing: the session ends with `ErrReceiverLeft` / `ErrSenderLeft` |
| `AckWaitEnd` | AckWait passing: `ErrNoAcks` |
| `Tick` | time |

### Code map (drift check)

| what the spec models | file |
|---|---|
| the attach count, its generation, the notice to the other end | `core/anonshare/rendezvous.go`, `core/anonshare/serve.go` |
| the notice's bytes | `core/anonshare/wire.go` |
| this side's timer and its end | `core/anonshare/client.go` |

## SharePark.tla: a phone that pauses the app does not end the share

Normative for the messages and limits below: the code follows this spec.

`SharePark.tla` models a share whose app its phone suspends (iOS does soon
after the app leaves the screen) and that goes on when the app is back.
From the pairing on, an end about to be suspended says PARK, and
BACK once it runs again. Both are control words like the others: sealed under
the direction's control key with the next sequence number as the nonce and
`sid_output` as the associated data. They travel on two frame kinds of
their own, which is all the relay reads. After a PARK the relay
keeps the share P (10 min) for that end instead of its Abandon (60 s), and
the other end waits P by a timer of its own instead of `PeerLeftAfter`
(20 s). It keeps its verified partial. After a BACK a new data session
goes on from the receiver's verified offset. The box's deadline never moves.
An end that vanishes with no PARK keeps today's bounds (`ShareGone.tla`).

The rules the checker asked for, each with the mutant that breaks it:

- PARK and BACK do not wait for the other end's one-frame window. If they
  did, a BACK would wait while the other end is paused too, and the park it
  ends would run out (`window-holds-back`). At most `QMax` words wait for an
  end; a PARK past that is refused.
- A carrier may have no resume (a relay that does not drain, or a chained or
  WebSocket carrier with an older relay): a cut loses what the relay has not read.
  The relay says first on each new carrier whether it holds this end's park,
  and the end sends its last sealed word again, the same bytes, if not
  (`blind-back`: its next word leaves a gap in the numbers, "damaged").
- An end back from its own pause first reads what waits at the relay: its
  timer leaves it N awake (`late-on-return`), once for each park of its own,
  not for each time the phone wakes it (`grace-each-wake`).
- A suspended end forgets that the other was detached, as after any break of
  its carrier: its 20 s start again when it is back.
- When the share ends while an end is parked, that end's token still answers
  why until its park is over (`end-forgotten`).
- A word that waits for a parked end does not count as a reader that stalls
  (`held-word-ends`).

Before the pairing (`Open`): a person makes a code and leaves the app to pass
it on, so the sender's phone suspends the app before anybody entered it. No
key exists yet, so nothing can be sealed. The sender's PARK and BACK are
frames with no body, to the relay alone. The code stays claimable, the one
claim is taken as ever, and what the claimer sent waits at the relay for the
sender. Nobody else can answer it. The relay tells the claimer that the sender
is paused and for how much longer; the claimer believes that word until the
pairing only, and by its own clock for P in all. The claimer may be suspended
while it waits, too (its person asks the sender to come back). The rules, each
with its mutant:

- The code's own life U never moves (`park-extends-life`), and the share stays
  good for one claim, whoever is away (`free-while-paused`).
- Only the sender itself, awake, judges a claim (`judged-while-away`).
- The claimer is told in the same tick (`claimer-not-told`), and what the relay
  says buys it P of the claimer's time at most, however often it says so
  (`told-again`).
- The pairing's bound at the relay stands while an end is parked and starts
  again with its BACK (`pairing-runs-on`); so does each end's own
  (`own-wait-runs-on`).
- A sender that comes back after U first reads what waits before it calls the
  code expired: a claim may have come in time (`late-claim`).
- What waited for a paused sender goes to its new carrier only. The relay may
  still serve the one the sender left as the new one replaces it; that one takes
  nothing more (`left-carrier-takes`: the claimer's first message is lost with it
  on a carrier without resume, and the two never pair).
- At the source's cap a running share's PARK takes the place of a parked share
  that nobody claimed, and never of a claimed one (`drops-claimed`).

Time is ticks (N = 1, Abandon 2, P = 3, the deadline 4): a word on a live
carrier takes less than one, a timer fires at its time, and the clock waits
while an honest step is due (`Busy`). A suspended end takes no step and its
timers stand. A `VIEW` leaves out what no later step reads (the counts below
move by a few with the order the workers take).

| configuration | what it adds | distinct states |
|---|---|---|
| `SharePark.cfg` | each end pauses once, may cancel or be killed; one data unit | 1,555,453 |
| `ShareParkCut.cfg` | a carrier cut at any moment | 1,458,257 |
| `ShareParkCap.cfg` | other shares of the same source pause too | 1,177,136 |
| `ShareParkRelay.cfg` | the relay is the attacker: it holds back, repeats, drops and makes up words | 1,340,968 |
| `ShareParkLive.cfg` | liveness; the sender pauses | 20,490 |
| `ShareParkTwice.cfg` (nightly) | each end pauses twice | 11,298,000 |
| `ShareParkLarge.cfg` (nightly) | two data units, a cut and a kill together | 8,967,576 |
| `ShareParkOpen.cfg` | from the code on; each end pauses once; stops at the pairing, as what follows is the configurations' above | 1,208,395 |
| `ShareParkOpenCut.cfg` | from the code on; the sender pauses and either end may be killed | 60,608 |
| `ShareParkOpenCap.cfg` | from the code on, beside other shares of the source that pause; a cut | 207,027 |
| `ShareParkOpenTwice.cfg` | the sender pauses twice, before the pairing or after it | 106,855 |
| `ShareParkOpenRelay.cfg` (nightly) | from the code on, the relay is the attacker | 570,030 |
| `ShareParkRelayLive.cfg` (nightly) | a pause of the sender ends with the relay as the attacker | 71,754 |

| property | says | mutants |
|---|---|---|
| `RelayBound`, `LifeKept` | no park is held past P, no share past its deadline | `relay-no-bound`, `park-extends-life` |
| `PausedBySeal`, `BackBySeal` | an end takes the other as paused, or back, only on a word that end sealed, each once | `park-by-notice`, `any-number`; `back-by-notice` |
| `HeldBound` | whatever the relay does, an end waits P awake for a park, and N more for each pause of its own | `no-own-bound`, `grace-each-wake`, `told-again` |
| `NotEarly` | no bound ends a share inside a park, or with the BACK waiting to be read | `abandon-parked`, `held-word-ends`, `left-while-paused`, `late-on-return`, `window-holds-back`, `frozen-clock`, `pairing-runs-on`, `own-wait-runs-on`, `late-claim` |
| `ToldWhy` | an end that comes back inside its park is told why the share ended | `end-forgotten` |
| `NoDamage` | with an honest relay no word is out of its number | `blind-back` |
| `VanishBound` | an end gone with no PARK is dropped at Abandon | `vanish-parks` |
| `InOrder` | the bytes in order, each once, across every pause | `old-session-lives`, `resume-at-written`, `resume-at-sent` |
| `Whole` | complete only when every byte is kept, and the sender says sent only then | `pause-completes` |
| `OneClaim`, `OnlySender` | a code is good for one claim, paused or not, and only its sender, awake, judges it | `free-while-paused`; `judged-while-away` |
| `ClaimerTold` | a claimer that waits for a paused sender is told at once | `claimer-not-told` |
| `DroppedUnclaimed` | only a share nobody claimed gives its place among the parked ones up | `drops-claimed` |
| `WaitedKept` | what waited for a paused sender is there to read once it is back | `left-carrier-takes` |
| `CapHeld`, `CapExact` | the source's parked shares stay under the cap, and each is given back once | `cap-unchecked`, `cap-leak` |
| `RelayEndsIt`, `AwakeEnds`, `PauseEnds` (liveness) | the box and its kept tokens go, an awake end ends, a pause ends | `no-own-bound` (`PauseEnds`) |

Witnesses: `WitnessResumed` and `WitnessRecvResumed` (the sender, the
receiver back in its last tick, then the share completes),
`WitnessBothParked`, `WitnessCancelRead` (the parked end reads the other's
cancel), `WitnessPauseOver`, `WitnessExpiredParked` (the deadline passes
inside a park), `WitnessKeptBefore` (the receiver committed, the sender
paused before it knew, and is told on its return), `WitnessRefused` (the cap),
`WitnessResent` (a cut loses a word, sent again). Before the pairing:
`WitnessWaited` (the code entered while the sender was away, which came back
in its last tick), `WitnessBothWaited` (the claimer was suspended as well),
`WitnessCodeOver` (the code ran out in the pause), `WitnessWaitOver` (the
claimer waited in vain), `WitnessCancelWaits` (it cancelled, and the sender
reads that), `WitnessGuessWaited` (a wrong guess waited, and burned the code),
`WitnessDropped`, `WitnessPausedAfter` (paused before the pairing and after).

Not modelled: the box's quiet clock (2 min with no progress past the first
hour; it stands during a park: `box.quietAt`), the marks by which each end and the relay say
they know a park, and a share with no relay.

Environment assumptions:

| assumption | source |
|---|---|
| the phone gives the app time to send one word and read the relay's answer before it suspends it; if not, the share ends as an end that vanished | `Freeze` may come before `Answer`; `Take` may never come |
| a suspended app's memory (the control keys, the sequence numbers) is whole when it runs again; if the phone killed it, it never comes back (`Vanish`) | the platform's app life cycle |
| each end's clock and the relay's run at the same rate; an end's timer counts only the time it is awake | a monotonic clock that stands while suspended, or time measured from the return |
| before the pairing the relay's word of a pause is no proof: a claimer that is told wrongly waits P at most, and a sender's PARK that a relay ignores ends the share as today | `HeldBound`, `VanishBound`; what the relay can learn or answer: `spec/proverif/share_park.pv` |
| a sealed word opens only at its number and only from the end that sealed it | `spec/proverif/share_park.pv` |
| within a data session the bytes come in order, each once, and an offset is verified | send `spec/Stripe.tla`, `spec/Resume.tla`, `spec/End.tla` |

| action | Go |
|---|---|
| `Park` | `Session.Park` (nfltr `anoncli` `pausing.pause`); its data sessions end (`CutData`) |
| `Answer`, `Finish`, `Close` | `RelayEnd.parkTell`, read inside the pause's budget; refused: CLOSE "suspended". `HTTPMailbox.Close`, `box.peerClosed` |
| `Freeze`, `Return` | the phone suspends the app and wakes it: its sockets are gone (`Forgets`: `peerReset`) |
| `Attach` | `RelayEnd.Attach`; `RelayEnd.parkTell`: the relay's word first on it of this end's park, and of the words it read |
| `Left` | the mutant's only: a carrier a newer one replaced takes nothing, `RelayEnd.take` (`told.on != e.cur`) |
| `Back` | `Session.Back` (`pausing.resume`) |
| `Unknown` | the carrier's dial refused: `ErrUsedOrWrong` for a token the relay no longer has |
| `Take` | `serveUp` reading a frame; `Rendezvous.park`: PARK and BACK at the box |
| `RelayEnds`, `EndBox` | the box's janitor in `core/anonshare/rendezvous.go`: the deadline, Abandon, `box.parkOver` |
| `Forget` | `parking.keep`: the parked end's token dropped at its park's end |
| `Other` | `core/anonshare/limits.go`: another share of the source |
| `Notice` | `HTTPMailbox.peerNotice` |
| `Read`, `ReadEnd` | `pair.Channel` Recv opening the next word; `serveDown`'s END |
| `Timer` | `HTTPMailbox.peerNotice`'s timer (`PeerLeftAfter`); the pause's: `parkState` (`core/anonshare/park_client.go`) |
| `Cancel` | a person cancels: `HTTPMailbox.Close` |
| `Vanish` | the process killed |
| `Cut` | a carrier's break |
| `CutData`, `Forgets` | the data sessions ending with a pause; `peerReset` |
| `Park`, `Back` before the pairing | `HTTPMailbox.Park`, `HTTPMailbox.Back`; at the box `box.early`, `Rendezvous.parkEarly` |
| `Claim`, `Seen`, `Judged` | `Rendezvous.claim`; `Sender.handshake` (`say` sends none of its frames during a pause) |
| `Told` | `RelayEnd.pauseTell`; `HTTPMailbox.peerPaused` |
| `Stalled`, `GiveUp` | `box.handshakeBy`; `waitBy` (the pairing's waits, and `Session.Within` for the address and the offer after it), `codeBy` (`core/anonshare/session.go`) |
| `Evicted` | `Rendezvous.parkRoom` |
| `Opened`, `Send`, `Recv`, `Commit`, `Sent` | the transfer over nf1 sessions: send `spec/Stripe.tla`, `spec/Resume.tla`, `spec/End.tla` have it whole |
| `Tick` | time |
| `Forge`, `Swallow` | a relay that lies |
| `Next` | from the code on it keeps three clocks beside the steps above: `Back` ends the wait of the end that paused, `Return` the sender's time away, and a `Take` that reads the sender's BACK starts the pairing's time again (`core/anonshare/park.go`) |

### Code map (drift check)

| what the spec models | file |
|---|---|
| the frames' kinds, the relay's answers | `core/anonshare/wire.go` |
| the box, its bounds, the kept token | `core/anonshare/park.go`, `core/anonshare/rendezvous.go`, `core/anonshare/serve.go` |
| the cap on a source's shares | `core/anonshare/limits.go` |
| an end's words, its timers, its reattach | `core/anonshare/park_client.go`, `core/anonshare/client.go`, `core/anonshare/control.go` |

## ShareDuplex.tla: how a share ends, both directions at once

Normative: `ShareDuplex.tla` is the spec of how a share ends once the
share runs on the nf1 path; the four findings below are fixed
there, not in today's share data path, and their conformance tests are
expected to fail until then.

`ShareDuplex.tla`
models both sides sending data records and acks over one ordered carrier
each way (through the relay), so an ack waits behind its sender's own
data as on the wire: every record carries the cumulative ack, and a
CUMACK is sealed into the side's one control slot and queued behind the
records written before it. Each side ends with one verdict: `complete`
(its records all acked and its END written, the peer's all delivered and
the peer's END read), `noacks` (AckWait: records held, no progress for
A), `silent` (no progress for A + Q, the quiet wait, while it waits),
`left` (told the peer detached, then `PeerLeftAfter`), `abandoned` (the
relay's `Abandon` of an end detached that long). Progress, which alone
restarts AckWait and the silence bound, is authenticated new-record
progress: a peer record delivered in order, an ack moving forward, or a
keepalive (a CUMACK that moves nothing and reports the quanta read of
this side's record in flight) at least one quantum (`keepQuantum`,
16 KiB) past the last accepted and no more than was sent. A duplicate, a
CUMACK that reports nothing new and raw bytes are not progress. A data
record is RU quanta; the reader takes it one quantum at a time (a slow
leg) and owes a keepalive per quantum. The relay's notices follow
`ShareGone.tla` (detached / attached, nothing before an end's first
attach, the state again on a new carrier; a timer due fires before a
re-attach at the same instant). Time is ticks (one tick is about 20 s:
A = 3, Q = 1, N = 1, Ab = 3); a side's own steps and control records take
no time.

Configs: `ShareDuplex.cfg` (D = 1 record each way, RU = 1, one carrier
break, a side may be killed, the other end attached at the start or
still dialling; 1948276 distinct states, seconds) checks
`CompleteAcked`, `InBound` (it bounds a killed peer's side too: N,
AckWait or the silence bound ends it) and `LeftOnlyGone`;
`ShareDuplexStall.cfg` (D = 1, RU = 2, a side's app may stall: its Conn
writes CUMACKs that report the same quanta again or more than was sent;
273846 states) checks `InBound`; `ShareDuplexLive.cfg` (D = 2, RU = 2, a
progressing transfer: every leg with a record to move moves a quantum a
tick, no break, kill or stall; 103214 states) checks `NoTimerEnd` and
`EndsComplete`.

Invariants and properties: `CompleteAcked` (no side reports complete
unless every record both ways was delivered and its own acked),
`InBound` (a side still running is within its bound: A since its last
progress while it holds records, A + Q always), `LeftOnlyGone` (an
action property: `left` only for a killed peer, or one detached N after
it attached once), `NoTimerEnd` (a live, progressing transfer never ends by a timer),
`EndsComplete` (it ends complete on both sides). Mutants (each fails
TLC): `ack-any-record` (any record restarts AckWait: `InBound`),
`keep-any` (a keepalive restarts it without the quantum and sent checks:
`InBound`), `notice-before-attach` (an end whose peer is still dialling
its first carrier is told detached: `LeftOnlyGone`), `no-cancel` (a
re-attach does not cancel the timer: `LeftOnlyGone`),
`complete-no-final-ack` (complete once its records are written, without
the last ack: `CompleteAcked`), `progress-ack-only` (the peer's own new
record does not restart AckWait, so an ack queued behind the peer's data
ends the share: `NoTimerEnd`). Witnesses: `WitnessAckBehind` (the
sender's last ack comes behind more of the receiver's data than AckWait
drains, and the share still ends complete), `WitnessKilled` (a killed
peer ends the other side within its bound), `WitnessBreakComplete` (a
break, the resend, both complete).

Environment assumptions: the carrier is ordered and reliable (TCP, a
QUIC stream, a WebSocket: RFC 9293, RFC 9000 section 2.2, RFC 6455): it
loses only by breaking, and a session uses one carrier each way
(one nf1 session each way), so nothing reorders; a break loses what is in
flight both ways and both sides resend from what the other confirmed
(xfer's resume), the END too (the mailbox resends its CLOSE);
the relay finds a killed process's carrier gone within its read
silence (folded into `Kill`); timers fire at their time.

| action | Go |
|---|---|
| `Write` | a write of new xfer bytes on the share's nf1 session, one TLS record at most a quantum (`watched.Write`, `send/share/end.go`) |
| `WriteEnd` | the sender's last write and its session's close (`watched.Close`, `send/share/end.go`) |
| `Complete` | the app's verdict after the session's end (`send/share/share.go`) |
| `SendCtl` | abstracted: xfer's acks ride the same TLS session as its data (`send/xfer`) |
| `ReadQuantum` | a read of the peer's bytes counted as progress (`watched.Read`, `watched.note`, `send/share/end.go`) |
| `Deliver` | `watched.note` restarting the bounds on new bytes (`send/share/end.go`); also the receiver's authenticated word over the share's control session that it is at work on what it holds (no byte is to move: `Pulse.Work`, read in `watched.due`), which restarts both sides' bounds as a delivered record does |
| `TakeNotice` | `HTTPMailbox.peerNotice` (`core/anonshare/client.go:1117`) |
| `Abandon` | `box.detachedFor` (`core/anonshare/rendezvous.go:372`, `Abandon` `rendezvous.go:150`) |
| `AckWaitEnd` | `watched.check` past `AckWait` while a write waits: `ErrNoProgress` (`send/share/end.go`) |
| `SilenceEnd` | `watched.check` past `EndBound`: `ErrNoProgress` (`send/share/end.go`) |
| `PeerLeft` | `HTTPMailbox.peerGone` (`client.go:1151`): `ErrPeerLeft` |
| `Break` | a carrier's end: `HTTPMailbox` forgets the peer's state (`core/anonshare/client.go`); the nf1 session resumes (xfer) |
| `Attach` | `RelayEnd.Attach` and `RelayEnd.peerTell` (`rendezvous.go:1321`) |
| `Kill` | the process killed; the relay's read of its carrier fails or falls silent |
| `Stall` | the app stops calling `Recv` |
| `StallAck` | a stalled side's Conn still writing CUMACKs |
| `Tick` | time |

Where the code disagrees with the model (findings; the two marked TLC
are `code-*` entries in `scripts/spec.sh mutants`, each must fail):

1. TLC `code-break-resend`: a carrier break does not restart AckWait
   (`owner.reconnected`, `owner.recover`), and the resent records the
   peer already had are duplicates, not progress; a break late in a slow
   record on a progressing transfer ends it with `ErrNoAcks`
   (`ShareDuplexLive.cfg` with one record each way and one break).
2. TLC `code-crawl`: AckWait counts the peer's records only once whole
   (`owner.go:732`; raw bytes restart only `heard`), and the keepalive
   that would restart it waits behind that record on the same carrier. A
   two-way share whose legs each move at least `keepQuantum` per AckWait
   (what a one-way share survives, `keepQuantum`'s doc) still ends with
   `ErrNoAcks` when one peer record takes longer than AckWait to arrive
   (`MaxRecord` 64 KiB is 4 quanta).
3. The receiver's silence bound restarts on any opened record (a PONG, a
   duplicate, `owner.go:637`) and on raw record bytes (`owner.moving`),
   not only on new-record progress: a sender whose Conn answers PINGs
   but sends nothing holds the receiver past `EndBound` (the model's
   `ack-any-record` mutant is this rule).
4. AckWait ends a share only while a `Send` waits or a write is pending
   (`owner.go:307`), and only the receiver has the silence bound
   (`!o.c.sender`, `owner.go:344`): a sender waiting in `Recv` with
   records held and an attached but silent peer has no engine bound but
   the deadline, against `EndBound`'s doc (`owner.go:39`).

Conformance tests on the share's nf1 end (`send/share/share_test.go` at
the repository's root: the exchange through the sim share relay, then one nf1
session of the bound address through the sim nf1 relay, both ends under
`share.Watch`, in a synctest bubble), one per finding; 1, 3 and 4 pass.
2 is expected to fail: it found that link's liveness
declares a receive-only side dead at 15 s when its peer's ping waits
behind a deep queue (a side that sent nothing for an interval must ping);
it clears with that link release:
`TestShareDuplexBreakLateInSlowRecord` (1),
`TestShareDuplexSlowRecordBothWays` (2),
`TestShareDuplexPingOnlySenderEnds` (3),
`TestShareDuplexSilentPeerEndsSender` (4).

The bounds themselves (AckWait while a write waits, AckWait plus a quiet
wait always, progress per TLS record of new bytes) are send's
share package, end.go, outside this module's drift check.

### Code map (drift check)

| what the spec models | file |
|---|---|
| the notices and the detach timer | `core/anonshare/client.go`, `core/anonshare/rendezvous.go` |

## PairQr.tla: pairing a computer to a person by a QR

`PairQr.tla` models pairing
(no code yet): `nfltr up` on a computer that is not joined shows a QR (the
relay session id, a fresh secret, its machine key's fingerprint); the
person's phone claims the session (AnonShare.tla's mailbox: the first claim
burns it), runs one PAKE (`spec/proverif/pair_qr.pv`; here it succeeds for
whoever holds the QR), checks the offered key against the QR and, on the
tap, its approver key signs a pair act; the member log appends a pair
entry naming the approving key (its sponsor); the serving machine admits
the computer while its log copy is fresh and names neither the sponsor key
nor the person removed. The attacker photographs QRs, holds a key no log
binds (`kx`), steals a phone (its key signs anything until the root removes
it), owns its own computer (`cx`) and its own organisation and, in
`PairQrRelay.cfg`, routes a phone to itself as the computer side of a QR it
saw. The computer joins only after its
local person confirms the signed (org, person); a phone key is removed as
lost (what it alone vouches for ends) or replaced (another phone of the
person re-signs first); a pair entry gives the person's own group only.
Commit before reveal: the claimer side commits its org root
before the computer reveals the nonce of the confirm words, signed by its
machine key; one commit per QR. The words are 44 bits and the attacker's
hash rate is unbounded, so the model lets it match the phone's words
(`grind`) exactly when it could fix its root after the nonce or pick the
nonce the phone takes; the person's confirm then cannot tell the orgs
apart (`Fooled`).

| action | Go |
|---|---|
| `Show(c, s)` | not written: `nfltr up` on a computer that is not joined (relay OPEN) |
| `Peek(s)` | the attacker photographs a QR |
| `Claim(s, k)` | not written: the relay's first claim (AnonShare.tla `Claim`) |
| `Offer(s, m, o)` | `core/pair` `Computer.Run` (OFFER, one COMMIT, the signed REVEAL; before the QR's exp) and `Phone.Commit` (refuses a REVEAL the offered key did not sign); the PAKE under them is not written (the anon-share mailbox) |
| `RevealEarly(s)`, `Recommit(s, o)` | mutants only: the nonce out before the commit; a second commit taken (`core/pair` refuses both: `TestRevealFirstNoRevealBeforeCommit`, `TestRecommitSecondCommitEndsSession`) |
| `Approve(s)` | the fingerprint check: `core/pair` `Phone.ReadOffer`; not written: the app's Pair screen (tap, Keystore signature) |
| `Steal(k)`, `Forge(k, s, p)` | the attacker's signatures |
| `Append(a)` | not written: the member log's pair entry (relay `orglog` `OpPair`) |
| `Deliver(s)` | `core/pair` `Computer.Run`: a BUNDLE of the committed root only, before exp (`Pending`); not written: the log entry fetched and held for the prompt |
| `Bait(s, o, p)` | the attacker who claimed first hands a bundle of its own organisation |
| `Confirm(c)` | not written: "Join <org> (<words>) as <person>? Press Enter only if your phone shows these same words", then the CSR redeem (the words, of the root and the session, are how the person tells `Intended` apart: spec/proverif `pair_qr.pv`) |
| `Refuse(c)` | not written: Ctrl-C or the prompt's timeout; prints `nfltr up` |
| `Resign(m, k)` | not written: another phone of the person re-signs a pair act (replace, or the one-tap re-approve after a loss) |
| `Lose(k)` | not written: the phone key removed as lost (`OpApproverKeyRemove`), ending what it alone vouches for |
| `Replace(k)` | not written: the phone key removed as replaced, only once each machine has another sponsor |
| `Remove(p)` | `OpPersonRemove`, which ends the person's machines |
| `Sync` | the serving machine takes the log's head (relay `client/orglog`) |
| `Open(m)` | the serving machine admits a session |
| `Tick` | time |

Invariants (`PairQr.cfg`: alice's phone `ka`, the attacker's `kx`, bob with
no phone, computers `c` and `cx`, organisations `acme` (alice's) and `evil`
(the attacker's), two QRs, QrLife 1, LogLife 1, clock 0..2; the person's
phones and the QRs are model values under the symmetry `Sym`
(half the states, every mutant and witness still found);
2,292,396 distinct states, about 55 s on the Mac; `PairQrRelay.cfg` the
relay hostile, one QR (with the commit two QRs grew to
4,390,678 distinct, 3 min; the rules across QRs are the log's, checked in
`PairQr.cfg`), 82,162 distinct, about 2 s; `PairQrPhones.cfg` alice's two
phones `ka` and `kb`, one QR, 1,303,128 distinct, about 26 s; two phones
with two QRs stay out of make ci): `GrantBindsOwner` (an entry binds one
machine key and the approving key's own person), `SingleUse` (one entry
per QR), `KeyOnce` (one per machine key: a joined computer never joins
again), `ExpiredNeverEnrols`, `ApprovedOnly` (every entry stands on a
signed act), `ShownComputerOnly` (an untouched phone's entry names the key
of the computer that showed that QR), `RemovedNeverEnrols`, `ResignLive` (a removed key re-signs nothing), `JoinConfirmed` (no join
without the local confirmation of the signed (org, person): an honest
computer joins only its person's organisation, as them, even when the
attacker claimed its photographed QR first, or sits in the middle with a
hostile relay and grinds the confirm words), `OwnGroupOnly` (pairing grants
no group but the person's own; a shared group needs a separate admin
grant), `ReplaceNoOutage` (a key removed as replaced leaves each machine it
vouched for another sponsor that outlived it), `RevokeEnds` (no session
LogLife after its person was removed or after every key that vouches for
it, the act's and the re-signs', was removed: a lost key's machines end,
no grace).

Mutants (`make spec-mutants`), each caught: `any-key` (`GrantBindsOwner`),
`removed-key` (`RemovedNeverEnrols`), `person-from-act` (`GrantBindsOwner`),
`no-expiry` (`ExpiredNeverEnrols`), `replay` (`SingleUse`), `rejoin`
(`KeyOnce`), `claim-admits` (the claim alone admits: `ApprovedOnly`),
`sponsor-ignored` (removing the phone key ends nothing, as
`OpApproverKeyRemove` does today: `RevokeEnds`), `no-fp` (`PairQrRelay.cfg`:
`ShownComputerOnly`), `reveal-first` (the nonce out before the root
commit), `recommit` (a second commit taken: not single use) and
`unsigned-reveal` (the phone takes a nonce the computer did not sign), each
in `PairQrRelay.cfg`: the attacker in the middle matches the words,
`JoinConfirmed`; `no-confirm` (the computer joins without asking:
`JoinConfirmed`), `default-groups` (the person's default rule adds a
shared group: `OwnGroupOnly`), and in `PairQrPhones.cfg` `replace-early`
(the key goes before the re-sign: `ReplaceNoOutage`), `resign-removed` (a
removed key's re-sign taken: `ResignLive`). Witnesses, each reached: `WitnessPaired`,
`WitnessLeakedClaim` (the attacker claims a photographed QR),
`WitnessStolenPairs` (a stolen phone pairs the thief's computer before
the removal: the residual `RevokeEnds` bounds), `WitnessLateTap`,
`WitnessRevokedLingers` (a session within LogLife of the removal),
`WitnessBaited` (the attacker's organisation reaches the prompt), in
`PairQrRelay.cfg` `WitnessAttackerOffers` (not reached with an honest
relay) and `WitnessMiddleCommit` (the attacker commits its own root while
the person's phone runs the QR), and in `PairQrPhones.cfg` `WitnessReplaced` (a replaced key's
machine keeps its session) and `WitnessReapproved` (a lost key's machine
serves on, re-approved by the other phone).

### Environment assumptions

| assumption | source |
|---|---|
| the PAKE succeeds only for a party holding the QR's secret; the offered key the phone checks is the fingerprint's | `spec/proverif/pair_qr.pv` (CPace, draft-irtf-cfrg-cpace) |
| the root's removal entries reach the serving machine within LogLife, or it admits nothing | relay `client/orglog/checkpoint.go` (checkpoint lapse) |
| a stolen phone's key signs anything until removed (StrongBox and biometrics only slow a thief) | design "Threats" |
| the local person presses Enter only for their own organisation and themselves, and tells their organisation from the attacker's on the prompt | design "Decisions" 1 |
| a person removes a phone as replaced only while they hold it, and re-signs only machines they recognise (a stolen phone is lost) | design "Decisions" 2 |

Go tests (`core/anonshare`): the invariants as tests over the in-memory
`Rendezvous`, each failing under the mutant of the same name when the
check is removed from the code (checked by hand at the commit):
`TestShareOneReceiver` (`two-claims`), `TestShareWrongGuessBurns`
(`no-burn`, `sender-rearm`, `skip-pake` as a skipped confirmation),
`TestShareUnclaimedExpires` and `TestShareClaimedExpires` (`no-expiry`,
`late-deliver`, the latter against a relay that would forward late),
`TestShareReplayedRecordRefused` (a replayed record); the flat mailbox
(`core/anonshare/testdata/anonshare-mutants.txt`, `make test-go-mutants`):
`TestWindowHoldsSender` (`no-window`), `TestAbandonFreesAtOnce`
(`no-abandon`, `keep-queue`), `TestHandshakeDeadline` (`no-hs-deadline`),
`TestCloseFreesChannel` (`keep-channel`), `TestAttachedEndIsNotAbandoned`
(`no-expiry`), and `TestRelayTotalHoldsSender`, `TestRelaySessionsCap`,
`TestFrameAllowList`, `TestCodeGrowsADigit`. CPace itself:
`TestCPaceCFRGVectors` (draft-irtf-cfrg-cpace-21 Appendix B.3). No trace
recorder yet.

### Code map

| what | files |
|---|---|
| CPace, the session, the relay's mailbox | `core/anonshare/cpace.go`, `core/anonshare/session.go`, `core/anonshare/rendezvous.go` |

## Adding a spec to trace validation

The pattern of every `Trace*.tla` here (CodeJoin's is the newest):

1. A recorder behind the `relaytrace` build tag: `trace_on.go` writes
   NDJSON lines to `$RELAYTRACE/<spec>-<n>.ndjson`, `trace_off.go` an
   empty method; call it inside the step, under the lock that orders the
   step, in the spec's own words (its action names, its variables' values
   after the step). One process: one lock gives the order; several
   processes: vector clocks (`TraceLog.tla`).
2. `spec/Trace<Spec>Log.tla` reads the file (`ndJsonDeserialize`) and sizes
   the spec's constants from it; `spec/Trace<Spec>.tla` EXTENDS it and the
   spec, maps each line to the spec's action (`Step`), adds what the code
   cannot see only where the next line needs it (keep it deterministic:
   free hidden steps explode the search), and ends with `TraceNotDone ==
   l <= Len(Log)` (accepted when TLC violates it) and a `TLCSet`
   register printed by a `POSTCONDITION` so a rejection names its line.
3. In `scripts/spec.sh`: a checker function writing the trace's `.cfg`,
   its case in `check_trace`, a mode that runs the tests and
   `checktraces`, rejected fixtures (`spec/testdata/reject-<spec>-*`, one
   per invariant and one unknown event) and, for code mutants the trace
   must catch while the test passes, a list in go-mutants.sh's format.
   Add the trace module to `actions_check` (its events recorded by Go).
4. A Makefile target in make ci's spec job when it is bounded (say its
   cost), else in `spec-traces` (nightly); a section here with the line
   table, the hidden steps and why each is sound, and the code map rows.

## Layer contract: what the layer above may assume

The relay server (its `spec/Replicas.tla`), the relay's clients and the agent
SDK may assume these of relay-core, and only these; each is checked by
the named invariant or property (`make spec`, `spec-liveness`), its
mutants (`make spec-mutants`) and, where it says so, traces of the real
code (`make spec-traces`). relay-core assumes of link only its
`spec/README.md` layer contract (ordered, credited sessions; typed ends;
GOAWAY drain), not its internals.

| guarantee | invariant or property | traced |
|---|---|---|
| A TCP session's bytes arrive in order, once each, while its stream lives; a sender never exceeds its peer's window | `AgentLink` `Conservation`, `CreditBounds`, `NoProtocolError` | yes (`Trace.tla`) |
| One stalled reader never blocks another session on its stream | `NoHOL`, `BufferBound`; `Isolation` (live) | yes |
| An EOF means every byte the peer wrote before its close arrived; any other end is typed (reset, lost) | `TypedEnd`, `NoSilentLoss` (with `EndAck`) | yes |
| An abort on either side reaches the other side as a reset, never as an EOF | `AbortTyped` | yes (`TestTCPTunnelClientResetResetsTargetEndToEnd`) |
| Once a stream ended, no session stays open on it, and after a break every session ends at both sides | `DownEndsAll`; `EndsAfterBreak` (live) | yes |
| A session is placed only on a live primary's frame streams or on a link connection bound to an up primary's token; a placement that fails falls back or is refused, never hangs | `Handoff` `PlacedOnLive`, `NoOrphanLink`; `Placed` (live) | yes (`TraceHandoff.tla`) |
| `carriesSessions` is exactly "a session of the agent is open here" | `CarriesExact` | yes |
| A link's silence ends a primary only when the agent's TCP path is dead | `SilenceOnDeadPath`; `SilentEnds` (live) | yes |
| A make-before-break move loses no request except the documented drain bound; no request runs without its answer reaching the visitor; once A stops routing the record names B | `Move` `NoLoss`, `RunOnce`, `OneOwner`; `AllAnswered` (live) | yes (`TraceMove.tla`) |
| After a move, no TCP session is placed on A's old primary | `NoTCPAfterMove` | yes |
| The replica an agent's record names never refuses (nor forwards to itself) a request while that session lives; it waits for its registration | `OwnerServes` | no (B's steps are not recorded; guards `TestDispatchWaitsForAnArrivingAgent`, `TestPeerForwardWaitsForAnArrivingAgent`) |
| A presence watcher whose snapshot is stale is owed a wake, and is woken (or the listing returns to its snapshot) | `Presence` `NoSilentStale`; `Woken` (live) | yes (`TracePresence.tla`) |
| A label update lands only on the session it came on | `OwnUpdate` | yes (the update; the fence by `TestUpdateAgentLabelsFromAReplacedConnection`) |
| A session yields only to a newer session of its own record; a record never names a session older than a claimed one (until the store loses its counters); a record goes only with its own session, its TTL or the store | `Directory` `SupersededByNewer`, `NoResurrect`, `DeleteOwn`, `NoPingPong` | by model-based test (`TestDirectoryModelWalks`) |
| A renewal or a claim never writes over a newer session's record (one store step); the agent's latest session's renewal writes its own record | `Directory` `NoResurrect`; `DirectoryHeal.cfg` `Heals` | by model-based test and the concurrent suite (`RunIndexRaces` "renewal races the next claim", "two claims race") |
| A live dispatcher record has its agent in the nf1 index; a session's end and a read's prune never remove another session's record or entry | `Directory` `IndexComplete`, `DeleteOwn` | by model-based test (`TestDirectoryModelWalks`) and the concurrent suite (`directorytest.RunIndexRaces`: `MemoryCache` here, Redis in the relay server) |

Code against model, both ways: `Directory` by replaying TLC's walks on
the store (`TestDirectoryModelWalks`); `AgentLink`, `Handoff`, `Move` and
`Presence` by trace validation of the real code's runs (a replay of
their walks would drive gRPC streams, timers and the agent from outside;
the traces check the same steps where they happen). The relay server's
`Replicas.tla` (the directory records and the dispatcher's routing across
replicas) by replaying its walks on this module's code
(`TestReplicasModelWalks`, below). `scripts/spec.sh
actions` (in `make spec`) keeps the action tables complete both ways and
fails on an event a trace module takes that no Go records.

What the layer above must provide (relay-core's environment assumptions,
the tables above): single store commands atomic and linearizable, TTL
expiry, Redis pub/sub at most once and in order per publisher with a
resync after a resubscription, one agent process per agent id, bind
tokens secret.

## Trace validation

With `-tags relaytrace` and `RELAYTRACE=<dir>`, each relay frame stream
(`tcpAgentStream`) with credit appends one JSON line per relay-side step
of `AgentLink` to `<dir>/<n>.ndjson` under one process-wide lock, at the
state change and under the lock that ordered it: `Open`, `Write`
(`Acquire`), `SendData` (`enqueue`), `CloseWrite`, `Abort`, `SendAck`,
`Read` (`Consumed`, with the grant), `Recv` (data, window, close, ack),
`Finish`, `Down`. The first line (`Up`) carries the windows; every stream
acks half closes and reports ends delivered (the relay refuses one that
does not ask for both), so `scripts/spec.sh` sets `EndAck` and `EndDone`
for every trace. The agent's steps are not logged: `Trace.tla` lets TLC choose
them, each data frame and window update the agent sends sized as the
relay later receives it (the stream is FIFO), so the search stays linear.
Without the tag the recorder is a constant `false` and every call is
compiled away (`TestTraceOffCostsNothing`).

The agent's steps are searched only where the relay's next logged step
needs them: before a receive (for that session only) and, with the
stream's failure, before the relay's Down; and its receive loop first
takes everything the relay sent before. Receiving earlier only gives the
agent more credit, data to read and open sessions, so this loses no
explanation of a trace and keeps TLC from searching the orders of steps
that commute. For the same reason the agent sends the frame the relay
receives next only once the relay took the one before. With both, a
172-line trace of 8 concurrent sessions checks in 6 s; without the second
it ran past 5 minutes with a growing queue.

`make spec-traces` runs the tests named in `scripts/spec.sh` (the
in-process harness: concurrent sessions, half close, close after data,
stream loss, a stuck target) and checks each stream's trace, after
checking that each `spec/testdata/reject-*.ndjson` is rejected:
`reject-data-after-fin` (data sent after the relay's half close),
`reject-eof-after-loss` (the client got the EOF of an agent half close
held for the ack after the stream ended: finding 15's race),
`reject-double-abort` (a session aborted twice), `reject-inproc-finish-before-ack`
(an inProcConn forgotten at Close before its half close's ack, recorded by
`TestTCPTunnelHalfClose`; both finding 51), `reject-giveup-after-ack` (a
session given up after the agent acked its end) and
`reject-giveup-unwaited` (given up without waiting for the ack). The
relay's wait for the ack is recorded as `AwaitAck` (`awaitAck` counting a
session whose end is still unacked) and its give-up as `GiveUp`
(`giveUp`'s decision; its abort frame is that step, not an `Abort`):
`TestTraceGiveUpOfMuteAgent` records one, checked with `AckWait` and
`AckCap = 1024` (`maxAckWaits`). `make spec-traces-datapath`
(in make ci's spec job) runs the same datapath tests once and those
fixtures, so a trace the model no longer takes fails CI, not the weekly
run. `make spec-traces-repeat
COUNT=n` runs the datapath tests `n` times and prints a rejected trace
whole: a trace rejected once in several runs reproduced. The
recorder's `Eof` (`traceEof`: `handleLocalConn`'s FIN to the client, an
inProcConn's `io.EOF`) is logged after `Down` too, and the model takes it
only for a released half close.

The recorder logs a relay-side `Write` when `Acquire` returns and the
`SendData` when the frame is enqueued; between `Acquire` and the
recorder's line a session can be finished by its reader, and a `Write`
logged after its session's `Finish` would order the `Acquire` after the
removal it preceded. The recorder leaves such a chunk's `Write` and its
`SendData` out (`traceWrite`, `traceSent`): the chunk is dropped as after
the session's end, a stutter of the model's state (its credit is gone).
Guard: `TestTraceWriteAfterFinishIsLeftOut` (relaytrace; failed before). A relay `SendAck` after its own `Abort` (a
client error: the whole close is queued, then the ack goroutine's frame)
is a behaviour of the model: `Abort` keeps the ack already decided
(`apend`), and the agent takes the whole close first (FIFO), so nothing
ends cleanly; a trace with it is accepted (checked by
hand: an earlier note here said the model rejects it).

Every trace check lists `TraceNotDone` last under `INVARIANTS`: TLC
reports the first violated invariant in listed order, and a trace is
accepted when that is `TraceNotDone`, so with it first a trace whose
last step broke a real invariant was accepted (relay finding
CL3). `make spec-mutants` checks
`spec/testdata/mutant-hagent-park-primary-ctx-last.ndjson` (an open on
the parked link as its last line) with `Mutant = "park-primary-ctx"`:
rejected for `LinkOpensAnswered`; with `TraceNotDone` first it was
accepted. With `Mutant = "none"` it is a behaviour (the open answered),
so it is no `reject-*` fixture.

### Handoff traces

With the same tag, a TCPDispatcher whose agent link is on records each
agent's relay-side steps of `Handoff.tla` to
`<dir>/handoff-<agent>-<n>.ndjson` (`trace_handoff_on.go`): `Register`
(the primary's number and its token's), `PrimEnd` (it left the
rotation), `Bind` and `LinkDrop` (the token's link went from no
connection to one and back), `Silent` (with its transport), `Arrive`,
`Wait`, `Open` (link: the token; grpc: the primary), `Refused`, `End`,
`GraceEnd` (the token's resume grace ended unresumed: its connections
close), and `Carries` (what `carriesSessions` answered). Each is written under
`traceMu` inside the lock that orders its change (`d.Mu`, the link's
`Mu`; `traceMu` is the innermost lock). `TraceHandoff.tla` checks a
trace against the model with Handoff's five invariants (`ResumeNotCut` too) on every state:
the agent's steps (`Dial`, `AgentEnd`, `Adopt`, `AdoptRefused`), a
refused or second connection's bind and the TCP path's failure are not
logged and TLC chooses them; a `LinkDrop` of a connection the agent
already closed (its park), a `Silent` logged after its connection's
unbind, and an `End` of a session the model already lost, cut or refused
are taken as they are; a step that names no action fails the trace.
`make spec-traces` runs the agent-link tests in `HANDOFF_TESTS` and checks
every Handoff trace (14 traces, 7-177 lines, each a few seconds), after
checking that each `spec/testdata/reject-handoff-*.ndjson` is rejected:
`attach-ended` (a session on an ended primary's frame streams:
`PlacedOnLive`), `keep-conns` (a link connection bound for a primary that
ended: `NoOrphanLink`), `carries-stale` (`carriesSessions` false with a
link session open: `CarriesExact`), `quic-silent` (a QUIC silence ending
the primary: `SilenceOnDeadPath`). `COVERAGE=1` lists the trace module's
actions no trace takes. The resume (`UAdopt`) is
`TestAgentLinkResumedByTheNextPrimary`'s: the real agent's primary ends on
its side while the relay's goes on (a test seam holds the relay's stream:
its path broke towards the agent only), the next primary resumes the link
by its token and the session open on it goes on; its `refused` case has
the relay notice first (finding 5: a new token, the parked link's session
ends, a new one works). `TCarries` is `TestAgentLinkCarriesSessions`'s
(a session open on the link, then closed);
`UAdoptRefused` and `TLinkDropGone` are taken too (`COVERAGE=1`,
2026-11-04: 18 traces). Not taken, each a race no test can order without
a seam inside the step: a bind not logged (`UBind`: a second connection
of a token while its first is still bound, a redial racing the old
connection's unbind, or a refused one), a wait skipped (`USkipWait`: the
dial binds between `Arrive` and the wait), a silence logged after its
unbind (`TSilentAfterDrop`); `TUnknown` is the rejecting step (a line
that names no action) and never takes a line.

### Agent-side Handoff traces (`TraceHandoffAgent.tla`)

The other half of the same steps, recorded by the real agent: with
`-tags relaytrace` and `RELAYTRACE` set, github.com/nfltr/nfltr/relay
`client/agent` (`trace_handoff_on.go`; zero cost without the tag) writes
the agent's steps of `Handoff.tla` for one agent run (its `linkPark`; a
`lazyLink` without a park is a run of one primary) to
`<dir>/hagent-<n>.ndjson`:

| line | agent code | `Handoff.tla` |
|---|---|---|
| `Register` (g, t) | the primary's header read (`runTCPTunnel`'s header goroutine, or `lazyLink.open` first): its token's number | `Register(g)`, `tok'[g] = t` |
| `Dial` (g) | `lazyLink.open` starts a dial | `Dial(g)` |
| `Bind` (t), `GiveUp` | `lazyLink.run`: the dial connected, or failed | `Bind` (bound, or refused) |
| `AgentEnd` (g) | `lazyLink.end` (parks an up link), or `close` once the primary ended without a park | `AgentEnd(g)` |
| `Adopt` (t), `AdoptRefused` (t) | `lazyLink.adopt` took the parked link, or drained it | `Adopt`, `AdoptRefused` |
| `Drain` (t) | the agent closed a link: the park's TTL, a park the next primary did not resume, `lazyLink.close` | `LinkDrop(t)` without a redial; or nothing when the relay closed it first |
| `Open` (s), `Refused` (s) | `linkSessions.accept` took a session; refused it for want of a context (finding 42) | `Place(s)`/`Wake(s)` on the link; the open refused |

Each line is written under the lock that orders its change
(`lazyLink.mu`, `linkPark.mu`; the recorder's lock innermost). The
relay's steps (`PrimEnd`, a bind of the Node's own redial, drops,
silences), the path's failure, the park of the link `AgentEnd` took off
its primary (`Park`, finding 43) and the arrival (and dial wait) of the
session the agent takes next (also before a `Dial` line: the relay asks
for a dial only for a waiting session) are not logged: TLC chooses them. `make
spec-traces` checks every agent trace of the `HANDOFF_TESTS` (the real
agent against the real relay) with Handoff's five invariants, after
checking that `spec/testdata/reject-hagent-adopt-after-end.ndjson`
(finding 44: an ended primary drained the park) and
`spec/testdata/reject-hagent-park-primary-ctx.ndjson` are rejected; the
latter is an open on a parked link refused, finding 42's agent bug (with
`Mutant = "park-primary-ctx"` the same trace is a behaviour that breaks
`LinkOpensAnswered`). First run (2026-11-04): 18 traces
(6-45 lines, a few seconds each), all accepted, among them the resume
(`Adopt`, then a session on the adopted link) and the refused resume
(the parked link drained, a new dial); `COVERAGE=1`: `AAdoptRefused`,
`AGiveUp` and `ARefused` are taken by no test (`ARefused` by the reject
fixture only; `AUnknown` is the rejecting step). nfltr-relay's
`TestAgentLinkSurvivesReconnect` (the relay server's `relaytest`, the
reconnect test), run once by hand with this recorder, gave a trace of
57 lines with two sessions opened on the parked link between `AgentEnd`
and the next `Register` (finding 42's case), accepted.

The relay client's own tests (fake relays, `CLIENT_TESTS`) are in `make
spec-traces` too (2026-11-04): they take, every run, the
steps the real relay pair leaves to chance: an open on the parked link
and its resume (`TestTCPTunnelReturnsAfterTheLinkIsParked`, finding 42's
case), a refused adoption while the new primary dials
(`TestTCPTunnelAdoptRefusedWhileDialling`), a dial that gives up
(`TestLazyAgentLinkGivesUp`), and `TestLazyAgentLink`,
`TestAgentLinkUpOnlyWhileBound`: 8 traces (4-9 lines), all accepted.
`TestLazyAgentLink`'s traces were rejected before: its fake relay retired
the link (`dataplane.AgentLinkClose`), which no relay sends (finding 4);
the message is deleted. `COVERAGE=1`: only `ARefused` (the reject
fixture; the fixed agent never refuses an open on its link) and
`AUnknown` are taken by no trace.

### Moves (`TraceMove.tla`)

With the same tag and `RELAYTRACE`, the HTTP session of an agent that
moves (`trace_move_on.go`) writes A's steps of `Move.tla` to
`<dir>/move-<agent>-<n>.ndjson`, one file per session, each line under
the same lock held across the state change: `Pick` (`RouteHere`; `ok`:
the lease taken, refused while the session is still in `movedAway`),
`Release` (the lease's end: after its `Publish`, else `Unlease`),
`Publish` (`tracehook.Publish`: a transaction's first message onto the
consumer's channel, `ok`; or `ErrNoConsumer`), `Forward` (the first
message of a published transaction sent on the stream), `Ask`, `GiveUp`,
`StopRouting`, `Refresh` (`resumeMove`), `Done` (`MOVE_DONE` sent),
`StartDrain`, `DrainBound`, `RecvA` (`CONNECTED`, the last answer of a
forwarded transaction, the agent's `EOF` after `MOVE_DONE`). Requests are
named by transaction id; a pick names none, and TLC chooses which new
request it is (`TraceMoveLog.tla` adds one request per pick). The agent's
steps, and with `ConnectB` the record, are not logged: TLC chooses them,
only before a step that reads them (a receive, `StopRouting`, `Refresh`,
a refused pick). A session that ends outside the model (the agent leaves
before `MOVE_DONE`, a takeover, a heartbeat timeout, the relay's own stop)
ends its trace there. `make spec-traces` runs the move tests of
`agent_move_test.go`, `agent_move_drain_test.go` and
`agent_rebalance*_test.go`, checks each move trace, and rejects
`reject-move-noloss` (`MOVE_DONE` while a lease is held),
`reject-move-runonce` (a request forwarded after `MOVE_DONE`),
`reject-move-oneowner` (routing stopped before the new connection took
the record) and `reject-move-notcp` (a TCP session placed on A's primary
after it found the move). `COVERAGE=1` lists the move steps no trace took
(2026-11-04, 66 traces: every one but a `Publish` that finds no consumer,
which only a publish between the consumer's end and the session leaving
`movedAway` takes, a window no test orders; later the session is gone and
the publish is not A's step. A `PlaceTCP` that places elsewhere is not
logged: it is not A's step).
A peer replica's forward is `ArriveA` (frontend/http `peer` takes the
lease through `tracehook.RoutePeer`; TLC chooses the peer's unlogged
`PickRemote`, no more of them than forwards still to arrive). The TCP
steps go to the trace of the agent's moving HTTP session
(`tcpMovingAway` maps its TCP primary to it): `TCPSupersede` when the
primary leaves the rotation (`yield`) and `PlaceTCP` (ok) when a session
is added to it, each under `traceMu` taken before the stream's `Mu` (the
lock order of `traceFinish`), which orders the two; a session placed
elsewhere is not logged. `TestMovedAgentsTCPStreamTakesNoNewSessions`
takes both. `tracePublish` holds `traceMu` across the
send onto the consumer's channel, so `Publish` precedes its `Forward` in
the file; a traced test that fills a channel (64 messages) would hang
there, loudly (the test's timeout), never write a wrong trace. Decided
: kept, the tag is test-only and no move test queues
that many. After a
rebalancing move gave up, a drain's `stopNow` asks the agent again
(`startMove` with `mv` nil): `Ask` from `gaveUp` while draining (finding
25); no test takes it yet.

### Presence traces (`TracePresence.tla`)

With the same tag and `RELAYTRACE`, the replicas of an in-process test
deployment joined to one trace (`tracePresenceStart`,
`tracePresenceJoin`: `trace_presence_on.go`) write one agent's steps of
`Presence.tla` to `<dir>/presence-<agent>-<n>.ndjson`, one file for every
replica, each line under `traceMu` inside the lock that orders its
change (the feed's `Mu`, the stream's record lock), so one process gives
a total order and no vector clock is needed: `Connect`
(`notifyUpstreamRegistered`, its labels), `Renew` (a renewal that wrote
the record), `Update` (`ok`: its write landed, else `UpdateFail`),
`Superseded` (a renewal or update refused for a newer session: the model's
`Superseded(r)` must hold), `End` (`departed`; `ok`: the release landed,
else `EndFail`), `LateDown`, `Publish` and `Deliver` (the feed's revision
of a local or a peer's change), `Resync` (the bus's empty payload), and
the watcher's `Wake` (`Watch` answered the agent's events or reset),
`Cursor` and `Snap` (its listing: on, labels; the listing is
The relay server's `myAgents`, so the test that plays the watcher records
it). Labels are mapped by the trace module: the first `Connect`'s set is
`l0`, any other `l1`. A local change's `Publish` is logged at the feed's
revision; the outbox's send to the peers follows unlogged (the model's
`Publish` is both), so a resync on a peer between the two would reject a
correct trace (no test does that). Not logged: the bus's `Drop` (TLC takes
it only before a `Resync`) and a record's `Expire` (only before a
`LateDown`); crashes, `Lose`, the epoch's `Sweep` and HTTP-tunnel and
TCP-only sessions are not recorded. A step naming no action fails the
trace. `make spec-traces` runs `PRESENCE_TESTS`
(`TestPresenceAcrossReplicas`: connect on b, an update there, a renewal,
the bus's resync, a newer session on a superseding b's, both ends;
`TestPresenceAcrossReplicasFailedWrites`: an update and a release whose
writes fail, the renewal that publishes, the down after the TTL) and
checks each trace (2 traces, 30-33 lines, under a second each), after
checking that each `spec/testdata/reject-presence-*.ndjson` is rejected:
`partial-list` (a re-list that left out the other replica's agent:
`NoSilentStale`, findings 9 and 24), `superseded-own` (a session ended as
superseded with no newer one: `SupersededByNewer`, finding 34),
`unknown-step` (a step that is no action). `TypeOK` has no fixture: the
trace module maps every label set into `Lab` and takes the replicas from
the trace. `COVERAGE=1` lists the presence steps no trace took (none
today). Open: a multi-process trace of the relay server's `relaytest`
replicas (vector clocks merged with CommunityModules `VectorClocks`), and
a recorder for the real bus's `Drop` and the epoch's `Sweep`, are
The relay server's.

### Agent-to-agent call credit traces (relay `TraceCallCredit.tla`)

Per-call credit of agent-to-agent calls is relay's model
(`spec/CallCredit.tla`, `CallCreditBoth.tla` there; relay
`spec/README.md` "CallCredit traces"); its recorder is relay
`client/rpcclient/trace_callcredit_on.go`, and the two-agent runs that feed
it are here: `make spec-traces` runs `CALLCREDIT_TESTS`
(`TestInternalAgentRouting_.*`: the saturated call beside a healthy one,
and `StreamsPastTheWindows`, local and cross-replica through
`RelayTunnel`) and checks each `callcredit-*.ndjson` with relay's
`scripts/spec.sh cctraces` of the same commit (`../relay`): one check per call and direction, 8 (2026-11-05), all
accepted, 4-6 s each.

## Measurements (2026-11-02, M-series Mac, load 10-19, `taskpolicy -b`)

| config | what | states (distinct) | depth | time |
|---|---|---|---|---|
| `AgentLink.cfg` (CI) | invariants, 1 session, window 2, 2 bytes, 1 a frame, in-process relay end, `EndAck` (2026-11-02, after findings 1-2) | 2,905,774 (601,711) | | 28 s |
| `AgentLinkLarge.cfg` (`make spec-nightly`) | as the CI config was: 3 bytes, 2 a frame, not in-process | 5,774,765 (1,217,770) before `EndAck` | 39 | 81 s before `EndAck` |
| `AgentLinkDone.cfg` (CI) | invariants with `DoneTruth`, 1 session, window 1, 1 byte each way, the stream may fail, aborts, `EndDone` (2026-11-21; with the visitor kernel: 4,362,435 (923,051), 52 s against 35 s before, 2 workers, load 13) | 2,794,813 (614,409) | | 2 min 30 s (`taskpolicy -b`, load) |
| `AgentLinkDoneLive.cfg` (CI) | `Isolation`, `DoneComes`, 1 session, window 1, crossing half closes (with the visitor kernel) | 133,373 (41,912) | | 13 s |
| `AgentLinkWrite.cfg` (CI) | `WriteReturns`, 1 in-process session, relay window 1, outbox 1 frame, the agent may stop reading | 557,944 (141,165) | 36 | 51 s |
| `Handoff.cfg` (CI) | invariants, 2 sessions, 2 primaries, the link's own redial (finding 30) | 473,487 (88,865) | | 16 s (2026-11-30, load; 341,113 states before `dead`) |
| `HandoffNat.cfg` (CI) | as `Handoff.cfg` with the host's address lost once (`NetChange`), 1 session | 225,092 (48,521) | | 13 s |
| `HandoffNatLarge.cfg` (`make spec-nightly`) | as `HandoffNat.cfg` with 2 sessions | 4,438,601 (830,345) | 28 | 63 s |
| `Move.cfg` (CI) | invariants, 2 requests, 1 TCP session, drain, B failing (findings 31, 32, MV-5), B's arrival (finding 45), onward forwards (finding 46) | 271,505 (51,545) | 25 | 6 s at load 25 (2026-11-06; 135,307 states before finding 45) |
| `Presence.cfg` (CI) | `NoSilentStale`, `OwnUpdate`, 2 replicas, 1 watcher, 2 sessions, 1 update in flight, 1 resubscription, 1 failed write | 953,324 (159,269) | | 8 s (2026-11-04, `InFlight`; 607,118 states before) |
| `Directory.cfg` (CI) | `SupersededByNewer`, `NoResurrect`, `DeleteOwn`, `NoPingPong`, `IndexComplete`, 2 pods, 2 record keys, 3 claims, a store loss, claims without a Seq | 724,236 (183,262) | 13 | 4 s (2026-11-14; 186,958 states before `ClaimNoSeq`) |
| `DirectoryHeal.cfg` (CI) | `Heals`, no store loss, every session with a Seq | 48,429 (12,911) | 11 | 2 s (2026-11-14; 1,499,229 states with the renew as two calls) |
| `AgentLinkLive.cfg` | `Isolation`, 2 sessions, window 1 | 2,161,261 (531,955) | 41 | 2 min 3 s |
| `AgentLinkBreak.cfg` | `EndsAfterBreak`, stream breaks | 296,341 (74,783) | 36 | 42 s |
| `HandoffLive.cfg` | `Placed` | | | 7 s |
| `PresenceLive.cfg` | `Woken`, as `Presence.cfg` with a crash and the update in flight | 2,320,252 (402,327) | 24 | 1 min 46 s (2026-11-04) |
| `PresenceLarge.cfg` (`make spec-nightly`) | `NoSilentStale`, as `Presence.cfg` with a crash | 1,438,047 (244,286) | | 26 s (2026-11-03) |
| `make spec-mutants` | 9 mutants, each caught (on the CI config) | | 5-11 | 14 s |
| `Failover.cfg`, `FailoverShare.cfg` (CI, 2026-11-08) | invariants: one session, two faults; the share, no sessions | 712,785 (159,931); 206,961 (45,028) | 25; 20 | 38 s; 20 s (load 4) |
| `FailoverLive.cfg` (2026-11-08) | `Reattaches`, `StaleEnds`, `Settles` | 712,785 (159,931) | 25 | 8 min 20 s (load 80) |
| `make spec-traces` | 16 AgentLink, 64 Move, 12 Handoff traces, all accepted; 14 reject fixtures rejected | | | 6 min 38 s (load 15-35) |
| `make spec-traces`, agent-side Handoff (2026-11-04) | 18 agent traces accepted; 1 reject fixture rejected | | | 1-5 s a trace |
| `make spec-traces`, presence only (2026-11-03) | 2 Presence traces accepted; 3 reject fixtures rejected | | | under 10 s at load 120-140 |
| `make spec-traces`, CallCredit (2026-11-05) | 8 call directions (4 calls) accepted; relay's 2 reject fixtures rejected there | up to 813 | up to 265 | 4-6 s each (load 9) |

`COVERAGE=1 scripts/spec.sh check` takes every action of both models
except `Stall`: with credit (`Credit = TRUE`) no queue fills, so the stall
reset is never needed (that is `NoHOL`); the `no-credit` mutant takes it.

## Findings

What writing the models and checking them against the code found
(2026-11-02). Findings 1, 2 and 3 are fixed (their races are the mutants
`inproc-closewrite`, `race:clean-tail-lost`, a stream without the end
acknowledgement, and `inproc-enqueue-blocks`).

1. **An in-process conn's Write racing its CloseWrite sends data after
   the FIN** (code; TLC, `race:inproc-closewrite`). `inProcConn.Write`
   and `WriteOwned` (`core/session/dispatcher_tcp_inproc.go`) check
   `writeEnded`, then `send` -> `sendData` takes credit (waiting for it)
   and queues the frame without looking again; a `CloseWrite` from
   another goroutine in between queues the half close first. The agent
   has closed the session's queue (`closeFrame`): it charges the bytes
   and drops them, and the `Write` returned their count and no error.
   The same race link had (link `spec/README.md` finding 1). Severity:
   low: today's callers (`peerlink.Join` over `DialAgent`/`ServeLinkTCP`)
   write and half-close from one goroutine, but `net.Conn` allows the two
   at once. **Fixed**: `inProcConn.send` takes each
   chunk's credit, then under the session's `wmu` (which `closeWrite` and
   `Close` hold around their frame) looks again; after a close it gives
   the credit back (`Credit.Grant`) and returns the bytes sent before with
   `io.ErrClosedPipe`, as link's `Conn.sendData`. Guard:
   `TestInProcWriteRacingCloseWriteSendsNothingAfterFIN` (failed before).
2. **A session ends cleanly at one side while its tail is still on the
   way** (design; TLC, `race:clean-tail-lost`). Once both halves are
   closed a side ended the session at once: the relay's `closeWrite`
   marked it closed when the agent had half-closed first (`peerHalf`), so
   `handleLocalConn` returned and the client's connection was closed with
   a FIN, while the client's last bytes and its half close were still in
   `SendCh`, gRPC or the network; the agent's `pump` did the same to its
   target. If the stream failed then, the peer reset its end (`lost`), but
   the side that ended first had already told its app the session ended
   cleanly: its last bytes were lost with no error at that app. The window
   is one round trip plus the outbox, only after the peer half-closed, and
   only when the stream fails inside it. Severity: low-medium (silent from
   the app's point of view). **Fixed** by an end
   acknowledgement (the model's `EndAck`):
   - Wire (github.com/nfltr/nfltr/relay `proto/wire/dataplane`): a control frame
     `EndAckFrame(sid)` (session id `EndAckSID` = `_endack`, its data the
     acked session's id), sent only on a gRPC frame stream whose both
     sides announced it in `EndAckHeader` (`x-nfltr-tcp-end-ack: 1`): the
     agent in its ConnectTCP request metadata, the relay in its response
     header (`RegisterStream`, `RegisterAuxStream`). The agent link never
     carries it: link ends its sessions itself
     (link `spec/Link.tla`).
   - Ordering: a side that takes the peer's half close of a session it
     has not closed whole (relay `Dispatch` -> `peerClosedWrite`, agent
     `closeFrame` with half) queues the ack from its own goroutine (`go
     enqueue`, the model's `SendAck`: a receive loop never waits for its
     outbox). The stream is FIFO, so the ack says every byte before the
     half close was received. Once this side's queue dropped them (its
     whole close) it sends none.
   - Who closes what: both halves closed no longer end a session. A side
     ends it cleanly (removes it; the app's connection gets the peer's
     FIN, a reader its EOF) once its own half close was acked and its
     queue drained. While its own half close waits for the ack, the peer's
     half close is held: the relay keeps `recvQ` open (the client, or an
     inProcConn's reader, gets no FIN/EOF yet), the agent keeps the
     target's queue open; the bytes before it are delivered meanwhile. A
     peer half close that came first is passed on at once (the app may
     still write): this side's own half close then waits for the ack
     before the session ends (relay `closeWrite` does not `markClosed`,
     agent `pump` waits on `halfEnd.done` before closing the target). A
     whole close needs no ack; the agent's reaches the relay's reader as
     a reset, the relay's abort reaches the agent's target as one
     (finding 15).
   - Failure: a stream that ends while a side waits for its ack ends the
     session with a reset at that app, never a clean end: relay `lose`
     counts a session whose own half close was not acked as lost (the
     client's connection is cut: `abort`, an inProcConn reader gets
     `errTCPSessionLost`); agent `closeAll` marks it lost (the target is
     reset: `SetLinger(0)`), and a `pump` waiting after its target's half
     close resets the target. Bound: one round trip plus the outbox.
   - Cross-version: without the header on both sides the code is as
     before (no ack is sent, none awaited): an older agent never announces
     it, so a new relay never waits for an ack; an older relay never
     echoes it, so a new agent never waits either.
   - Invariant: `NoSilentLoss` (holds with `EndAck`, `make spec`);
     mutants `race:clean-tail-lost` (`EndAck = FALSE`: a stream without
     the header) and `lose-unacked-clean` (`lose` without the ack check).
   - Guards: relay-core `TestTCPTunnelEndAckStreamLossResetsHalfClosedClient`
     (a visitor's connection and an in-process session: the client writes
     its tail and half-closes, the agent's half close crosses it, the
     stream ends before the agent's ack: the client's connection is reset,
     an in-process reader gets `errTCPSessionLost`, not EOF; failed
     before), `TestTCPTunnelEndAckEndsCleanOnceAcked`,
     `TestTCPTunnelEndAckOldAgentEndsAtOnce` (an agent without the header:
     the session ends at both half closes, no ack sent), and
     `make spec-traces` (the agent of the traced runs acks); relay
     `TestTCPTunnelEndAckHoldsTargetEOFUntilAcked` and
     `TestTCPTunnelEndAckStreamLossResetsTarget` (agent side, failed
     before), `TestTCPTunnelEndAckOldRelay` (no header: as before).
3. **An in-process Write waiting for the outbox never returned once its
   conn closed** (code; the relay server's leakcheck, then TLC:
   `inproc-enqueue-blocks`). Finding 1's fix enqueues each chunk under
   the session's `wmu`; `enqueue` waits for room in `SendCh` or the
   stream's end (`Done`) only. With an agent that reads nothing more
   while its stream stays up (the relay server's test agents at a test's end;
   a stuck agent), the Write waited holding `wmu`, and `Close` waited for
   `wmu` before it could mark the session closed: the Write (a link
   session's drain) never returned. Severity: medium (a goroutine and
   its session held until the stream ends; forever in the tests).
   **Fixed**: `Close` marks the session closed before it
   takes `wmu`, and an in-process chunk's enqueue also gives up once the
   session ended (`sess.closed`: Close, the stream's `CloseAll`, the
   agent's whole close), giving its credit back and returning
   `io.ErrClosedPipe`. Guard: `TestInProcWriteReturnsOnceClosed` (failed
   before), liveness `WriteReturns` (`AgentLinkWrite.cfg`).
4. **The relay never sends `dataplane.AgentLinkClose`** (review). The
   agent still acts on it (`lazyLink.control`), and the relay keeps a
   primary's link for the primary's whole life (`agent_link.go`); the
   agent-side branch is dead against this relay. Severity: info.
   Deleted: the constant from relay proto `dataplane`,
   the agent's branch and the `retired` flag from `lazyLink`.
5. **A resumed link needs the new primary before the relay notices the
   old one ended** (model, `Handoff.tla`). `resumeToken` resumes only a
   primary that is still up; when the relay's `unregister` runs first,
   `primaryEnded` closes the link's connections and its sessions are cut
   (typed, link's `CodeConnLost`). As designed (the agent then
   reconnects); the window is the relay's detection of the old stream's
   end (gRPC keepalive while the link is up). Severity: info.
   Reopened 2026-11-11 (G7 in:
   the window is zero
   whenever the agent's own end of the primary reaches the relay (a path
   black-holed toward the agent only: a NAT that lost its state and keeps
   ports). The agent's control connection reconnects on its watchdog and
   every session on its live link is cut (the NAT lab's matrix rows with a
   cone agent; a plain session reset at once, measured). Design, checked
   in `Handoff.tla`, code:
   `PrimEnd` keeps an unresumed primary's live connections in a resume
   grace (`grace`), `Register` resumes a graced token, `GraceEnd` closes
   them; `NoOrphanLink` and `CarriesExact` widened to graced tokens, new
   `ResumeNotCut` (a primary's end cuts no session of a live link) and
   `GraceEnds` (liveness), mutants `close-at-end` (the code today:
   `ResumeNotCut`) and `carries-no-grace` (`CarriesExact`), witness
   `WitnessGraceResumed`. Severity: medium. Fixed:
   `primaryEnded` (now under `d.Mu`, so a resume sees the token bound or
   graced, never neither) keeps an unresumed primary's live connections
   for `agentLinkResumeGrace` (10 s, the agent's `linkParkTTL`);
   `resumeToken` resumes a graced token of the same agent; `graceEnd`
   closes them unresumed (trace event `GraceEnd`); `unbind` ends a grace
   whose connections are gone; `carriesSessions` counts a graced token's
   link sessions. Guard: `TestAgentLinkResumedByTheNextPrimary/late`
   (failed before: a new token, the session cut), `/expired` (the cut
   after the grace), and its traces in `make spec-traces`.

6. **`MOVE_DONE` could overtake a request** (model, `Move.tla`
   `race:settle-timer`). `MOVE_DONE` went out from the watch goroutine
   `moveSettle` (500 ms) after the routes stopped, past requests still on
   the consumer's channel and past a request the ingress had picked A for
   but not yet published (its first body chunk is read in between: a
   slow upload). The agent closes the old stream once what it received
   is answered; a request after `MOVE_DONE` then runs on the agent and
   its visitor gets the 502 agent-gone (a retry runs it twice). Severity:
   medium. Fixed by the design above.
7. **A late `MOVE_CONNECTED` ended the old session with its requests**
   (model, `race:supersede-ends`). A rebalance gives up after
   `moveBound` (10 s); the agent's last try of its new connection may be
   accepted later (its own bound is 8 s per move, from its receipt of
   `MOVE_RECONNECT`). B's session then holds the record, A renews it
   again, finds it superseded and ends the old session
   (`errSessionReplaced`): every request in flight there failed 502.
   Severity: low. Fixed: a superseded renewal of a session asked to move
   goes on with the move (`resumeMove`). Guards (both failed before):
   `TestAgentMovesBeforeTheReplicaLetsItGo` (finding 6),
   `TestRebalanceMoveLateConnectedGoesOn` (finding 7).
8. **A label update wrote the agent's record without its session**
   (model, `Presence.tla` `unfenced-label-write`). `UpdateAgentLabels`
   wrote `SetIPWithAgentInfo`: a record with no Seq, credential, account
   or services, unfenced. From the stream of a session a newer one on
   another replica superseded (a move, a duplicate), it pointed the
   record back at the stale replica; that session's end then deleted the
   record by pod (no Seq), so every other replica listed the agent as
   gone while it was connected, and the next renewal put it back with no
   wake: watchers believed it offline until some other change. Also,
   until the next renewal, other replicas saw the agent with no account
   (scoping) and no services. Severity: high. Fixed: the update is a
   fenced renewal of the stream's session (`renewAgentRecord`), refused
   when superseded. Guard: `TestPresenceLabelUpdateKeepsTheSession`.
9. **A list whose directory read failed answered the local agents only**
   (model, `partial-list`; the relay server's `myAgents`). The other replicas'
   agents were missing from a snapshot taken with a valid cursor: the
   watcher believed them offline with nothing more to wake it. Severity:
   medium. Fixed in the relay server: presence `ListAgents` answers
   Unavailable. Guard: the relay server's `TestPresenceListFailsWhenTheDirectoryDoes`.
10. **A renewal could write labels an update had replaced** (model,
    `renew-race`). The renewal read the stream's labels before its
    throttle and wrote them later; an update writing and publishing in
    between was overwritten in the directory with no wake, so watchers on
    other replicas kept the stale labels. Severity: medium. Fixed: both
    write under the stream's record lock, the renewal reading the labels
    under it. Guard: `TestPresenceRenewalNeverWritesReplacedLabels`.
11. **The bus could drop a payload with its subscription up** (model,
    `drop-no-resync`; the relay server's `redisbus`). go-redis drops a message,
    or even a subscribe confirmation (the resync), it could not hand to a
    reader blocked 60 s. Severity: low. Fixed in the relay server: a
    resyncing bus never blocks go-redis; a payload it cannot hand over is
    replaced by a resync. Guard: the relay server's `TestBusOverflowIsAResync`.
12. **A crashed replica's agents vanish without a wake** (model,
    `no-crash-resync`, was `race:crash-expiry`). A replica that dies
    publishes no down; its records expire at their TTL, publishing
    nothing; a watcher that listed the agent kept it until some other
    change. Severity: medium (an agent that reconnects elsewhere is
    announced by its new up). Fixed in the relay server: every
    replica that knew it (its epoch marker lived at its last look,
    whichever replica pruned it) resyncs its own feed one record TTL
    after it is gone, and once a TTL after its own first look; the resync
    is an empty payload into its bus subscription (`resyncBus`). Model:
    `Sweep`, `PresenceLarge.cfg` (nightly). Guard: the relay server
    `TestEpochResyncsPresenceAfterAReplicaIsGone`. A record whose
    renewals failed past its TTL on a live replica is finding 27's.
13. **An older session could write back a record a newer one left**
    (model, `renew-resurrects`). A session superseded by a newer one on
    another replica renews when that newer one has already ended and
    removed the record: no record, so nothing superseded it, and the
    agent reappeared in every other replica's list with no wake.
    Severity: low. Fixed: a renewal that finds no record while the
    agent's Seq counter is past its session's is superseded
    (`PutSession`). Guard: `TestRenewalAfterANewerSessionEndedIsSuperseded`.
14. **An update in flight from a replaced connection applies to its
    replacement** (review; fixed in code).
    `serveUpdateLabels` named the agent (`SourceAgentID`), not the
    session: a request received on a stream a newer connection of the
    agent on the same replica replaced was applied to the newer one's
    labels. Severity: low (a window of one request). Fix: the relay
    stamps each A2A frame with the calling connection's number
    (`RoutingInfo.source_session`, field 5, github.com/nfltr/nfltr/relay proto;
    `Stream.serial`, random and never 0, replacing any value the agent
    sent); `rpcclient.SourceSession` reads it; `UpdateAgentLabels` takes
    it and refuses an update whose connection is not the agent's current
    one here. Version plan: relay-core and the relay server ship in one binary,
    so the field is written and read by one process; an agent never sees
    it except as an opaque number on calls it receives (older agents skip
    it). Guards: `TestUpdateAgentLabelsFromAReplacedConnection`,
    `TestDispatcher_dispatchAgentToAgent_StampsAuthenticatedSourceAgentID`,
    the relay server's `TestServeUpdateLabels*`. Modelled:
    with `InFlight` (`Presence.cfg`) an update is
    received on a stream (`UpdateRecv`, the session it came on) and
    applied later (`UpdateApply`), only to that session's stream; a
    `Connect` between them replaces the stream and the update is
    refused. Invariant `OwnUpdate` (a stream's labels change only by an
    update its own session sent); mutant `update-by-agent` (the code
    before: applied to whatever stream of the agent is here); witness
    `WitnessUpdateReplaced`. Traces keep the atomic `Update`
    (`InFlight = FALSE`: the recorder logs the applied update).
15. **A lost or aborted session reached the client as a clean end** (code,
    Linux runner flake of
    `TestTCPTunnelEndAckStreamLossResetsHalfClosedClient/endpoint`, and
    review AL-1/AL-2). (a) Race: `CloseAll`'s
    `lose` closes the session's queue, then aborts the client (RST); the
    drained queue woke `handleLocalConn`'s writer, which sent the agent's
    held half close to the client as a FIN first. A client that had
    half-closed read EOF: a clean end while its tail was lost (finding 2's
    guarantee broken on that interleaving; 21 of 200 runs at
    GOMAXPROCS=2 under load). The spec was right (a held half close is
    never released by `Down`); the model did not have the hold itself
    (AL-2): it now releases a half close (`Release`) at receipt or at the
    ack, `waits` marks an app that half-closed before, and `NoSilentLoss`
    covers that EOF (mutant `no-hold`). (b) The agent's whole close
    before its half close (target read error, stall reset, refused open)
    reached the client as a FIN and an in-process reader as `io.EOF`: a
    cut stream looked whole (AL-1). Severity: medium (silent truncation).
    **Fixed** on streams with the end acknowledgement: `Dispatch` marks
    such a session `aborted` (`errTCPSessionAborted`, `codes.Aborted`),
    and `handleLocalConn`'s writer resets the client itself for every
    typed end (`endErr` not `io.EOF`), never a FIN first; the bytes before
    are delivered. Since finding 53 only a whole close with
    `TCPData.abort` is such an abort. `AbortTyped`, mutant `abort-as-eof`; the recorder's
    `Eof` and `spec/testdata/reject-eof-after-loss.ndjson`. Guards:
    `TestTCPTunnelEndAckStreamLossResetsHalfClosedClient` (deterministic
    now: the test's connection resets late), `TestTCPTunnelEndAckAgentAbortResetsClient`.
    (c) **Fixed**: the relay's whole close
    reached the agent's target as a FIN, both for a client's failure and
    for a normal `inProcConn.Close`, which the agent could not tell apart.
    Wire: `TCPData.abort` (field 11, github.com/nfltr/nfltr/relay proto): a
    whole close that says the session failed; on a link leg it is link's
    reset (CLOSE code 2), which the link peer reads back as a reset (the
    agent data connection's `dataplane.Conn.Recv`, now
    retired, read it as `abort`). The relay sets it when the client's connection fails
    to read or write (`handleLocalConn`, `pumpToAgent`) and on a stall
    reset (`resetSession`); `inProcConn.Close` stays a close. The agent
    (`closeFrame`) resets its target after what is queued (an RST, also
    after an earlier half close), and sets it on its own aborts. Version
    plan: no negotiation; a peer that does not know the field closes with
    a FIN as before (protobuf skips an unknown field; an older link peer
    without the reset feature gets a plain close), so old and new agents
    and relays mix freely and a new pair gets the reset. Model:
    `RelayAbort`, `WholeT`, `AbortTyped` both sides, `AgentLinkAbort.cfg`
    (in `make spec`; 110,149 distinct states with `Refines`), mutant
    `relay-abort-as-eof`, witness `WitnessRelayAbort`. Guards: relay
    `TestTCPTunnelRelayAbortResetsTarget` (client/agent),
    relay-core
    `TestTCPTunnelClientResetAbortsAgentSession`.

Findings 16-22 come from an independent review of `Handoff.tla` and
`Move.tla` against the code (2026-11-02).

16. **`Silent` and `Adopt` were in the README, not in `Handoff.tla`**
    (spec drift; low). Silence was only a `LinkDrop`, nothing obliged its
    primary to end, and the agent's adoption of a resumed link was atomic
    with `Register`. Now `Silent(t, tr)` (liveness `SilentEnds`) and
    `Register` / `Adopt` / `AdoptRefused` apart, so a refused adopt (a dial
    of the new primary out, or the park's TTL first) is explored: it cuts
    the parked link's sessions, which the invariants allow.
17. **A QUIC link's idle timeout ended the agent's TCP primary** (code;
    low-medium; TLC, `quic-silent-ends`). `quicPeer` called
    `agentLink.silent` on QUIC's idle timeout, ending the gRPC primary and
    its frame-stream sessions (`lost`) though only the UDP path had died.
    **Fixed**: a silent QUIC connection only unbinds; once no link vouches
    for the agent, its frame streams' heartbeats judge the TCP path again
    (`sendLoop`, `WatchAgentSession`). `SilenceOnDeadPath`; guard
    `TestAgentLinkSilentEndsPrimary` (QUIC's idle timeout is not silence).
18. **`carriesSessions` missed link sessions after a resume and sessions
    on an older primary** (code; medium; TLC, `count-per-primary`,
    `carries-newest`). A link session was counted on the primary it opened
    through; a resume hands the link (and its sessions) to the next
    primary, and the old one's end took the count with it. And only the
    newest primary was looked at. A rebalance then moved an agent carrying
    TCP sessions, which its agent cuts 30 s later (the kind soak's
    `ConnLost`). **Fixed**: the link-session count belongs to the bind
    token (a resumed primary shares its predecessor's), counted by the
    primary the token is bound to; `carriesSessions` looks at every
    primary of the agent here. `CarriesExact`; guards
    `TestCarriesSessionsAfterResume`, `TestCarriesSessionsOnOlderPrimary`.
19. **A failed link open's fallback onto the frame streams was not
    modelled** (spec weaker; low). `OnLinkOr`: `node.Open` may fail and
    the session attaches; `PlacedOnLive` holds (`WitnessFallback`).
20. **Requests a peer replica forwarded skipped the route lease** (code;
    medium; TLC, `peer-no-lease`). `ingress.Mount`'s `Peer` was the proxy
    itself: a forward whose ingress read the record before it moved
    published to A's topic with no lease and no "A still routes" check;
    after `MOVE_DONE` the agent ran it after `CloseSend` and the visitor got
    a 502 (a retry runs it twice: `RunOnce`). Finding 6 was open for
    cross-replica traffic. **Fixed**: `ingress.peer` takes `RouteHere`;
    refused, it answers 503 `Retry-After` (`ERROR_REASON_AGENT_OFFLINE`)
    before any message is published. Guard
    `TestPeerForwardAfterMoveIsRefusedRetryable`.
21. **A drain's 10 s move bound ran past `stopRouting`** (code;
    medium-low; TLC, `drain-bound-after-stop`). `stopNow` was armed at
    `MOVE_RECONNECT` and cleared only in `settle`: a slow lease drain (a
    slow upload holds its lease until its first chunk is read) ended the
    session with requests held although the agent was connected to both
    replicas; a drain starting after a rebalancing move's `MOVE_DONE` armed
    it again. **Fixed**: once A stopped routing the bound is disarmed and a
    later `stopping` leaves it so; the relay's shutdown bounds the rest.
    `NoLoss` with the bounded let-go (`lg`); guard
    `TestDrainBoundEndsOnceRoutingStopped`.
22. **A moved agent's TCP primary stayed in rotation** (code; medium;
    TLC, `tcp-stays-in-rotation`). On a superseded renewal with
    `movingAway`, `sendLoop` went on without `yield`: `streamFor` kept
    placing new TCP sessions on a stream the agent closes after
    `waitIdle`. **Fixed**: it leaves the rotation (its open sessions run
    on, as a takeover's). `NoTCPAfterMove`; guard
    `TestConnectTCPMovingAgentKeepsOldStream`.

23. **A session on the agent link can end cleanly at the client while its
    tail is lost** (design; stating link's interface). Link's
    sessions do not guarantee `NoSilentLoss` (link `spec/README.md` "The
    session interface": `CleanEndReceived` is violated by a crash in link's
    `Link.cfg`): `peerlink.Join` passes the agent's FIN to the client and
    ends the client's connection cleanly once both directions ended, while
    the client's last bytes and FIN may still be in the link connection's
    write buffer; if that connection dies then, the agent's target is cut
    (`lost`) and the client saw a clean end. Finding 2 for the frame
    streams, which their end acknowledgement fixed, open for the agent
    link. Severity: low-medium (silent from the client's point of view;
    the window is one round trip plus the write buffer, only when the
    connection dies inside it). **Fixed in link** (the code
    is link's `peerlink.Join`, so the design and model are link's
    `spec/Join.tla`, README "Join's clean end"): after the session's
    CloseWrite the joint syncs (`Session.Sync`: a ping after the FIN,
    answered by the peer's Mux; no wire change), holds the agent's FIN
    from the client meanwhile, and resets the client when the connection
    dies first; the agent's target gets the same. `NoSilentLoss` there;
    mutants `no-sync` (the code before) and `no-hold`; guard link
    `TestJoinCleanEndOnlyOnceThePeerReadTheFIN`. In effect here once
    relay-core and relay's client require that link version (promote-chain).
30. **The agent's link redials a dropped connection itself** (spec
    weaker than the code; low; found by a trace,
    `TestAgentLinkUpForThePrimarysLife`). The model had a dropped link
    connection end the agent's lazy link (`DropBody`), so a `Bind` needed
    a dial the relay asked for; the agent's peerlink Node redials a
    connection of an up link on its own (`linkBackoff`), and the relay
    binds it with no request out. **Fixed in the spec**: `LinkDrop` may
    leave the lazy link dialling again (`DropAs`); every invariant,
    mutant and witness holds as before.
31. **Move.tla had no lease ending without a publish** (spec weaker
    than the code; medium for the model's liveness; found by the move
    traces). A route lease also ends when the visitor goes away before
    the first message, or when the request takes the agent link
    (`dispatch.go` releases it): the model kept `MOVE_DONE` back for it
    forever while the code sends it. **Fixed in the spec**: `Unlease`
    (the request ends `gone`, reaching no agent here); `AllAnswered`
    counts `gone` as done.
32. **Move.tla had no second ask after a rebalancing move gave up**
    (spec missing a code path; low; found by reading the trace
    recorder's gaps). A drain starting after `giveUp` arms `stopNow` with
    no move, and `startMove` asks the agent again; the model allowed
    `Ask` only from `routing`. **Fixed in the spec**: `Ask` from `gaveUp`
    while draining; every invariant, mutant and witness holds. No test
    takes the path yet.
33. **A test ended a primary for a QUIC link's silence** (test; low;
    found by a Handoff trace, `TestAgentLinkSilentEndsPrimary/quic`
    rejected: `SilenceOnDeadPath`). Production calls `agentLink.silent`
    only from link/TCP's observer, but `silent` took a transport and the
    test called it for QUIC, asserting what finding 17 removed. **Fixed**:
    `silent` is link/TCP's alone (no transport argument); the test's QUIC
    case stops at the unbind. Mutant `quic-silent-ends`, rejected trace
    `reject-handoff-quic-silent`.

The spec's `GiveUp` required no `MOVE_CONNECTED`; the code gives up on
the timer regardless (review MV-3). Dropping the guard keeps every
invariant (TLC): `Refresh` resumes the move when B's record is found.

Checked by review and holding for the feed itself: a revision only grows
within a process; a cursor of another epoch (a resync, another process)
or past the revision answers reset; one older than the kept history
answers reset with what is kept; `ListAgents` takes the cursor before the
snapshot; every local change is published after the directory write
that makes it visible (`claimAgentRecord` before `notifyUpstreamRegistered`,
`releaseAgentRecord` before `publishDeparture`); the resync is the
subscribe confirmation, which Redis sends before any message published
after it.


Checked and holding: per-session credit never goes negative or past a
window and the receive loops never wait on one session (`NoHOL`): with
credit a stalled reader cannot hold the stream's other sessions; no
data is lost, duplicated or reordered within a session, and a FIN never
overtakes data; a session the stream ended under ends `lost` (an RST)
unless the peer had closed its side; a session is never placed on a
primary that ended (`TestOpenWokenByItsStreamsEndIsRefused`'s rule) and a
relay link connection never outlives every primary holding its token.
24. **The hub's re-list answered the local agents only when the directory
    read failed** (model `partial-my-agents`; the relay server
    `handleMyAgents`). Finding 9's fix covered presence `ListAgents`, but
    the nfltr hub's slot wait re-reads `/api/v1/my/agents` after
    `presenceclient.Wait`, and that answered 200 with this replica's
    agents (the inventory error dropped; the endpoint registry's error
    not even reported): the hub believed the other replicas' workers gone
    with its cursor already advanced. Severity: high. Fixed in
    the relay server: `/api/v1/my/agents` answers 503 when the directory or
    the endpoint registry does not answer. Guard: the relay server
    `TestHandleMyAgents_FailsWhenTheDirectoryDoes`.
25. **A failed PUBLISH was dropped with no resync** (model
    `publish-drop`). The outbox took the change before the send and
    ignored its error; peers' subscriptions never broke, so none
    resynced: their watchers stayed stale until an unrelated change.
    Severity: high. Fixed: a failed send goes back into the outbox
    (folded under any newer change of the agent) and is sent again after
    a backoff (`requeue`). Guard: `TestPresenceOutboxRepublishesAFailedSend`.
27. **Failed directory writes changed listings with no wake** (review
    F5; model `UpdateFail`, `EndFail`, `Lose`; mutants `silent-rewrite`,
    `no-late-down`). A label update whose write failed was published
    while the record kept the old labels, and the renewal that later
    wrote them published nothing; a record the store lost (Redis
    restarted empty, renewals failing past the TTL) was written back by
    the next renewal with no wake; a release that failed published its
    down while the record still listed the agent everywhere until its TTL,
    whose expiry publishes nothing. Severity: medium. Fixed: a failed
    write or a lost record (the relay server's reannounce) marks the stream's
    record stale, and the renewal that lands next publishes an up; a
    failed update also asks for the reannounce (`RecordWriteFailed`); a
    failed release publishes a second down one TTL later (`departed`).
    Guards: `TestPresenceRecordRewriteIsPublished`,
    `TestPresenceFailedReleaseDownsAgainAfterTheTTL`.
26. **Liveness was not checked**: `Owed` was a promise
    nothing discharged; a design whose publish or subscription never
    resumes passed. Fixed in the model: `PresenceLive.cfg` (`Woken`),
    mutants `subscriber-stops`, `outbox-stops` and `publish-drop` on it.
    Its code case: at a graceful stop the outbox and the
    subscriber ended with the run's context (SIGTERM), so downs and label
    changes during the drain reached no peer and the draining replica's
    watchers stopped hearing peers (the code was `outbox-stops` and
    `subscriber-stops` for that window). Severity: medium. Fixed in
    the relay server: the bus is bound to a context that ends at the
    composition's `After`. Guard: the relay server
    `TestPresenceBusOutlivesTheDrain`.
28. **An older session's down folded a newer session's up away** (code; not in the model: one stream per replica).
    On a same-replica reconnect the older session's `CompareAndDelete`
    can precede the newer one's `Store`, so the feed got the newer up and
    then the older down for a connected agent; the outbox folded the pair
    into a down for every peer, and a peer's nfltr hub that applies ups
    (`hubArrivals`, `awaitLaunched`) missed the arrival until its
    deadline. Severity: medium. Fixed: no down while a session of the
    agent is listed here (`publishDeparture`). Guard:
    `TestPresenceReplacedSessionPublishesNoDown`. F6, decided (owner's delegation): the feed's contract stays a wake
    (`Presence.tla`'s `NoSilentStale`); an event's contents are a hint a
    consumer may not apply as the agent's state, since an older session's
    up delayed in one replica's outbox can reach a peer after a newer
    one's from another. Recommended over carrying the session Seq in the
    event (a relay proto change every consumer would then have to order
    by) because the listing already orders sessions. Follow-up in nfltr:
    `hubArrivals` (`handlers_hub_tools.go`) treats an up as a wake and
    takes the agent's labels and E2EE peer facts from
    `/api/v1/my/agents`, as `hubInventory` does. The model gained
    same-replica replacement (F9, mutant `release-by-agent`); finding 14
    is fixed in code (the relay proto's `source_session`), its mutant open.
29. **HTTP-tunnel and TCP-only agents never moved the feed** (review
    F4, code: these agents are the model's `Connect` and `End`, which
    their code did not take). `myAgents` lists them (the TCP agent through
    its record on every replica), but neither published an up or a down,
    so a watcher's snapshot held a departed one, or missed an arrived
    one, with nothing to wake it. Severity: medium. Fixed: `ConnectHTTP`
    publishes an up once its stream is in `Agents` and a down in
    `DeregisterAgent`; `ConnectTCP` an up after its record and a down
    through `departed` (with finding 27's second down); no down while
    another session of the agent is listed here. Guard:
    `TestPresenceHTTPAndTCPAgentsPublish`. An HTTP agent whose release
    failed published no second down (the code skipped the model's
    `LateDown`); fixed: `ConnectHTTP`'s failed
    release takes `lateDown` as `departed` does. Guard:
    `TestPresenceHTTPAgentFailedReleaseDownsAgainAfterTheTTL` (failed
    before).
34. **A live session was superseded by its own agent's other record**
    (code, found by the relay server's `TestAgentLinkSurvivesReconnect`
    failing 3-5 in 10 against relay-core main; model
    `shared-counter`, invariant `SupersededByNewer`). An agent's
    `ConnectHTTP` or `ConnectAgentTunnel` session writes the dispatcher
    record and its `ConnectTCP` session the streamer record, but both took
    their Seq from one counter per agent. Finding 13's check (no record
    and the counter past this session's Seq: superseded) then read the
    other record's claim as a newer session: once the HTTP session's
    record lapsed (a renewal later than the TTL, the store losing it), its
    next renewal ended the agent's live session instead of writing the
    record back, and opens were refused offline until the agent
    reconnected. Severity: high on relay-core main (unreleased; v0.7.2
    has no finding 13 check). Fixed: the counter is the record's own
    (`seqKey` of the record key). Guard:
    `TestRenewalAfterTheOtherRecordsClaimWritesItBack`.
35. **A repeated half close started an ack goroutine each** (code,
    low; not in the model: its agent half-closes
    a session once, so TLA+ has no state to add). With the end
    acknowledgement the relay acks the agent's half close from a goroutine
    (a receive loop never waits for its outbox); an agent that repeated
    the frame while it kept its stream open but stopped reading left one
    goroutine per repeat waiting until the stream ended. Severity: low
    (bounded by the stream's life; an agent can only hurt its own
    stream). Fixed: only the first half close of a session is acked.
    Guard: `TestTCPTunnelEndAckRepeatedHalfCloseAcksOnce`.
36. **An older session's end could delete a newer session's record**
    (code, found by `TestDirectoryModelWalks` replaying a `Directory.tla`
    walk; model `seq-only`, invariant `DeleteOwn`). `DeleteSession`
    compared the record's pod and Seq with the ending session's; a store
    that restarted empty gives the agent's next session on the same pod
    the Seq of a session still ending there, so that end deleted the new
    session's record, and the agent was unlisted on every other replica
    until the new session's next renewal wrote it back. Severity: low (a
    store loss, the same pod and the same Seq; healed at the next
    renewal). Fixed: the start time (`Since`) must match too. Guard:
    `TestDeleteSessionAfterAStoreLossKeepsTheNewerSessionsRecord`.
37. **A session without a Seq deleted any record of its pod** (code,
    the conformance pass's `DeleteIPs` gap; model
    `ClaimNoSeq`, mutants `seqless-by-pod` (`DeleteOwn`) and
    `seqless-masks-counter` (`NoResurrect`)). ConnectTCP goes on after a
    failed claim; when the counter step failed its session has no Seq.
    `DeleteSession` sent such a session to `DeleteIPs`, which deletes the
    record whatever session of this pod it names, so its end could unlist
    a newer session of the agent here; and once that session's renewal
    wrote a record without a Seq, an older session's renewal no longer saw
    the counter past it and wrote itself back (finding 13 again). Severity:
    low (a store unreachable at the claim, then the agent reconnecting to
    the same pod). Fixed: a session's end deletes only its own record (Seq
    and start time; a record with neither, the relay's own agent's, by its
    pod), and a renewal under a record without a Seq checks the counter as
    with no record. Guards: `TestSeqlessSessionDeletesOnlyItsOwnRecord`
    (failed before), `TestDirectoryModelWalks` (its `ClaimNoSeq` walks
    diverge from the code before).
38. **`PutSession`'s renew and `DeleteSession` decide on a GET they act on
    later** (design, re-judged; model
    `DirectoryHeal.cfg`, `TwoStep`; `race:renew-get-set`). The two
    `ponytail:` windows were "accepted" without a model. With the calls
    apart TLC shows both: a claim landing between an end's GET and its DEL
    is deleted (`DeleteOwn`; an agent reconnecting to another pod while
    its old stream ends is the likely case), and an older session's SET
    over a newer record (`NoResurrect`, until the older one's next renewal
    yields). `Heals` holds: the agent's latest session's next renewal
    (on inbound activity, throttled to the heartbeat) writes its own
    record and its active-set entry, whatever was read or written
    meanwhile; mutant `heal:renew-yields` must break it. Decided then:
    kept, bounded by one renewal interval. The delete half is closed by
    finding 47 (`Cache.DelIf`; mutant `delete-get-del`). The renew half
    is closed (2026-11-14:
    `Cache.SetAddIf`
    reads the record and the Seq counter and writes in one store step
    (the relay server's Redis: WATCH both, then MULTI/EXEC), and `PutSession`
    (claim and renewal) writes through it; that also closes the relay server
    findings 2 (two claims racing) and 3 (this race). `TwoStep` is gone:
    mutant `renew-get-set` (`NoResurrect`, 5 states deep) is the code
    before; `DirectoryHeal.cfg` keeps `Heals`. Guards
    `TestIndexStepsAreAtomic` "renew", "claim" (failed before),
    `directorytest.RunIndexRaces` "renewal races the next claim" (failed
    before on `MemoryCache`), "two claims race".
39. **An older session's primary that registered last took the agent's
    new sessions on its replica** (code, low; the relay server
    `spec/README.md` finding R9). Found by
    `TestReplicasModelWalks` (core/session): the relay server
    `spec/ReplicasWalk.tla`'s walks (`spec/testdata/replicas-walks.ndjson`,
    70 walks, 1,871 steps, made by the relay server's `scripts/spec.sh walks`)
    replayed on two replicas' `TCPDispatcher`s and streamer records over
    one `MemoryCache`, each record SET and DEL held to its own step as in
    the model; after every step the record, the Seq counter, every
    connection's Seq, phase and pending write, each replica's routing
    (`agentStream`) and every session's outcome must be the model's. Two
    connections of the agent to one replica, the older one's claim slower:
    `RegisterStream` made it the stream new sessions go to, the
    connection the agent was replacing. Fixed: `enterRotation` keeps the
    primaries in session order (`directory.Session.Newer`, exported for
    it; a tie by registration, as before). The replay fails on the code
    before. Not driven by the replay: `HandleConn`/`ServeLinkTCP` I/O,
    `streamFor`'s wait, the replica link and `sendLoop`'s timers (their
    decisions come from `agentStream`, `GetIP` and `yield`, which it
    runs). The replay also found the relay server finding R8 (its spec's
    renewal missed this module's finding 13 counter read).
40. **A share visited in its last flush interval idle-expired** (code,
    low; the relay server's `spec/README.md` finding S2).
    `ShareUses` reported every use at the next flush (30 s) and the
    issuer extends active codes only: a visit in the code's last 30 s
    reached it after the end. Design checked in the relay server
    `spec/Share.tla` (`urgent`, mutants `S2:no-urgent` and
    `S2:touch-ended-row`, the second the refuted design of extending an
    ended row). Fixed: `CachedGrants.UsedEnd` hands `ShareUses.UsedEnding`
    the end the grant read, and a use within `After` of it is sent at
    once (`TestShareUsesReportsAtOnceNearTheEnd`, which fails without
    it). `compose` sets it; the relay server's `shareReader` still uses `Used`
    until it requires this version.
41. **A failed share use report lost its uses** (code, low; the relay server
    `spec/README.md` finding 3). `ShareUses.Flush` sent
    once and dropped the uses on an error, so an issuer outage of one
    flush let a visited share idle-expire. Design checked in the relay server
    `spec/Share.tla` (`FailReport`, `Resend`, mutant `drop-on-fail`).
    Fixed: a failed send's uses are put back (a later use's reservation
    wins) and the next flush is armed; a kept use whose reservation has
    passed is not sent again (`TestShareUsesKeepsUsesAFailedSendDid`,
    which fails without it).
42. **An open on a parked agent link was refused** (model gap, agent code,
    fixed). The relay server's `relaytest`
    `TestAgentLinkSurvivesReconnect` went red on the Linux runner 2026-10-28
    and 10-29 (4 runs): (a) an open the relay placed on the QUIC link after
    the agent's primary ended was refused, application code 40, "dial tcp:
    operation was canceled": the agent's link sessions dialled their target
    in the ended primary's tunnel context (`Config.Drain`); (b) the agent's
    next primary never registered ("agent is not connected after 500ms"):
    `runWithReconnect` shadowed its client, so the next cycle's TCP tunnel
    ran on the closed connection. `Handoff.tla` reached neither as a
    violation: it took every placed link open as answered, and leaves the
    agent's reconnect to the environment. Both fixed in relay client by
    v0.19.12 (`newLinkSessions` dials in `park.ctx`:
    `TestLinkSessionsDialPastThePrimary`; `TestAgentTCPTunnelFollowsReconnect`);
    0 of 242 the relay server runner runs red on it since. The model now states
    (a): `OnLinkOr`'s answer, `LinkOpensAnswered`, mutant
    `park-primary-ctx`, witness `WitnessParkedOpen`; (b) is the environment
    assumption "an agent whose primary ended registers its next one".
43. **A fast reconnect lost its link's resume** (model gap, agent code,
    fixed). relay client's `lazyLink.end` ran in
    `context.AfterFunc`'s goroutine, so `runTCPTunnel` could return and the
    agent's next primary read `linkPark.parked()` for its resume header
    before the end parked the link: the next primary asked for no resume,
    the relay closed the old primary's connections, the parked link
    drained at its TTL and its sessions were cut. `Handoff.tla` took
    `AgentEnd` (end seen) and the park as one step, so it could not reach
    this; found by the action map, never by a trace. The model now
    splits them (`AgentEnd` takes the link off the primary into `pend`,
    `Park` parks it, `Register` waits for `pend` empty), states
    `ParkOffered`, mutant `end-async`, witness `WitnessEndUnparked`.
    Fixed: `runTCPTunnel` returns only after the end ran
    (`TestTCPTunnelReturnsAfterTheLinkIsParked`).
44. **A primary that ended before reading its header drained the resumed
    link** (agent code, fixed). `runTCPTunnel`'s header
    goroutine could take the park after its primary ended (and after the
    next primary had asked to resume it): `lazyLink.adopt` refused it for
    the ended context and drained it, so the next primary found no link to
    adopt. `Handoff.tla` forbids it (`AgentEnd` clears `hdr`: an ended
    primary adopts nothing, the park keeps the link); a trace of it is
    rejected (`spec/testdata/reject-hagent-adopt-after-end.ndjson`).
    Fixed: the goroutine leaves the park alone once the primary's end
    began, `runTCPTunnel` waits for one that already took it, and
    `adopt` puts the link back in the park when its primary ended
    (`TestTCPTunnelLeavesTheParkToTheNextPrimary`).
45. **A request at the replica an agent was moving to failed in the moment
    between its claim and its registration** (code, fixed; medium; TLC,
    `no-arrival-wait`, 2026-11-05, from a rolling
    deploy: 1 failed visit). The new session on B claims the agent's record
    (`claimAgentRecord`) before it registers in B's `Agents`
    (`dispatcher_subscribe.go`). A visit at B in between found no route
    (`RouteHere`), then a record naming B itself, which `GetIP` returns as
    the loopback address: `dispatcherURL` forwarded the request to
    `<loopback>:<peer link port>`, B's own replica link, and failed (the
    replica's certificate names its pod address, not the loopback one:
    "no route; try again"); a peer's forward arriving at B in the same
    moment was refused by `ingress.peer` (503). The VM log read as a drain
    ordering gap (the draining replica's link stopped early); it is not:
    A routes until the record names B (`WaitAgentsMoved` before `Leave`).
    `Move.tla` modelled B as `ServeB` alone; it now has B's claim and
    registration apart (`RegisterB`), B's own ingress (`PickB`) and a
    request's arrival at B (`ArriveB`), `OwnerServes`, mutant
    `no-arrival-wait`, witness `WitnessArriving`. Fixed: `RouteArriving`
    (the TCP path's `streamFor` already waited for an arriving stream):
    when the record names this replica, the request waits up to
    `agentStreamWait` for the session's registration, woken by it, then
    is served, or answered as an offline agent (503 `Retry-After`); it is
    never forwarded to this replica itself. Guards
    `TestDispatchWaitsForAnArrivingAgent`,
    `TestPeerForwardWaitsForAnArrivingAgent`.
    The agent-to-agent paths had the same gap on the gRPC stream (its
    claim in `ConnectAgentTunnel` before `Upstreams.Store`): a call
    (`routeAgentToAgent`) dialled this replica itself over the replica
    link, a peer's `RelayTunnel` was refused NotFound (
     2026-11-06). Same abstraction in `Move.tla` (a request at B while the
    record names B's session not yet registered: `ArriveB`, `RegisterB`
    on `Upstreams`), so no model change: `upstreamArriving` waits as
    `RouteArriving` does; a stale record of this replica is NotFound,
    never a dial to itself. Guards `TestA2ACallWaitsForAnArrivingTarget`,
    `TestA2ACallToAStaleRecordOfThisReplicaIsNotDialled`,
    `TestRelayTunnelWaitsForAnArrivingAgent`.
46. **A peer's forward that reached the replica an agent had just moved
    off was refused** (model gap, code, fixed; medium; TLC,
    `peer-refuses-moved`, 2026-11-06, from the relay server's
    rolling-drain e2e: 1 site visit answered offline in 4,960). A visitor's
    replica read the record naming A and forwarded the request; A stopped
    routing the moment the record named B (`stopRouting`), and
    `ingress.peer` answered the forward 503 `Retry-After` although the
    agent was connected to B. `Move.tla` let `ArriveA` refuse it ("the
    visitor sends it again"): `NoLoss` held, a visitor still saw a 503.
    Now `ArriveA` sends it on to B (`toB`, then `ArriveB`) while the record
    names B's session, `MovedForwards` (`refA = {}`), mutant
    `peer-refuses-moved` (8 states deep). Fixed: `ingress.peer`, refused,
    reads the record once: this replica: `RouteArriving` (finding 45);
    another replica: the request goes on there, once (`peerHopHeader`
    marks it; that replica serves it or refuses it, never forwards it
    again); none: 503 as before. No agent ran it on A, so it runs at most
    once (`RunOnce`). Guard
    `TestPeerForwardAfterMoveGoesOnToTheAgentsReplica`. The relay server's site
    path had the same gap twice: its `siteRecheck` on A answered the
    offline page, and its visitor's replica read the record twice (naming
    A, then B before B's session registered) and answered offline
    (`TestSiteHostReadsTheRecordOnce`,
    `TestSiteRecheckPassesAMovedAgentsVisitOn` there).
47. **A read's prune and a session's end removed a live record's index
    entry** (code, fixed; low, 2026-11-14.
    The index sets
    beside the records (`inventory:nf1:<rid>`, the `<svc>@<group>` set,
    the active set) were pruned at read by a GET of the member's record
    and a later SREM: a claim landing between them left a live record
    whose agent no index named (its nf1 address answered "not served"
    until its next renewal). `DeleteSession` was a GET and later SREMs and
    a DEL (finding 38's delete half), and
    `PutSession` a SET and later SADDs. Model: `Directory.tla` `idx`,
    `Prune`, `IndexComplete` (mutant `prune-get-srem`, 6 states deep;
    `delete-get-del` breaks `DeleteOwn`, 5 states). Fixed: `directory.Cache`
    has `SetAdd` (the record and its set entries in one step) and `DelIf`
    (check and delete in one step; the relay server's Redis: WATCH, then
    MULTI/EXEC); `PutSession`, `DeleteSession`, `DeleteIPs` and every
    prune use them. Guards `TestIndexStepsAreAtomic` (deterministic
    interleavings), `directorytest.RunIndexRaces` (`TestIndexRacesMemory`;
    the relay server runs it on Redis), `TestDirectoryModelWalks` (`idx`).
    Finding 38's renew half: closed (finding 38).
48. **`ListAgentRecords` removed a live agent from the active set**
    (code, fixed; low). Its prune of a member
    whose record names no pod was a GET, then a plain SREM, the one prune
    finding 47 left: a claim landing between them left a live record its
    agent unlisted until the next renewal. Fixed: the same `DelIf` as
    every prune, matching no record or one without a pod (`ipInventory.prune`
    with a match). Model: `Prune` (`IndexComplete`, mutant
    `prune-get-srem`). Guards `TestIndexStepsAreAtomic` "podless prune",
    `RunIndexRaces` "podless prune races a claim" (both failed before).
49. **An agent's record expired during a rebalancing move: every peer's
    new session 503** (model gap, code, fixed; medium;
    2026-11-19, nfltr's replica-link fault rig, case
    `redis`: Redis restarted empty, the replicas re-announced, and 20 s
    (one record TTL) after the re-announce every new session through a
    peer replica got 503). Two gaps. `Ask` stopped the old session's
    renewals until `GiveUp` ("the new session takes the record"), so a
    move longer than the record's remaining TTL let it expire while A
    still routed the agent: an agent that dials one replica's address
    lands every try of its move back on A, refused, for its 8 s
    (`stayFor`'s case), and B's session never comes. And the renewal
    throttle (inbound frames renew at most every half TTL) also gated the
    renewal ticker of the same period: the re-announce's write, off the
    ticker's phase, made the next tick skip, so the record went unrenewed
    for up to its whole TTL (the rig: re-announced at 16:20:19.9, the tick
    at 29.3 skipped, the move asked at 38.9, expired at 39.9). `Move.tla`
    had no TTL. Model: `rec` "lost"/"expired", `Lose`, `RenewA`, `Expire`,
    `RecordLives` (mutants `move-stops-renewal` and
    `reannounce-no-refresh`). Fixed: a move asked keeps renewing until
    a renewal finds B's record superseded (then renewals stop, nothing
    ends: finding 7's case), and the ticker's and the re-announce's
    renewals are not throttled. Guards
    `TestRebalanceMoveKeepsRenewingTheRecord`,
    `TestTickRenewalNotThrottledByReannounce`.


50. **A session's end on the gRPC streams was acknowledged on receipt**
    (code, fixed; medium, 2026-11-21.
    The relay sent `EndAckFrame` when its queue took the agent's half
    close, the agent likewise, and the relay SDK's accepted conn's Close
    on a gRPC stream returned at once: a session could report a clean end
    whose tail the far app never read. Now both sides announce
    `dataplane.EndDoneHeader` and report a half close delivered
    (`EndDoneFrame`) once their onward app took it: the relay once Join
    passed the agent's end on (`inProcConn.AckEnd`: its client's
    `CloseWriteSync` returned) or the visitor's `CloseWrite` did; the
    agent once its target's `CloseWrite` did. The relay's in-process conn
    is a receipt syncer (`CloseWriteSyncReceived`: the Join's hold ends at
    the ack, its return at the report, 30 s idle bound counted by the
    session's window updates); the agent's accepted conn's Close waits for
    the report (`reportDelivered`). The ack stays a receipt: holds and the
    clean end wait for it, never for the report (`hold-on-done`: crossing
    half closes would wait for each other). Model: `ed`, `TakeEnd`,
    `SendDone`, `DoneTruth`, `DoneComes`, `WitnessDone`; mutants
    `done-on-receipt` and `hold-on-done`; trace events `TakeEnd`,
    `SendDone`, `Recv` of `done`. Guards: relay-core
    `TestTCPTunnelEndDoneAfterOnward`, `TestInProcCloseWriteSyncWaitsForEndDone`;
    relay `TestQueueConnCloseOnGRPCWaitsForEndDone`,
    `TestQueueConnCloseOnGRPCStreamEndBeforeEndDone`,
    `TestTCPTunnelSendsEndDoneOnceTargetTookTheEnd`. Closed
    (finding 5 of that document): a TCP visitor's end is
    reported delivered only once the visitor's kernel acknowledged the
    FIN, on the gRPC streams (`handleLocalConn`: `EndDoneFrame`) and the
    agent link (Join through `finAckedConn.CloseWriteSync`: the ENDACK).
    The signal is the kernel's cumulative ACK covering the FIN: Linux
    `TCP_INFO` `tcpi_bytes_acked` reaching the bytes written + 1 (the
    FIN's sequence number; an RST never advances it, while
    `tcpi_unacked == 0` also holds after an RST purged the queue), its
    advance the idle bound's progress (`endDoneIdle`, 30 s); macOS
    `TCP_CONNECTION_INFO` state `FIN_WAIT_2` or `TIME_WAIT` (an RST goes
    to `CLOSED`), `tcpi_snd_sbbytes` the progress, while `CLOSED` from
    `LAST_ACK` is an ACK or an RST alike; there, on every other OS and on
    a conn that is not TCP, the end is not known delivered
    (`errEndUnknown`): no report, the session aborted toward the agent
    (its Close returns `link.ErrReset` at once) and the visitor reset,
    never a report of delivery. No event tells an ACK: `waitFinAcked`
    polls with backoff (1 ms doubling to 50 ms), bounded by the idle
    bound. `golang.org/x/sys/unix` (`GetsockoptTCPInfo`,
    `GetsockoptTCPConnectionInfo`), already in the module graph. Model:
    `PassEnd`, `VisitorKernel`, `VisitorAbort`, `DoneTruth`'s visitor
    clause, `WitnessVisitorAbort`; mutants `report-on-write`,
    `silent-unknown`; trace events `PassEnd`, `VisitorKernel`. Guards:
    `TestWaitFinAcked`, `TestTCPTunnelVisitorEndDoneOnceKernelAcked`.
51. **A session's end sent twice, or before the ack** (code, fixed; low;
     2026-11-21). `make spec-traces` rejected about one
    `TestTCPTunnelHalfClose` stream trace in five (`make
    spec-traces-repeat`: 21 of 111 on a 48-CPU machine; one of three full
    runs). Three gaps, each a step the model never takes:
    - An inProcConn closed by its app after both half closes, its own not
      yet acked, removed its session at once: `Finish` before the
      agent's ack (`Held`). Now it is forgotten once the ack came or the
      stream ended, as a visitor's session waits for it
      (`handleLocalConn`). Mutant `close-before-ack`, trace
      `reject-inproc-finish-before-ack`; guard
      `TestInProcCloseAfterBothHalvesHoldsSessionForAck`.
    - An auxiliary stream was published (`bindAux`) before its trace
      began (`traceUp`): a session that picked it meanwhile had its
      `Open` unrecorded (the recorder's gap, not the relay's). Now the
      trace begins before the stream is published.
    - `handleLocalConn` aborted a session whose visitor's end was not
      known delivered (`VisitorAbort`) or whose write failed, and reset
      the visitor; the pump's read of that conn then failed and sent a
      second abort (also after a stall reset, `resetSession`). Now
      `tcpAgentStream.abort` sends a session's abort once
      (`tcpSession.abortSent`), and a session the agent or the stream
      ended is never aborted after. Invariant `OneEnd`, mutant
      `double-abort`, trace `reject-double-abort`; guard
      `TestTCPTunnelVisitorAbortSendsOneAbort`.

52. **A rebalancing move asked a session once: a scale-up behind a load
    balancer stalled** (model gap, code, fixed; medium;
    2026-11-22.
    After a relay
    VM was deleted and made again at its address, the provider's load balancer
    (TCP, least_connections) handed about 97 % of new connections to the
    old replica for about 5 minutes (1,402 agents:
    14,395 refused tries landed on relay-a, 354 moves gave up, 44 moved;
    a fresh relay at a new address: 701 moved, none gave up). Every
    session asked in that window had its 40 tries refused by A, which
    gave up, and was never asked again (`rebalanceAsked` once per
    session; `stayFor` 1 h on its later sessions), so once the window
    passed fewer sessions were left to move. `Move.tla` let a rebalance's
    `GiveUp` end the move for good, and its agent ignored a second
    `MOVE_RECONNECT`. Now a session whose move gave up is asked again
    when its stay ends, the stay doubling from 30 s to 1 h per agent
    (`stayDuration`), and the agent dials again on a second ask (relay
    `client/agent` `move.reconnect`). Mutants `live:ask-once`,
    `live:agent-ignores-reask`, `live:move-dials-old-connection` (every
    try reuses the agent's connection to A); guards
    `TestRebalanceAsksAgainAfterTheStay` and the relay server's
    `TestReplicasRebalanceAfterAWindowOnTheOldReplica` (a least-connections
    proxy that hands every connection to replica 0 for a while; it also
    fails if a move's tries reused the agent's connection to A).
53. **A relayed session's clean end reached the client as a reset**
    (code, fixed; high: a release blocker). Finding 15(b) took every
    agent whole close before its half close for an abort, but the agent's
    `sessionConn` (the session under an nf1 or E2EE TLS end) had no
    CloseWrite: every session it served ended with a whole close alone, so
    the relay reset every such client after delivering its queued tail.
    The client's link reset overtook that tail (the reply's TLS
    close_notify) whenever the client had not read it yet, and the pipe
    exited 6 with its reply short: under load 34 of 132 runs of the
    relay server's `TestNF1CopiedKeyRevocation` (a probe counted the
    abort branch in all 4,822 served sessions, the 37 failed ones among
    them; no session ended with a half close). Fix (relay first): only a
    whole close with `TCPData.abort` is an abort; an unflagged one is a
    clean end (`tcpSession.wholeEnd`): the reader gets the queued tail,
    then EOF, and a client's connection gets a FIN after it
    (`handleLocalConn`, as for the agent's half close, with no end report:
    the agent forgot the session). The agent flags its refused opens and
    `sessionConn.Reset` as aborts, and `sessionConn.CloseWrite` passes a
    target's half close on as one, so its peer's later bytes still reach
    the target. Model: the agent's whole close is typed (`WholeTs`,
    `AbortT`, `ed.ab`), `CleanEnd`, `AbortTyped` on the frame's type,
    mutant `unflagged-close-resets`, witness `WitnessCleanEnd`. Guards:
    `TestTCPTunnelAgentWholeCloseIsCleanEnd` (synctest),
    `TestTCPTunnelAgentWholeCloseEndsClientCleanly`,
    `TestTCPTunnelAgentAbortFlagResets`; the agent's
    `TestSessionConnTargetHalfCloseKeepsPeerBytes`,
    `TestSessionConnResetIsAbort`.


## Agent-to-agent calls (relay spec/CallCredit.tla)

An agent-to-agent call's credit is end to end between the two rpcclient
agents (relay `spec/README.md` "CallCredit.tla"); the
relay is the model's `RelayIn`, `RelayOut` and `RelayGrant`: per-call
pipes that keep a call's frames in order, and the caller's window updates
(`rpcclient.WindowMessageType`) forwarded also after the call's request
EOM, since they grant the responses' credit (mutant `CC:drop-after-eom`:
the relay before, which ended a call's request direction at its EOM).
They go from the caller's receive loop into a per-call channel of
`a2aWindowCap` (4: `GrantBound`) without waiting; one past it refuses
the call. Tests: `TestInternalAgentRouting_StreamsPastTheWindows` (local
and cross-replica; both stop at 256 responses without the change),
`TestInternalAgentRouting_SaturatedTransactionDoesNotBlockHealthyTransaction`.

A property of any windowed stream, as of gRPC's: a call whose two sides
both send past the other's window without reading (a handler sending
more than 256 responses before reading the requests, a caller sending
more than 16 requests before reading the responses) waits until its
deadline; before, the receive loop cut it after `handoff.Stall`.

The model takes the relay's pipes as lossless while the agent reads. An
in-process agent's stream (`InternalAgentLoopback`, 256 frames) refused a
frame when full: a caller's whole response window queued toward its
starved receive loop, the call's EOM and the error meant to replace it were
both refused, and the caller read every response, then waited for an end
that never came (`make test-race`:
`TestInternalAgentRouting_StreamsPastTheWindows/local`).
Its dispatcher side now waits for room as a gRPC stream's Send does,
refusing only an agent that takes nothing for `handoff.Stall`
(`TestInternalAgentRouting_StarvedCallerGetsTheEnd`,
`TestInternalAgentLoopback_DispatcherSendWaitsForRoom`). Open: a
`CallCredit.tla` mutant for a pipe that drops when full (relay `spec/`).

### Code map (drift check)

| what the spec models | file |
|---|---|
| `RelayGrant`: `handoffA2AWindow`; `RelayIn`/`RelayOut` of a local call | `core/session/dispatcher_agent_routing.go` |
| `RelayOut` to an in-process agent: lossless while it takes | `core/session/internal_agent_loopback.go` |
| `RelayOut` and `RelayGrant` of a call to another replica | `core/session/dispatcher_agent_routing_remote.go` |
| `RelayTunnel`: an agent-to-agent call's frames forwarded until its stream ends | `core/session/dispatcher_grpc.go` |

## AnonGuess.tla: guesses per code and codes burnt by outsiders

`AnonShare.tla` counts guesses per claim. This spec counts them per code
over the code's whole life, across the times a user types it, and counts
the codes outsiders burn by claiming live channels.

- A hostile relay answers every claim.
- An outsider is worst case: it always names a live channel.
- Time is whole hours, with a bucket per source and per prefix.

Invariants:

- `RelayGuesses`: at most `1 + RecvLimit` relay guesses per code.
- `OutsiderGuesses`: at most one outsider guess per code with an honest
  relay.
- `BurnRate`: at most `PerPrefix` outsider burns per prefix per hour.
- `PoolSparse`: `live * Density <= pool`.
- `SenderOnce`: the sender runs one PAKE per code.

Configurations:

- `AnonGuess.cfg` is the proposal (Mode `fix`). Every invariant holds,
  and every action is covered.
- `AnonGuessToday.cfg` is the code today. It violates `RelayGuesses`
  (the user types the code again: 1 → 2 → 3 guesses) and `BurnRate` (two
  /64s of one /48).

Mutants and the invariant that catches each:

- `no-memo`: `RelayGuesses`
- `sender-rearm`: `SenderOnce` and `RelayGuesses`
- `no-prefix`: `BurnRate`
- `half-full`: `PoolSparse`
- `no-grow`: `PoolSparse`
- `second-claim`: `OutsiderGuesses`

Witnesses (each must be violated): `WitnessRelayMax`, `WitnessBurnMax`,
`WitnessOutsiderGuess`, `WitnessPoolGrows`.

The spec models a proposal that no code implements yet. It joins
`actions_check` and gets a code map once the code lands.

## Knock.tla: receive later without stored bytes

`Knock.tla` asks whether the relay's knock store (`core/knock`) ever
keeps file bytes, names or a receiver's contact where it should not,
keeps a pending request past its TTL, wakes a receiver other than the
one that knocked, or takes a knock at a revoked share. A sender parks a
share: its nf1 rid and an anonymous push token, proved by the address's
registration proof (`agentservices.CheckRegistration`, the proof an
anonymous agent already declares), and may go offline. A receiver whose
open finds no sender knocks with a fresh 16-byte contact: the relay keeps
the rid, the contact and an expiry, and pushes the token (the push
carries only the token). The sender, online again, lists the pending
contacts and answers each: the relay wakes only the receiver waiting on
that contact and takes the request out of the pending list; the
transfer then runs on the normal nf1 path, end to end encrypted
(`NF1Anon.tla`, `NF1Claim.tla`). A duplicate knock of a contact keeps the
one request; a share holds at most `Cap`; revoke forgets the share and
its requests.

| action | Go |
|---|---|
| `Park` | `core/knock` `Store.Park` |
| `Knock` | `Store.Knock` (and its push, `Pusher.Push`) |
| `Answer` | `Store.Pending`, `Store.Answer`, `Store.Wait` |
| `Revoke` | `Store.Revoke` |
| `Tick` | `Store.live` (a request at its expiry is gone at every lookup) |
| `Connect`, `Disconnect`, `Leave` | the environment (the sender's process; a receiver closing): no Go |

Invariants (`Knock.cfg`: three receivers, a cap of two, time 0..3, a
request living 2 ticks; `make spec`, 11,183 distinct states, about 1 s):
`NoBytes` (a request and a push hold no file bytes, names or contact
beyond the request's own), `WithinTTL`, `OneKnock` (one request per
contact), `Capped`, `OnlyKnocker` (an answer wakes only the knocker, only
while its request lives), `RevokedClosed`. Mutants (`make
spec-mutants`), each caught: `no-expiry`, `ttl-long` (`WithinTTL`);
`store-name`, `push-contact` (`NoBytes`); `dup-adds` (`OneKnock`);
`no-cap` (`Capped`); `answer-any`, `answer-late` (`OnlyKnocker`);
`revoke-keeps`, `knock-revoked` (`RevokedClosed`). Witnesses, each
violated: `WitnessAnswered`, `WitnessDropped` (an answer to a receiver
that left goes nowhere), `WitnessExpired`, `WitnessDup`, `WitnessBusy`,
`WitnessRefused`, `WitnessPushed`. Go: `core/knock`
`TestAnswerWakesOnlyTheKnocker`, `TestAnswerBeforeWait`,
`TestRequestExpires`, `TestDuplicateKnockKeepsOne`, `TestKnockCap`,
`TestRevoke`, `TestOwnerNeedsProof`, `TestUnparkedRefused`, `TestHTTP`;
`relaycoretest` `TestKnockOnTheRelay`; Go mutants
(`core/knock/testdata/knock-mutants.txt`) `knock-no-expiry`,
`knock-dup-adds`, `knock-no-cap`, `knock-answer-twice`,
`knock-revoke-keeps`, `knock-no-proof`.

### Environment assumptions

| assumption | source |
|---|---|
| a registration proof is made only by the address key's holder | `agentservices.CheckRegistration` (Ed25519, RFC 8032; relay spec/proverif `cap_address.pv` query 25) |
| a contact is unguessable: 16 bytes from the OS CSPRNG, sent only over the relay's TLS | `knock.Client.Knock` (`crypto/rand`) |
| the store is one relay process's memory: a restart forgets it (the sender parks again at its next start; a receiver knocks again) | `core/knock` package doc |
| a push may be lost or late; a request stays until its TTL for the sender's next listing | `Store.Knock` (a failed push is ignored) |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `Park`, `Knock`, `Answer`, `Revoke`, `Tick` | `core/knock/knock.go`, `core/knock/serve.go` |

## ReplacedDrain.tla: a replaced agent's sessions run for its drain

`ReplacedDrain.tla` asks how long the sessions open on an agent's
connection run on once another process took the agent over (a rolling
update's new pod) at another replica of the relay. `nfltr up --drain 2m`
promises 2 minutes from the stop, but the replica ended the replaced
connection 30 s after the takeover whatever the drain was. (At the same
replica the relay sets no bound: the agent closes the connection itself.) Now the agent
states its drain on its `ConnectTCP` stream (`x-nfltr-tcp-drain-for`), and
the relay keeps the replaced connection for the 30 s in which its agent
may be told to stop plus that drain, 10 minutes of it at most, and answers
with the sum. The agent, told to stop, says so when that is less than its
drain (it says "if", since it cannot know the replica); an old relay answers nothing and is taken to keep the 30 s, and an
agent that states nothing gets them. It is a model of its own since
`Handoff.tla`, `Takeover.tla` and `AgentReplace.tla` have no clock: there
the end of a replaced connection is a step that may come at any time.

A connection kept for a drain costs the relay no more than a live one of
the same agent, or than one replaced at the same replica, and ends with its
last session.

| action | Go |
|---|---|
| `Stop` | relay client `client/agent` `waitIdleDraining`, `sayShortDrain` |
| `SessionEnds` | the session's own end: `sendLoop`'s check (`carries`), the agent's `waitIdle` |
| `RelayCuts` | `sendLoop` at `tcpAgentStream.keep` (`keepReplaced`) |
| `AgentCuts` | `waitIdleDraining`'s end: `moveTCPBound` without a stop, else the drain from the stop |
| `Tick` | the clock: no Go |

Invariants (`ReplacedDrain.cfg`: a wait of 2, a bound of 3, drains of 0 to
5, each side old or new; `make spec`, 584 distinct states, about 1 s):
`KeepsWord` (the relay cuts no session before its agent's drain is over
unless the agent said that it may), `WithinCapKept` (a drain within the
bound is kept, whenever the stop came), `Bounded` (no stated drain holds
the relay past the wait and the bound), `OldPair` (with one side old, the
30 s as before). Mutants (`make spec-mutants`), each caught: `fixed-wait`
(the relay before, `KeepsWord`), `trust-word` (`Bounded`), `short-unsaid`
(`KeepsWord`). Witnesses, each violated: `WitnessLongDrain`,
`WitnessPastCap`, `WitnessOldRelay`. Go: `core/session`
`TestReplacedSessionsRunForTheStatedDrain`; relay client
`TestStopSaysWhenTheRelayCutsSooner`, `TestStopDrainsAsLongAsItSays`; Go
mutants `replaced-fixed-wait`, `replaced-drain-trusted`,
`replaced-drain-unanswered` (`core/session/testdata/session-mutants.txt`),
`drain-unstated`, `short-drain-unsaid`, `short-drain-from-the-stop`,
`old-relay-trusted` (`client/agent/testdata/cut_mutants.txt`).

### Environment assumptions

| assumption | source |
|---|---|
| a replaced agent is told to stop within 30 s of the takeover, or ends the connection itself then | `client/agent` `moveTCPBound` |
| both clocks run at one rate; the relay's starts at the renewal that finds the newer record, after the takeover, so it only keeps longer | `sendLoop` |
| an old side ignores metadata it does not know | gRPC metadata; no reader of `x-nfltr-tcp-drain-for` before |

### Code map (check-spec-drift)

| models | file |
|---|---|
| `RelayCuts`, `SessionEnds`, `Keeps` | `core/session/dispatcher_tcp_streams.go` |

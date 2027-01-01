-------------------------- MODULE TracePunchRound --------------------------
(* Trace validation of PunchRound.tla (spec/README.md "PunchRound
   traces"): the steps the client took in one real punch round (-tags
   relaytrace, client/agent trace_round_on.go) must be a behaviour of
   PunchRound: Up (the session is up: before the round's Start, or after
   it when the round took the pair's early exchange), each attempt's
   Start (its number, and whether its exchange was the early one), the
   early exchange's failure (EarlyFails) and the one made again (Again),
   Sync (the exchange's
   measured rtt), Dial (the wait after the sync and the time since it),
   and its end: Win, NoAnswer, GiveUp (at a retry's offer), Refused, or Withheld (any end before a
   dial: no offer, the offer's refusal, no candidates). The relay's
   delays, the clock, the network's losses and the agent's vanishing are
   not logged: TLC takes Tick, Lose and Vanish only when the next logged
   step needs one. Each Dial must also have waited at least half its rtt
   and dialled no sooner than that wait (microseconds, rounded down).
   Accepted when TLC reaches the trace's end: TraceNotDone is then
   violated (scripts/spec.sh ptraces). *)
EXTENDS Json, PunchRound, TLC, Sequences

CONSTANTS TraceFile

Log == ndJsonDeserialize(TraceFile)

VARIABLE l
E == Log[l]

Step ==
    CASE E.ev = "Up" -> SessionUp
      [] E.ev = "Start" -> Start /\ att' = E.att /\ early' = E.early
      [] E.ev = "EarlyFails" -> EarlyFails
      [] E.ev = "Again" -> Again
      [] E.ev = "Sync" -> Sync
      [] E.ev = "Dial" -> /\ Dial
                          /\ 2 * E.wait_us + 2 >= E.rtt_us
                          /\ E.since_us >= E.wait_us
      [] E.ev = "Win" -> Win
      [] E.ev = "NoAnswer" -> NoAnswer
      [] E.ev = "GiveUp" -> GiveUp
      [] E.ev = "Refused" -> Refused
      [] E.ev = "Withheld" -> Withheld
      [] OTHER -> Print(<<"unknown event", E>>, FALSE)

TraceInit == Init /\ l = 1
TraceNext ==
    /\ l <= Len(Log)
    /\ \/ Step /\ l' = l + 1
       \/ /\ ~ENABLED Step
          /\ Tick \/ Lose \/ Vanish
          /\ UNCHANGED l

\* Violated once every line was taken: the trace is a behaviour.
TraceNotDone == l <= Len(Log)
=============================================================================

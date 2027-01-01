------------------------- MODULE TraceConfirmedEnd -------------------------
(* Trace validation of ConfirmedEnd.tla (spec/README.md "ConfirmedEnd.tla",
   Trace check): what a test saw of the client's upload of one
   organisation session through a relay stand-in (client/nfnet
   trace_confirmedend_test.go, RELAYTRACE) must be a behaviour of
   ConfirmedEnd with one relayed stream that cannot re-attach (MaxEpoch 1),
   the client the sender S, the stand-in agent's program the reader R.
   The honest run also records the agent's direction of its session, in a
   file of its own with the parts exchanged: S the stand-in agent's
   program (its hello, its half close as Close, and as Closed what its
   Close at the session's end told it), R the client's.

   A model byte is one Write call of the client's program: N is the
   trace's count of Write lines. R's program has read byte i once its
   Reads returned every byte of the i-th Write (Read's n is its total so
   far); a Write read in part is not read.

   Mapped: Write (Write), Close (the program's Close call: SendEnd only
   after it), Closed (what Close told the program: sres), Read (AppRead,
   as many as the Writes it completes), EOF (AppEOF), Err (AppErr), and
   the relay stand-in's Drop (Drop of one sealed record toward R, or
   nothing: the stand-in drops ciphertext bytes, the model whole records),
   Forge (Forge toward S: bytes of its own inside the stream), AckEnd
   (Forge toward S of the END's acknowledgement: the hop's ENDACK is the
   relay's own record, under no key of the ends; the code does not read
   it at all, the model refuses it and the stream fails at S: no clean
   Close either way) and Cut (Cut at S or R; nothing where the stream had
   failed there). The EOF line is written after the Read that returned the
   end, and R's acknowledgement goes out inside that Read: a Closed line
   may come first, and TLC then takes AppEOF early when an EOF line
   follows.

   Not logged, so TLC adds them: the path layer's frames (SendData,
   SendEnd, RTake, Ack, STake), a record refused (TakeBad) and the bounds
   (GiveUp). Not mapped at all: the agent's own direction in the runs
   with a lying relay (its hello and half close ride the same TLS), the
   handshake and the open (the model starts at a session admitted), byte
   counts inside a Write, the stand-in's honest carrying, its end of the hop
   after the session, a second stream (Open, RAttach: the traced sessions
   never move), a direct path, Swap, Replay, Stall, and the clock: the
   bounds fire freely once something went wrong, so SessionEnds is the
   model's, not the trace's.

   Accepted when TLC reaches the trace's end with Prefix, NoLoss,
   Confirmed, CutIsError and BothErr holding in every state on the way:
   TraceNotDone is then violated (scripts/spec.sh cetraces). *)
EXTENDS Json, ConfirmedEnd, TLC, FiniteSets

CONSTANTS TraceFile

Log == ndJsonDeserialize(TraceFile)
Lines(ev) == {i \in 1..Len(Log) : Log[i].ev = ev}
TraceN == Cardinality(Lines("Write"))
TraceAttacks == Cardinality(Lines("Drop") \cup Lines("Forge") \cup Lines("AckEnd") \cup Lines("Cut"))
\* The Writes whose every byte R's program has read after n bytes.
Chunks(n) == Cardinality({i \in Lines("Write") : Log[i].n <= n})

VARIABLES l, closing
tv == <<l, closing>>
E == Log[l]

Step ==
    CASE E.ev = "Write" -> Write /\ UNCHANGED closing
      [] E.ev = "Close" -> ~closing /\ hi = N /\ closing' = TRUE /\ UNCHANGED vars
      [] E.ev = "Closed" -> sres = E.res /\ UNCHANGED vars /\ UNCHANGED closing
      [] E.ev = "Read" -> got = Chunks(E.n) /\ UNCHANGED vars /\ UNCHANGED closing
      [] E.ev = "EOF" ->
            /\ AppEOF \/ (rres = "eof" /\ UNCHANGED vars)
            /\ UNCHANGED closing
      [] E.ev = "Err" -> AppErr /\ UNCHANGED closing
      [] E.ev = "Drop" -> (Drop(1, "R") \/ UNCHANGED vars) /\ UNCHANGED closing
      [] E.ev = "Forge" -> Forge(1, "S") /\ UNCHANGED closing
      [] E.ev = "AckEnd" -> Forge(1, "S") /\ Head(fl'[1]["S"]).t = "ack" /\ UNCHANGED closing
      [] E.ev = "Cut" ->
            /\ Cut(1, E.x) \/ (fail[1][E.x] /\ UNCHANGED vars)
            /\ UNCHANGED closing
      [] OTHER -> Print(<<"unknown event", E>>, FALSE)

\* The steps no line records. R's program reads only what a Read line
\* says, and the end only at its EOF line, or before a Closed line that an
\* EOF line follows.
Silent ==
    \/ SendData
    \/ closing /\ SendEnd
    \/ STake \/ Ack \/ RTake(1)
    \/ \E x \in Ends : TakeBad(x, 1) \/ GiveUp(x)
    \/ E.ev = "Read" /\ got < Chunks(E.n) /\ AppRead
    \/ E.ev = "Closed" /\ (\E j \in Lines("EOF") : j > l) /\ AppEOF

TraceInit == Init /\ l = 1 /\ closing = FALSE
TraceNext ==
    /\ l <= Len(Log)
    /\ \/ Step /\ l' = l + 1
       \/ Silent /\ UNCHANGED tv

\* Violated once every line was taken: the trace is a behaviour.
TraceNotDone == l <= Len(Log)
=============================================================================

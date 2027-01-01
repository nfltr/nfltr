--------------------------- MODULE TraceCodeJoinLog ---------------------------
(* A recorded CodeJoin trace (core/anonshare codejoin_trace_on.go), read   *)
(* once: one relay process's opens and joins that name a placement. Its    *)
(* channels, digits and opens size the model's constants.                  *)
EXTENDS Json, Sequences, Naturals, FiniteSets

CONSTANT TraceFile

Log == ndJsonDeserialize(TraceFile)

Opens == {i \in 1..Len(Log) : Log[i].ev = "Open"}

TraceDigits == {Log[i].d : i \in 1..Len(Log)}
TraceChannels == {Log[i].c : i \in 1..Len(Log)}
TraceShares == Cardinality(Opens)
=============================================================================

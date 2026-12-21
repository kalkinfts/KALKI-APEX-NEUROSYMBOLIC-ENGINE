---------------- MODULE SettlementBuffer ----------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Jobs,
    Amount,
    InitialCapacity

ASSUME
    Jobs # {} /\
    Amount \in [Jobs -> Nat] /\
    \A j \in Jobs : Amount[j] > 0 /\
    InitialCapacity \in Nat

Buffer(x) == (6 * x + 4) \div 5

VARIABLES
    free,
    active,
    activeLoad,
    reservedBuffer,
    settledTotal

vars == <<free, active, activeLoad, reservedBuffer, settledTotal>>

Init ==
    /\ free = InitialCapacity
    /\ active = {}
    /\ activeLoad = 0
    /\ reservedBuffer = 0
    /\ settledTotal = 0

Submit(j) ==
    /\ j \in (Jobs \ active)
    /\ free >= Buffer(Amount[j])
    /\ free' = free - Buffer(Amount[j])
    /\ active' = active \cup {j}
    /\ activeLoad' = activeLoad + Amount[j]
    /\ reservedBuffer' = reservedBuffer + Buffer(Amount[j])
    /\ UNCHANGED settledTotal

Settle(j) ==
    /\ j \in active
    /\ free' = free + Buffer(Amount[j]) - Amount[j]
    /\ active' = active \ {j}
    /\ activeLoad' = activeLoad - Amount[j]
    /\ reservedBuffer' = reservedBuffer - Buffer(Amount[j])
    /\ settledTotal' = settledTotal + Amount[j]

Cancel(j) ==
    /\ j \in active
    /\ free' = free + Buffer(Amount[j])
    /\ active' = active \ {j}
    /\ activeLoad' = activeLoad - Amount[j]
    /\ reservedBuffer' = reservedBuffer - Buffer(Amount[j])
    /\ UNCHANGED settledTotal

Next ==
    \/ \E j \in Jobs : Submit(j)
    \/ \E j \in Jobs : Settle(j)
    \/ \E j \in Jobs : Cancel(j)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ free \in Nat
    /\ active \subseteq Jobs
    /\ activeLoad \in Nat
    /\ reservedBuffer \in Nat
    /\ settledTotal \in Nat

RECURSIVE SumAmounts(_)
SumAmounts(S) ==
    IF S = {}
    THEN 0
    ELSE LET j == CHOOSE x \in S : TRUE
         IN Amount[j] + SumAmounts(S \ {j})

RECURSIVE SumBuffers(_)
SumBuffers(S) ==
    IF S = {}
    THEN 0
    ELSE LET j == CHOOSE x \in S : TRUE
         IN Buffer(Amount[j]) + SumBuffers(S \ {j})

LoadConsistent ==
    activeLoad = SumAmounts(active)

ReservationExact ==
    reservedBuffer = SumBuffers(active)

BufferInvariant ==
    5 * reservedBuffer >= 6 * activeLoad

CapacityConserved ==
    free + reservedBuffer + settledTotal = InitialCapacity

NoOvercommit ==
    free + reservedBuffer <= InitialCapacity

Safety ==
    /\ TypeOK
    /\ LoadConsistent
    /\ ReservationExact
    /\ BufferInvariant
    /\ CapacityConserved
    /\ NoOvercommit

===========================================================

---------------- MODULE SettlementBuffer ----------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS
    BaseCapacity,
    MaxInflight,
    RequestIds,
    CostMap,
    LowWatermark,
    HighWatermark

ASSUME
    /\ BaseCapacity \in Nat
    /\ BaseCapacity > 0
    /\ MaxInflight \in Nat
    /\ MaxInflight > 0
    /\ RequestIds # {}
    /\ CostMap \subseteq (RequestIds \X (Nat \ {0}))
    /\ \A r \in RequestIds :
         Cardinality({c \in CostMap : c[1] = r}) = 1
    /\ LowWatermark \in Nat
    /\ HighWatermark \in Nat
    /\ LowWatermark < HighWatermark
    /\ HighWatermark <= BaseCapacity
    /\ MaxInflight <= Cardinality(RequestIds)

VARIABLES
    admitted,
    outbox,
    queued,
    executing,
    effects,
    executed,
    acked,
    effectLog,
    inflight,
    activeLoad,
    reservedBuffer,
    freeCapacity,
    settledLoad,
    circuitOpen,
    partitioned

vars ==
    <<admitted, outbox, queued, executing, effects, executed,
      acked, effectLog, inflight, activeLoad, reservedBuffer,
      freeCapacity, settledLoad, circuitOpen, partitioned>>

Cost(r) == CHOOSE c \in CostMap : c[1] = r
BufferCost(r) == (6 * Cost(r) + 4) \div 5
ActiveKeys == admitted \ acked

RECURSIVE SumCost(_), SumBufferCost(_)
SumCost(S) ==
    IF S = {}
    THEN 0
    ELSE LET r == CHOOSE x \in S : TRUE
         IN Cost(r) + SumCost(S \ {r})

SumBufferCost(S) ==
    IF S = {}
    THEN 0
    ELSE LET r == CHOOSE x \in S : TRUE
         IN BufferCost(r) + SumBufferCost(S \ {r})

Init ==
    /\ admitted = {}
    /\ outbox = {}
    /\ queued = {}
    /\ executing = {}
    /\ effects = {}
    /\ executed = {}
    /\ acked = {}
    /\ effectLog = <<>>
    /\ inflight = 0
    /\ activeLoad = 0
    /\ reservedBuffer = 0
    /\ freeCapacity = BaseCapacity
    /\ settledLoad = 0
    /\ circuitOpen = FALSE
    /\ partitioned = FALSE

Admit(r) ==
    /\ r \in RequestIds
    /\ r \notin admitted
    /\ circuitOpen = FALSE
    /\ inflight < MaxInflight
    /\ freeCapacity >= BufferCost(r)
    /\ admitted' = admitted \cup {r}
    /\ outbox' = outbox \cup {r}
    /\ inflight' = inflight + 1
    /\ activeLoad' = activeLoad + Cost(r)
    /\ reservedBuffer' = reservedBuffer + BufferCost(r)
    /\ freeCapacity' = freeCapacity - BufferCost(r)
    /\ circuitOpen' = (freeCapacity' <= LowWatermark)
    /\ UNCHANGED <<queued, executing, effects, executed, acked,
                   effectLog, settledLoad, partitioned>>

Publish(r) ==
    /\ partitioned = FALSE
    /\ r \in outbox
    /\ outbox' = outbox \ {r}
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, executing, effects, executed, acked,
                   effectLog, inflight, activeLoad, reservedBuffer,
                   freeCapacity, settledLoad, circuitOpen, partitioned>>

Deliver(r) ==
    /\ partitioned = FALSE
    /\ r \in queued
    /\ queued' = queued \ {r}
    /\ executing' = executing \cup {r}
    /\ UNCHANGED <<admitted, outbox, effects, executed, acked,
                   effectLog, inflight, activeLoad, reservedBuffer,
                   freeCapacity, settledLoad, circuitOpen, partitioned>>

WorkerCrash(r) ==
    /\ r \in executing
    /\ executing' = executing \ {r}
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, outbox, effects, executed, acked,
                   effectLog, inflight, activeLoad, reservedBuffer,
                   freeCapacity, settledLoad, circuitOpen, partitioned>>

CommitIdempotentEffect(r) ==
    /\ r \in executing
    /\ executing' = executing \ {r}
    /\ effects' = effects \cup {r}
    /\ executed' = executed \cup {r}
    /\ effectLog' = IF r \in effects THEN effectLog ELSE Append(effectLog, r)
    /\ UNCHANGED <<admitted, outbox, queued, acked, inflight,
                   activeLoad, reservedBuffer, freeCapacity, settledLoad,
                   circuitOpen, partitioned>>

RedeliverAfterCommit(r) ==
    /\ partitioned = FALSE
    /\ r \in executed
    /\ r \notin acked
    /\ r \notin queued
    /\ r \notin executing
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, outbox, executing, effects, executed,
                   acked, effectLog, inflight, activeLoad, reservedBuffer,
                   freeCapacity, settledLoad, circuitOpen, partitioned>>

Ack(r) ==
    /\ partitioned = FALSE
    /\ r \in executed
    /\ r \notin acked
    /\ r \notin queued
    /\ r \notin executing
    /\ acked' = acked \cup {r}
    /\ inflight' = inflight - 1
    /\ activeLoad' = activeLoad - Cost(r)
    /\ reservedBuffer' = reservedBuffer - BufferCost(r)
    /\ freeCapacity' = freeCapacity + BufferCost(r) - Cost(r)
    /\ settledLoad' = settledLoad + Cost(r)
    /\ circuitOpen' = IF freeCapacity' >= HighWatermark THEN FALSE ELSE circuitOpen
    /\ UNCHANGED <<admitted, outbox, queued, executing, effects,
                   executed, effectLog, partitioned>>

Replay(r) ==
    /\ r \in admitted
    /\ UNCHANGED vars

Partition ==
    /\ partitioned = FALSE
    /\ partitioned' = TRUE
    /\ UNCHANGED <<admitted, outbox, queued, executing, effects,
                   executed, acked, effectLog, inflight, activeLoad,
                   reservedBuffer, freeCapacity, settledLoad, circuitOpen>>

Heal ==
    /\ partitioned = TRUE
    /\ partitioned' = FALSE
    /\ UNCHANGED <<admitted, outbox, queued, executing, effects,
                   executed, acked, effectLog, inflight, activeLoad,
                   reservedBuffer, freeCapacity, settledLoad, circuitOpen>>

Next ==
    \/ \E r \in RequestIds : Admit(r)
    \/ \E r \in RequestIds : Publish(r)
    \/ \E r \in RequestIds : Deliver(r)
    \/ \E r \in RequestIds : WorkerCrash(r)
    \/ \E r \in RequestIds : CommitIdempotentEffect(r)
    \/ \E r \in RequestIds : RedeliverAfterCommit(r)
    \/ \E r \in RequestIds : Ack(r)
    \/ \E r \in RequestIds : Replay(r)
    \/ Partition
    \/ Heal

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ admitted \subseteq RequestIds
    /\ outbox \subseteq RequestIds
    /\ queued \subseteq RequestIds
    /\ executing \subseteq RequestIds
    /\ effects \subseteq RequestIds
    /\ executed \subseteq RequestIds
    /\ acked \subseteq RequestIds
    /\ effectLog \in Seq(RequestIds)
    /\ inflight \in Nat
    /\ activeLoad \in Nat
    /\ reservedBuffer \in Nat
    /\ freeCapacity \in Nat
    /\ settledLoad \in Nat
    /\ circuitOpen \in BOOLEAN
    /\ partitioned \in BOOLEAN

InflightConsistent ==
    inflight = Cardinality(ActiveKeys)

ActiveLoadConsistent ==
    activeLoad = SumCost(ActiveKeys)

ReservationConsistent ==
    reservedBuffer = SumBufferCost(ActiveKeys)

SettledLoadConsistent ==
    settledLoad = SumCost(acked)

CapacityConserved ==
    freeCapacity + reservedBuffer + settledLoad = BaseCapacity

BufferInvariant ==
    5 * reservedBuffer >= 6 * activeLoad

AdmissionBound ==
    reservedBuffer <= BaseCapacity

QueueBound ==
    inflight <= MaxInflight

EffectOnlyForAdmitted ==
    effects \subseteq admitted

EffectLedgerConsistent ==
    effects = executed

AckOnlyAfterDurableEffect ==
    acked \subseteq effects

NoDuplicateEffects ==
    \A r \in RequestIds :
        Cardinality({i \in 1..Len(effectLog) : effectLog[i] = r}) <= 1

CircuitHysteresis ==
    /\ (circuitOpen => freeCapacity < HighWatermark)
    /\ (~circuitOpen => freeCapacity > LowWatermark)

StageMembership ==
    /\ outbox \subseteq admitted
    /\ queued \subseteq admitted
    /\ executing \subseteq admitted
    /\ executed \subseteq admitted

AckedNotPending ==
    acked \cap (outbox \cup queued \cup executing) = {}

NoOvercommit ==
    freeCapacity + reservedBuffer <= BaseCapacity

Safety ==
    /\ TypeOK
    /\ InflightConsistent
    /\ ActiveLoadConsistent
    /\ ReservationConsistent
    /\ SettledLoadConsistent
    /\ CapacityConserved
    /\ BufferInvariant
    /\ AdmissionBound
    /\ QueueBound
    /\ EffectOnlyForAdmitted
    /\ EffectLedgerConsistent
    /\ AckOnlyAfterDurableEffect
    /\ NoDuplicateEffects
    /\ CircuitHysteresis
    /\ StageMembership
    /\ AckedNotPending
    /\ NoOvercommit

===========================================================

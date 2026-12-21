---------------- MODULE SettlementBuffer ----------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS BaseCapacity, RequestIds

ASSUME
    BaseCapacity \in Nat /\ BaseCapacity > 0 /\
    RequestIds # {}

BufferLimit == (6 * BaseCapacity + 4) \div 5
LowWatermark == (4 * BufferLimit) \div 5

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
    circuitOpen

vars ==
    <<admitted, outbox, queued, executing, effects, executed,
      acked, effectLog, inflight, circuitOpen>>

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
    /\ circuitOpen = FALSE

Admit(r) ==
    /\ r \in RequestIds
    /\ r \notin admitted
    /\ circuitOpen = FALSE
    /\ inflight < BufferLimit
    /\ admitted' = admitted \cup {r}
    /\ outbox' = outbox \cup {r}
    /\ inflight' = inflight + 1
    /\ circuitOpen' = (inflight + 1 >= BufferLimit)
    /\ UNCHANGED <<queued, executing, effects, executed, acked, effectLog>>

Publish(r) ==
    /\ r \in outbox
    /\ outbox' = outbox \ {r}
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, executing, effects, executed, acked,
                   effectLog, inflight, circuitOpen>>

Deliver(r) ==
    /\ r \in queued
    /\ queued' = queued \ {r}
    /\ executing' = executing \cup {r}
    /\ UNCHANGED <<admitted, outbox, effects, executed, acked,
                   effectLog, inflight, circuitOpen>>

WorkerCrash(r) ==
    /\ r \in executing
    /\ executing' = executing \ {r}
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, outbox, effects, executed, acked,
                   effectLog, inflight, circuitOpen>>

CommitIdempotentEffect(r) ==
    /\ r \in executing
    /\ executing' = executing \ {r}
    /\ effects' = effects \cup {r}
    /\ executed' = executed \cup {r}
    /\ effectLog' = IF r \in effects THEN effectLog ELSE Append(effectLog, r)
    /\ UNCHANGED <<admitted, outbox, queued, acked, inflight, circuitOpen>>

RedeliverAfterCommit(r) ==
    /\ r \in executed
    /\ r \notin acked
    /\ r \notin queued
    /\ r \notin executing
    /\ queued' = queued \cup {r}
    /\ UNCHANGED <<admitted, outbox, executing, effects, executed,
                   acked, effectLog, inflight, circuitOpen>>

Ack(r) ==
    /\ r \in executed
    /\ r \notin acked
    /\ r \notin queued
    /\ r \notin executing
    /\ acked' = acked \cup {r}
    /\ inflight' = inflight - 1
    /\ circuitOpen' = IF inflight - 1 <= LowWatermark THEN FALSE ELSE circuitOpen
    /\ UNCHANGED <<admitted, outbox, queued, executing, effects,
                   executed, effectLog>>

Replay(r) ==
    /\ r \in admitted
    /\ UNCHANGED vars

Next ==
    \/ \E r \in RequestIds : Admit(r)
    \/ \E r \in RequestIds : Publish(r)
    \/ \E r \in RequestIds : Deliver(r)
    \/ \E r \in RequestIds : WorkerCrash(r)
    \/ \E r \in RequestIds : CommitIdempotentEffect(r)
    \/ \E r \in RequestIds : RedeliverAfterCommit(r)
    \/ \E r \in RequestIds : Ack(r)
    \/ \E r \in RequestIds : Replay(r)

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
    /\ circuitOpen \in BOOLEAN

InflightConsistent ==
    inflight = Cardinality(admitted \ acked)

AdmissionBound ==
    inflight <= BufferLimit

QueueBound ==
    Cardinality(admitted \ acked) <= BufferLimit

EffectOnlyForAdmitted ==
    effects \subseteq admitted

AckOnlyAfterDurableEffect ==
    acked \subseteq effects

NoDuplicateEffects ==
    \A r \in RequestIds :
        Cardinality({i \in 1..Len(effectLog) : effectLog[i] = r}) <= 1

CircuitHysteresis ==
    circuitOpen => inflight > LowWatermark

StageMembership ==
    /\ outbox \subseteq admitted
    /\ queued \subseteq admitted
    /\ executing \subseteq admitted
    /\ executed \subseteq admitted

Safety ==
    /\ TypeOK
    /\ InflightConsistent
    /\ AdmissionBound
    /\ QueueBound
    /\ EffectOnlyForAdmitted
    /\ AckOnlyAfterDurableEffect
    /\ NoDuplicateEffects
    /\ CircuitHysteresis
    /\ StageMembership

===========================================================

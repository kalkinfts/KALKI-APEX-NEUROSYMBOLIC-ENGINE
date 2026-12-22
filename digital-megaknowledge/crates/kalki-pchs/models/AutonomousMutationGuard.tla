---- MODULE AutonomousMutationGuard ----
EXTENDS Naturals, Sequences

Nodes == {1, 2, 3}
Phases == {"READY", "PREPARED", "COMMITTED"}

VARIABLES activeVersion, candidateVersion, nodeVersion, nodePhase, commitLog
vars == <<activeVersion, candidateVersion, nodeVersion, nodePhase, commitLog>>

Init ==
    /\ activeVersion = 0
    /\ candidateVersion = 1
    /\ nodeVersion = [n \in Nodes |-> 0]
    /\ nodePhase = [n \in Nodes |-> "READY"]
    /\ commitLog = <<>>

Prepare(n) ==
    /\ n \in Nodes
    /\ nodePhase[n] = "READY"
    /\ nodePhase' = [nodePhase EXCEPT ![n] = "PREPARED"]
    /\ UNCHANGED <<activeVersion, candidateVersion, nodeVersion, commitLog>>

Commit ==
    /\ \A n \in Nodes: nodePhase[n] = "PREPARED"
    /\ nodeVersion' = [n \in Nodes |-> candidateVersion]
    /\ nodePhase' = [n \in Nodes |-> "COMMITTED"]
    /\ activeVersion' = candidateVersion
    /\ commitLog' = Append(commitLog, candidateVersion)
    /\ UNCHANGED candidateVersion

Reset ==
    /\ \A n \in Nodes: nodePhase[n] = "COMMITTED"
    /\ nodePhase' = [n \in Nodes |-> "READY"]
    /\ candidateVersion' = activeVersion + 1
    /\ UNCHANGED <<activeVersion, nodeVersion, commitLog>>

Next ==
    \/ \E n \in Nodes: Prepare(n)
    \/ Commit
    \/ Reset

TypeOK ==
    /\ activeVersion \in Nat
    /\ candidateVersion \in Nat
    /\ nodeVersion \in [Nodes -> Nat]
    /\ nodePhase \in [Nodes -> Phases]
    /\ commitLog \in Seq(Nat)

NoPartialActivation ==
    \A n \in Nodes: nodeVersion[n] = activeVersion

NoMixedCommittedVersions ==
    \A n, m \in Nodes:
        (nodePhase[n] = "COMMITTED" /\ nodePhase[m] = "COMMITTED")
        => nodeVersion[n] = nodeVersion[m]

Safety == TypeOK /\ NoPartialActivation /\ NoMixedCommittedVersions

Spec == Init /\ [][Next]_vars
====

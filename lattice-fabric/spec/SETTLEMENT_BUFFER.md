# 1.2x settlement-buffer model

Run TLC with the matching TLA+ tools JAR:

\`\`\`sh
java -cp tla2tools.jar tlc2.TLC -config lattice-fabric/spec/SettlementBuffer.cfg lattice-fabric/spec/SettlementBuffer.tla
\`\`\`

For each active job with liability \(x\), admission reserves:

\[
B(x) = \lceil 1.2x \rceil = \left\lfloor\frac{6x+4}{5}\right\rfloor
\]

The model tracks free capacity, active liabilities, reserved buffer, and cumulative settled value. Settlement pays \(x\) and releases \(B(x)-x\); Cancellation is not modeled in this version; any production cancellation path must be added as an explicit transactional state transition and model-checked before implementation. The invariant \(5R \ge 6L\) states that aggregate reserved buffer \(R\) is at least 1.2 times active liability \(L\). Capacity conservation is \(F+R+S=C_0\), where \(F\) is free capacity and \(S\) is cumulative settlement.

This is a bounded integer accounting model. It does not prove network delivery, external payment finality, token-price stability, fairness, liveness under worker failure, or correctness of a production settlement contract. Finite constants are TLC test inputs, not production sizing advice.

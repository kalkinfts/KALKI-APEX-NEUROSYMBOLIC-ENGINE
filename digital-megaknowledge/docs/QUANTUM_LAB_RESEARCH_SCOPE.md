# KALKI Quantum Lab — Research Simulation Boundary

The workspace crate kalki-quantum-lab provides deterministic, dependency-free reference simulations for three mathematical subsystems.

## 1. Single-qubit decoherence

- 2x2 complex density matrices.
- Hermiticity, unit trace, finite values and positive-semidefinite checks.
- Amplitude damping and phase damping channels with probability parameters in [0,1].
- Purity calculation for basic regression tests.

It is a single-qubit channel simulator. It does not simulate a general quantum circuit, multi-qubit entanglement, device noise calibration, quantum error correction dynamics or physical hardware.

## 2. Toric-code syndrome model

- Periodic LxL square lattice with horizontal and vertical edges.
- Pauli-X and Pauli-Z error-chain toggles.
- Vertex and plaquette stabilizer syndrome extraction.
- Lattice size bounded to 2..64.

This is syndrome extraction only. It does not implement a decoder, logical gate set, threshold analysis, fault-tolerant schedule or a full surface-code stack. No O(log N) or fault-tolerance claim is made.

## 3. Spintronics macrospin model

- Single-domain Landau-Lifshitz-Gilbert equation.
- Fixed-step RK4 integration with magnetization renormalization.
- Explicit damping, gyromagnetic ratio, effective field and timestep inputs.

This is a single macrospin numerical model. It does not model micromagnetics, exchange interactions, domain walls, thermal stochasticity, material-specific parameters, device fabrication or measured spintronic hardware.

## Reproduce

    cargo test -p kalki-quantum-lab

All simulation inputs are explicit. Results are mathematical test fixtures, not measured physical properties.

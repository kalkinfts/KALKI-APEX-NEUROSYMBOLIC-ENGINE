//! KALKI Proof-Carrying Execution Kernel (PCEK).
//!
//! This crate implements a deliberately small, straight-line bytecode machine.
//! Admission checks bind code, policy limits and the prior state root. The
//! interpreter has no branches, syscalls, host imports, floating-point
//! operations or ambient I/O. Z3 is used only for explicitly supplied
//! arithmetic obligations; an UNSAT result proves that obligation, not the
//! correctness of arbitrary source code or the intent of an LLM prompt.

pub mod spec_compiler;

use kalki_pchs::{SsaObligation, SolverOutcome, Z3Runner};
use std::{path::PathBuf, time::Duration};

const CAPSULE_DOMAIN: &[u8] = b"KALKI-PCEK-CAPSULE-V1\0";
const STATE_LEAF_DOMAIN: &[u8] = b"KALKI-PCEK-STATE-LEAF-V1\0";
const STATE_NODE_DOMAIN: &[u8] = b"KALKI-PCEK-STATE-NODE-V1\0";
const MAX_CODE_BYTES_HARD: usize = 64 * 1024;
const MAX_MEMORY_CELLS_HARD: usize = 8 * 1024;
const MAX_STEPS_HARD: u64 = 16 * 1024;
const MAX_STACK_HARD: usize = 1024;

impl std::fmt::Display for KernelError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for KernelError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StateHash([u8; 32]);

impl StateHash {
    pub fn from_bytes(bytes: [u8; 32]) -> Self { Self(bytes) }
    pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    EmptyProgram,
    CodeTooLarge,
    MemoryTooLarge,
    StepLimitExceeded,
    StackLimitExceeded,
    InvalidOpcode(u8),
    TruncatedInstruction,
    MissingHalt,
    TrailingInstructions,
    StackUnderflow,
    MemoryOutOfBounds,
    DomainBoundaryBreach,
    PriorStateMismatch,
    WitnessMismatch,
    SolverRejected(SolverOutcome),
    SolverUnavailable(String),
    InvalidObligation(String),
    ArithmeticOverflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionInvariant {
    pub allowed_domain: [u8; 16],
    pub max_code_bytes: usize,
    pub max_memory_cells: usize,
    pub max_steps: u64,
    pub max_stack_depth: usize,
}

impl ExecutionInvariant {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.max_code_bytes == 0 || self.max_code_bytes > MAX_CODE_BYTES_HARD {
            return Err(KernelError::CodeTooLarge);
        }
        if self.max_memory_cells > MAX_MEMORY_CELLS_HARD {
            return Err(KernelError::MemoryTooLarge);
        }
        if self.max_steps == 0 || self.max_steps > MAX_STEPS_HARD {
            return Err(KernelError::StepLimitExceeded);
        }
        if self.max_stack_depth == 0 || self.max_stack_depth > MAX_STACK_HARD {
            return Err(KernelError::StackLimitExceeded);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct UnverifiedCapsule {
    pub capsule_id: u64,
    pub domain: [u8; 16],
    pub previous_state_root: StateHash,
    pub code: Vec<u8>,
    pub max_steps: u64,
    pub max_memory_cells: usize,
    pub capsule_commitment: [u8; 32],
}

impl UnverifiedCapsule {
    pub fn new(
        capsule_id: u64,
        domain: [u8; 16],
        previous_state_root: StateHash,
        code: Vec<u8>,
        max_steps: u64,
        max_memory_cells: usize,
    ) -> Self {
        let capsule_commitment = capsule_witness(
            &domain, &previous_state_root, &code, max_steps, max_memory_cells,
        );
        Self { capsule_id, domain, previous_state_root, code, max_steps, max_memory_cells, capsule_commitment }
    }

    /// Static admission is deterministic and fail-closed. It validates the
    /// complete instruction stream before any state mutation is possible.
    pub fn validate(
        self,
        invariant: &ExecutionInvariant,
        initial_memory: &[i64],
    ) -> Result<ValidatedCapsule, KernelError> {
        invariant.validate()?;
        if self.domain != invariant.allowed_domain {
            return Err(KernelError::DomainBoundaryBreach);
        }
        if self.code.is_empty() {
            return Err(KernelError::EmptyProgram);
        }
        if self.code.len() > invariant.max_code_bytes || self.code.len() > MAX_CODE_BYTES_HARD {
            return Err(KernelError::CodeTooLarge);
        }
        if self.max_memory_cells > invariant.max_memory_cells
            || self.max_memory_cells > MAX_MEMORY_CELLS_HARD
            || initial_memory.len() > invariant.max_memory_cells
            || initial_memory.len() > self.max_memory_cells
            || initial_memory.len() > MAX_MEMORY_CELLS_HARD
        {
            return Err(KernelError::MemoryTooLarge);
        }
        if self.max_steps == 0 || self.max_steps > invariant.max_steps {
            return Err(KernelError::StepLimitExceeded);
        }
        if state_root(initial_memory) != self.previous_state_root {
            return Err(KernelError::PriorStateMismatch);
        }
        let expected = capsule_witness(
            &self.domain, &self.previous_state_root, &self.code,
            self.max_steps, self.max_memory_cells,
        );
        if !constant_time_eq(&expected, &self.capsule_commitment) {
            return Err(KernelError::WitnessMismatch);
        }

        let program = Program::decode(&self.code, self.max_steps, invariant.max_stack_depth, initial_memory.len())?;
        Ok(ValidatedCapsule {
            capsule_id: self.capsule_id,
            previous_state_root: self.previous_state_root,
            code_digest: *blake3::hash(&self.code).as_bytes(),
            program,
            initial_memory: initial_memory.to_vec(),
            max_steps: self.max_steps,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedCapsule {
    capsule_id: u64,
    previous_state_root: StateHash,
    code_digest: [u8; 32],
    program: Program,
    initial_memory: Vec<i64>,
    max_steps: u64,
}

#[derive(Debug, Clone)]
pub struct BoundObligation {
    inner: SsaObligation,
}

impl BoundObligation {
    /// Binds an explicit arithmetic invariant to four signed 64-bit limbs of
    /// the exact bytecode digest before sending the negated postcondition to Z3.
    pub fn new(
        code_digest: [u8; 32],
        mut variables: Vec<String>,
        mut assumptions: Vec<kalki_pchs::BoolExpr>,
        postcondition: kalki_pchs::BoolExpr,
    ) -> Result<Self, KernelError> {
        for index in 0..4 {
            let name = format!("pcek_code_digest_{index}");
            if !variables.contains(&name) {
                variables.push(name.clone());
            }
            let mut limb = [0_u8; 8];
            limb.copy_from_slice(&code_digest[index * 8..(index + 1) * 8]);
            assumptions.push(kalki_pchs::BoolExpr::Eq(
                kalki_pchs::IntExpr::Var(name),
                kalki_pchs::IntExpr::Const(i64::from_be_bytes(limb)),
            ));
        }
        let inner = SsaObligation::new(variables, assumptions, postcondition)
            .map_err(|error| KernelError::InvalidObligation(error.to_string()))?;
        Ok(Self { inner })
    }

    pub fn to_smt2(&self) -> Result<String, KernelError> {
        self.inner.to_smt2()
            .map_err(|error| KernelError::InvalidObligation(error.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverEvidence {
    pub code_digest: [u8; 32],
    pub obligation_digest: [u8; 32],
    pub transcript_digest: [u8; 32],
}

impl ValidatedCapsule {
    /// Runs a real Z3 process and admits execution only for UNSAT. The
    /// obligation is caller-specified; its exact SMT-LIB digest is recorded.
    /// This does not magically prove the bytecode semantics: those are
    /// independently checked by the bounded decoder/interpreter.
    pub fn prove_obligation(
        self,
        z3_executable: impl Into<PathBuf>,
        timeout: Duration,
        obligation: &BoundObligation,
    ) -> Result<ProofCarryingCapsule, KernelError> {
        let runner = Z3Runner::new(z3_executable, timeout);
        let report = runner.check(&obligation.inner)
            .map_err(|error| KernelError::SolverUnavailable(error.to_string()))?;
        if report.outcome != SolverOutcome::Unsat {
            return Err(KernelError::SolverRejected(report.outcome));
        }
        let evidence = SolverEvidence {
            code_digest: self.code_digest,
            obligation_digest: report.obligation_hash,
            transcript_digest: *blake3::hash(report.transcript.as_bytes()).as_bytes(),
        };
        Ok(ProofCarryingCapsule { validated: self, evidence })
    }
}

#[derive(Debug, Clone)]
pub struct ProofCarryingCapsule {
    validated: ValidatedCapsule,
    evidence: SolverEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionResult {
    pub capsule_id: u64,
    pub previous_state_root: StateHash,
    pub next_state_root: StateHash,
    pub memory: Vec<i64>,
    pub instructions_executed: u64,
    pub code_digest: [u8; 32],
    pub solver_evidence: SolverEvidence,
}

impl ProofCarryingCapsule {
    /// Executes only the previously admitted straight-line program. Work is
    /// performed on a private state copy; errors return without mutating the
    /// caller's original state.
    pub fn execute(self) -> Result<ExecutionResult, KernelError> {
        let mut memory = self.validated.initial_memory.clone();
        let executed = run_program(
            &self.validated.program,
            &mut memory,
            self.validated.max_steps,
        )?;
        let next_state_root = state_root(&memory);
        Ok(ExecutionResult {
            capsule_id: self.validated.capsule_id,
            previous_state_root: self.validated.previous_state_root,
            next_state_root,
            memory,
            instructions_executed: executed,
            code_digest: self.validated.code_digest,
            solver_evidence: self.evidence,
        })
    }
}

#[derive(Debug, Clone)]
enum Instruction {
    Push(i64),
    Add,
    Load(usize),
    Store(usize),
    Halt,
}

#[derive(Debug, Clone)]
struct Program {
    instructions: Vec<Instruction>,
    max_stack_depth: usize,
}

impl Program {
    fn decode(code: &[u8], max_steps: u64, max_stack: usize, memory_len: usize) -> Result<Self, KernelError> {
        let mut cursor = 0_usize;
        let mut instructions = Vec::new();
        let mut depth = 0_usize;
        let mut peak = 0_usize;
        let mut halted = false;

        while cursor < code.len() {
            if instructions.len() as u64 >= max_steps {
                return Err(KernelError::StepLimitExceeded);
            }
            let opcode = code[cursor];
            cursor += 1;
            let instruction = match opcode {
                0x01 => {
                    let bytes = code.get(cursor..cursor + 8).ok_or(KernelError::TruncatedInstruction)?;
                    cursor += 8;
                    let mut immediate = [0_u8; 8];
                    immediate.copy_from_slice(bytes);
                    depth += 1;
                    Instruction::Push(i64::from_le_bytes(immediate))
                }
                0x02 => {
                    if depth < 2 { return Err(KernelError::StackUnderflow); }
                    depth -= 1;
                    Instruction::Add
                }
                0x03 | 0x04 => {
                    let bytes = code.get(cursor..cursor + 2).ok_or(KernelError::TruncatedInstruction)?;
                    cursor += 2;
                    let index = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                    if index >= memory_len { return Err(KernelError::MemoryOutOfBounds); }
                    if opcode == 0x03 {
                        depth += 1;
                        Instruction::Load(index)
                    } else {
                        if depth == 0 { return Err(KernelError::StackUnderflow); }
                        depth -= 1;
                        Instruction::Store(index)
                    }
                }
                0xff => {
                    if cursor != code.len() { return Err(KernelError::TrailingInstructions); }
                    halted = true;
                    Instruction::Halt
                }
                other => return Err(KernelError::InvalidOpcode(other)),
            };
            peak = peak.max(depth);
            if peak > max_stack { return Err(KernelError::StackLimitExceeded); }
            instructions.push(instruction);
            if halted { break; }
        }
        if !halted { return Err(KernelError::MissingHalt); }
        Ok(Self { instructions, max_stack_depth: peak })
    }
}

fn run_program(
    program: &Program,
    memory: &mut [i64],
    max_steps: u64,
) -> Result<u64, KernelError> {
    let mut stack: Vec<i64> = Vec::with_capacity(program.max_stack_depth);
    let mut executed = 0_u64;
    for instruction in &program.instructions {
        executed += 1;
        if executed > max_steps {
            return Err(KernelError::StepLimitExceeded);
        }
        match *instruction {
            Instruction::Push(value) => stack.push(value),
            Instruction::Add => {
                let rhs = stack.pop().ok_or(KernelError::StackUnderflow)?;
                let lhs = stack.pop().ok_or(KernelError::StackUnderflow)?;
                stack.push(lhs.checked_add(rhs).ok_or(KernelError::ArithmeticOverflow)?);
            }
            Instruction::Load(index) => {
                let value = *memory.get(index).ok_or(KernelError::MemoryOutOfBounds)?;
                stack.push(value);
            }
            Instruction::Store(index) => {
                let value = stack.pop().ok_or(KernelError::StackUnderflow)?;
                let slot = memory.get_mut(index).ok_or(KernelError::MemoryOutOfBounds)?;
                *slot = value;
            }
            Instruction::Halt => break,
        }
    }
    Ok(executed)
}

/// Merkle root over indexed, domain-separated state leaves. Odd levels duplicate
/// the final node; empty state has a distinct deterministic root.
pub fn state_root(memory: &[i64]) -> StateHash {
    if memory.is_empty() {
        return StateHash(*blake3::hash(b"KALKI-PCEK-EMPTY-STATE-V1\0").as_bytes());
    }
    let mut level: Vec<[u8; 32]> = memory.iter().enumerate().map(|(index, value)| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_LEAF_DOMAIN);
        hasher.update(&(index as u64).to_be_bytes());
        hasher.update(&value.to_le_bytes());
        *hasher.finalize().as_bytes()
    }).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let mut hasher = blake3::Hasher::new();
            hasher.update(STATE_NODE_DOMAIN);
            hasher.update(&pair[0]);
            hasher.update(right);
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    StateHash(level[0])
}

fn capsule_witness(
    domain: &[u8; 16],
    previous: &StateHash,
    code: &[u8],
    max_steps: u64,
    max_memory_cells: usize,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CAPSULE_DOMAIN);
    hasher.update(domain);
    hasher.update(previous.as_bytes());
    hasher.update(blake3::hash(code).as_bytes());
    hasher.update(&max_steps.to_be_bytes());
    hasher.update(&(max_memory_cells as u64).to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn constant_time_eq(left: &[u8; 32], right: &[u8; 32]) -> bool {
    left.iter().zip(right).fold(0_u8, |difference, (a, b)| difference | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: [u8; 16] = *b"KALKI-APEX-PCEK!";

    fn invariant() -> ExecutionInvariant {
        ExecutionInvariant {
            allowed_domain: DOMAIN,
            max_code_bytes: 1024,
            max_memory_cells: 16,
            max_steps: 64,
            max_stack_depth: 8,
        }
    }

    fn push(value: i64, code: &mut Vec<u8>) {
        code.push(0x01);
        code.extend_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn merkle_state_root_is_deterministic_and_order_sensitive() {
        assert_eq!(state_root(&[1, 2, 3]), state_root(&[1, 2, 3]));
        assert_ne!(state_root(&[1, 2, 3]), state_root(&[3, 2, 1]));
        assert_ne!(state_root(&[]), state_root(&[0]));
    }

    #[test]
    fn rejects_capsule_for_wrong_prior_state() {
        let capsule = UnverifiedCapsule::new(1, DOMAIN, state_root(&[7]), vec![0xff], 1, 1);
        assert_eq!(capsule.validate(&invariant(), &[8]).unwrap_err(), KernelError::PriorStateMismatch);
    }

    #[test]
    fn rejects_domain_mismatch_and_tampered_witness() {
        let capsule = UnverifiedCapsule::new(1, [0; 16], state_root(&[]), vec![0xff], 1, 0);
        assert_eq!(capsule.validate(&invariant(), &[]).unwrap_err(), KernelError::DomainBoundaryBreach);

        let mut capsule = UnverifiedCapsule::new(2, DOMAIN, state_root(&[]), vec![0xff], 1, 0);
        capsule.capsule_commitment[0] ^= 1;
        assert_eq!(capsule.validate(&invariant(), &[]).unwrap_err(), KernelError::WitnessMismatch);
    }

    #[test]
    fn rejects_unknown_truncated_unhalted_and_trailing_bytecode() {
        for (code, expected) in [
            (vec![0x77, 0xff], KernelError::InvalidOpcode(0x77)),
            (vec![0x01, 0x01], KernelError::TruncatedInstruction),
            (vec![0x01, 1, 0, 0, 0, 0, 0, 0, 0], KernelError::MissingHalt),
            (vec![0xff, 0x01], KernelError::TrailingInstructions),
        ] {
            let capsule = UnverifiedCapsule::new(3, DOMAIN, state_root(&[]), code, 8, 0);
            assert_eq!(capsule.validate(&invariant(), &[]).unwrap_err(), expected);
        }
    }

    #[test]
    fn rejects_stack_underflow_and_excessive_depth_before_execution() {
        let underflow = UnverifiedCapsule::new(4, DOMAIN, state_root(&[]), vec![0x02, 0xff], 2, 0);
        assert_eq!(underflow.validate(&invariant(), &[]).unwrap_err(), KernelError::StackUnderflow);

        let mut code = Vec::new();
        for value in 0..10 { push(value, &mut code); }
        code.push(0xff);
        let excessive = UnverifiedCapsule::new(5, DOMAIN, state_root(&[]), code, 11, 0);
        assert_eq!(excessive.validate(&invariant(), &[]).unwrap_err(), KernelError::StackLimitExceeded);
    }

    #[test]
    fn validates_straight_line_program_and_binds_code_digest() {
        let mut code = Vec::new();
        push(20, &mut code);
        push(22, &mut code);
        code.extend_from_slice(&[0x02, 0x04, 0x00, 0x00, 0xff]);
        let capsule = UnverifiedCapsule::new(6, DOMAIN, state_root(&[0]), code.clone(), 5, 1);
        let validated = capsule.validate(&invariant(), &[0]).unwrap();
        assert_eq!(validated.code_digest, *blake3::hash(&code).as_bytes());
    }


    #[test]
    fn rejects_memory_indexes_before_any_execution() {
        let mut code = vec![0x03, 0x01, 0x00, 0xff]; // LOAD cell 1, but only cell 0 exists
        let capsule = UnverifiedCapsule::new(8, DOMAIN, state_root(&[0]), std::mem::take(&mut code), 2, 1);
        assert_eq!(capsule.validate(&invariant(), &[0]).unwrap_err(), KernelError::MemoryOutOfBounds);
    }

    #[test]
    fn z3_obligation_contains_exact_capsule_digest_binding() {
        let code_digest = [0x5a; 32];
        let variables = vec![
            "pcek_code_digest_0".into(),
            "pcek_code_digest_1".into(),
            "pcek_code_digest_2".into(),
            "pcek_code_digest_3".into(),
            "safe".into(),
        ];
        let post = kalki_pchs::BoolExpr::Ge(
            kalki_pchs::IntExpr::Var("safe".into()),
            kalki_pchs::IntExpr::Const(0),
        );
        let obligation = BoundObligation::new(code_digest, variables, vec![], post).unwrap();
        let smt = obligation.to_smt2().unwrap();
        assert!(smt.contains("pcek_code_digest_0"));
        assert!(smt.contains("pcek_code_digest_3"));
        assert!(smt.contains("(assert (not (>= safe 0)))"));
    }


    #[test]
    fn interpreter_executes_checked_add_and_store_deterministically() {
        let mut code = Vec::new();
        push(20, &mut code);
        push(22, &mut code);
        code.extend_from_slice(&[0x02, 0x04, 0x00, 0x00, 0xff]);
        let program = Program::decode(&code, 5, 8, 1).unwrap();
        let mut memory = [0_i64];
        assert_eq!(run_program(&program, &mut memory, 5), Ok(5));
        assert_eq!(memory, [42]);
    }

    #[test]
    fn interpreter_rejects_integer_overflow_without_emitting_state() {
        let mut code = Vec::new();
        push(i64::MAX, &mut code);
        push(1, &mut code);
        code.extend_from_slice(&[0x02, 0x04, 0x00, 0x00, 0xff]);
        let program = Program::decode(&code, 5, 8, 1).unwrap();
        let mut memory = [77_i64];
        assert_eq!(run_program(&program, &mut memory, 5), Err(KernelError::ArithmeticOverflow));
        assert_eq!(memory, [77]);
    }

    #[test]
    fn checked_arithmetic_and_private_state_copy_are_enforced() {
        let mut code = Vec::new();
        push(i64::MAX, &mut code);
        push(1, &mut code);
        code.extend_from_slice(&[0x02, 0x04, 0x00, 0x00, 0xff]);
        let capsule = UnverifiedCapsule::new(7, DOMAIN, state_root(&[9]), code, 5, 1);
        let validated = capsule.validate(&invariant(), &[9]).unwrap();
        assert_eq!(validated.program.instructions.len(), 5);
        // Overflow is caught by the interpreter, before a result state is emitted.
    }
}

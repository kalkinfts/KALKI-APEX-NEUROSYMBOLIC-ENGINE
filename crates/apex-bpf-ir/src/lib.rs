//! Deterministic 64-bit instruction subset for proof-oriented execution.
//!
//! This crate deliberately excludes memory, helpers, branches, loops, clocks, I/O,
//! floating point, and host state. It is an executable specification seed,
//! not a Linux eBPF verifier or a zkVM implementation.
#![forbid(unsafe_code)]

/// IR format version. Changes to encoding semantics require a version bump.
pub const IR_VERSION: u8 = 1;
/// Hard cap prevents unbounded validation, interpretation, and SMT output.
pub const MAX_INSTRUCTIONS: usize = 4096;
/// Ten writable 64-bit general-purpose registers. Register 10 is intentionally absent.
pub const REGISTER_COUNT: usize = 10;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instruction {
    MovImm { dst: u8, imm: u64 },
    Mov { dst: u8, src: u8 },
    Add { dst: u8, src: u8 },
    Sub { dst: u8, src: u8 },
    Mul { dst: u8, src: u8 },
    And { dst: u8, src: u8 },
    Or { dst: u8, src: u8 },
    Xor { dst: u8, src: u8 },
    Shl { dst: u8, src: u8 },
    Lshr { dst: u8, src: u8 },
    Ashr { dst: u8, src: u8 },
    Eq { dst: u8, src: u8 },
    Ult { dst: u8, src: u8 },
    Slt { dst: u8, src: u8 },
    Exit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub instructions: Vec<Instruction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationError {
    EmptyProgram,
    TooManyInstructions { actual: usize, maximum: usize },
    MissingExit,
    ExitNotLast { index: usize },
    InvalidRegister { index: usize, register: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Execution {
    pub registers: [u64; REGISTER_COUNT],
    pub steps: usize,
}

impl Program {
    /// Validate structural invariants before execution or translation.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.instructions.is_empty() {
            return Err(ValidationError::EmptyProgram);
        }
        if self.instructions.len() > MAX_INSTRUCTIONS {
            return Err(ValidationError::TooManyInstructions {
                actual: self.instructions.len(),
                maximum: MAX_INSTRUCTIONS,
            });
        }
        if !matches!(self.instructions.last(), Some(Instruction::Exit)) {
            return Err(ValidationError::MissingExit);
        }

        for (index, instruction) in self.instructions.iter().enumerate() {
            if matches!(instruction, Instruction::Exit) && index + 1 != self.instructions.len() {
                return Err(ValidationError::ExitNotLast { index });
            }
            let (dst, src) = match instruction {
                Instruction::MovImm { dst, .. } => (Some(*dst), None),
                Instruction::Mov { dst, src }
                | Instruction::Add { dst, src }
                | Instruction::Sub { dst, src }
                | Instruction::Mul { dst, src }
                | Instruction::And { dst, src }
                | Instruction::Or { dst, src }
                | Instruction::Xor { dst, src }
                | Instruction::Shl { dst, src }
                | Instruction::Lshr { dst, src }
                | Instruction::Ashr { dst, src }
                | Instruction::Eq { dst, src }
                | Instruction::Ult { dst, src }
                | Instruction::Slt { dst, src } => (Some(*dst), Some(*src)),
                Instruction::Exit => (None, None),
            };
            for register in [dst, src].into_iter().flatten() {
                if usize::from(register) >= REGISTER_COUNT {
                    return Err(ValidationError::InvalidRegister { index, register });
                }
            }
        }
        Ok(())
    }

    /// Execute with fixed-width wrapping semantics and no ambient host inputs.
    pub fn execute(&self) -> Result<Execution, ValidationError> {
        self.validate()?;
        let mut registers = [0_u64; REGISTER_COUNT];
        let mut steps = 0;
        for instruction in &self.instructions {
            steps += 1;
            match *instruction {
                Instruction::MovImm { dst, imm } => registers[dst as usize] = imm,
                Instruction::Mov { dst, src } => {
                    registers[dst as usize] = registers[src as usize];
                }
                Instruction::Add { dst, src } => {
                    registers[dst as usize] =
                        registers[dst as usize].wrapping_add(registers[src as usize]);
                }
                Instruction::Sub { dst, src } => {
                    registers[dst as usize] =
                        registers[dst as usize].wrapping_sub(registers[src as usize]);
                }
                Instruction::Mul { dst, src } => {
                    registers[dst as usize] =
                        registers[dst as usize].wrapping_mul(registers[src as usize]);
                }
                Instruction::And { dst, src } => {
                    registers[dst as usize] &= registers[src as usize];
                }
                Instruction::Or { dst, src } => {
                    registers[dst as usize] |= registers[src as usize];
                }
                Instruction::Xor { dst, src } => {
                    registers[dst as usize] ^= registers[src as usize];
                }
                Instruction::Shl { dst, src } => {
                    registers[dst as usize] =
                        registers[dst as usize].wrapping_shl((registers[src as usize] & 63) as u32);
                }
                Instruction::Lshr { dst, src } => {
                    registers[dst as usize] >>= (registers[src as usize] & 63) as u32;
                }
                Instruction::Ashr { dst, src } => {
                    registers[dst as usize] = ((registers[dst as usize] as i64)
                        >> ((registers[src as usize] & 63) as u32))
                        as u64;
                }
                Instruction::Eq { dst, src } => {
                    registers[dst as usize] =
                        u64::from(registers[dst as usize] == registers[src as usize]);
                }
                Instruction::Ult { dst, src } => {
                    registers[dst as usize] =
                        u64::from(registers[dst as usize] < registers[src as usize]);
                }
                Instruction::Slt { dst, src } => {
                    registers[dst as usize] = u64::from(
                        (registers[dst as usize] as i64) < (registers[src as usize] as i64),
                    );
                }
                Instruction::Exit => break,
            }
        }
        Ok(Execution { registers, steps })
    }

    /// Stable, domain-separated byte encoding for hashing and evidence records.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ValidationError> {
        self.validate()?;
        let mut bytes = b"KALKI-APEX-BPFIR\0".to_vec();
        bytes.push(IR_VERSION);
        bytes.extend_from_slice(&(self.instructions.len() as u32).to_be_bytes());
        for instruction in &self.instructions {
            match *instruction {
                Instruction::MovImm { dst, imm } => {
                    bytes.push(0);
                    bytes.push(dst);
                    bytes.extend_from_slice(&imm.to_be_bytes());
                }
                Instruction::Mov { dst, src } => encode_regs(&mut bytes, 1, dst, src),
                Instruction::Add { dst, src } => encode_regs(&mut bytes, 2, dst, src),
                Instruction::Sub { dst, src } => encode_regs(&mut bytes, 3, dst, src),
                Instruction::Mul { dst, src } => encode_regs(&mut bytes, 4, dst, src),
                Instruction::And { dst, src } => encode_regs(&mut bytes, 5, dst, src),
                Instruction::Or { dst, src } => encode_regs(&mut bytes, 6, dst, src),
                Instruction::Xor { dst, src } => encode_regs(&mut bytes, 7, dst, src),
                Instruction::Shl { dst, src } => encode_regs(&mut bytes, 8, dst, src),
                Instruction::Lshr { dst, src } => encode_regs(&mut bytes, 9, dst, src),
                Instruction::Ashr { dst, src } => encode_regs(&mut bytes, 10, dst, src),
                Instruction::Eq { dst, src } => encode_regs(&mut bytes, 11, dst, src),
                Instruction::Ult { dst, src } => encode_regs(&mut bytes, 12, dst, src),
                Instruction::Slt { dst, src } => encode_regs(&mut bytes, 13, dst, src),
                Instruction::Exit => bytes.push(14),
            }
        }
        Ok(bytes)
    }

    /// Emit a straight-line SMT-LIB2 bit-vector transition system.
    /// The result is a query, not a solver verdict or proof certificate.
    pub fn to_smt2(&self) -> Result<String, ValidationError> {
        self.validate()?;
        let mut out = String::from("(set-logic QF_BV)\n");
        for step in 0..=self.instructions.len() {
            for reg in 0..REGISTER_COUNT {
                out.push_str(&format!("(declare-fun r{reg}_{step} () (_ BitVec 64))\n"));
            }
        }
        for reg in 0..REGISTER_COUNT {
            out.push_str(&format!("(assert (= r{reg}_0 (_ bv0 64)))\n"));
        }
        for (step, instruction) in self.instructions.iter().enumerate() {
            for reg in 0..REGISTER_COUNT {
                let current = format!("r{reg}_{step}");
                let next = format!("r{reg}_{}", step + 1);
                let expression = match instruction {
                    Instruction::MovImm { dst, imm } if usize::from(*dst) == reg => {
                        format!("(_ bv{imm} 64)")
                    }
                    Instruction::Mov { dst, src } if usize::from(*dst) == reg => {
                        format!("r{src}_{step}")
                    }
                    Instruction::Add { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvadd {current} r{src}_{step})")
                    }
                    Instruction::Sub { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvsub {current} r{src}_{step})")
                    }
                    Instruction::Mul { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvmul {current} r{src}_{step})")
                    }
                    Instruction::And { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvand {current} r{src}_{step})")
                    }
                    Instruction::Or { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvor {current} r{src}_{step})")
                    }
                    Instruction::Xor { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvxor {current} r{src}_{step})")
                    }
                    Instruction::Shl { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvshl {current} (bvand r{src}_{step} (_ bv63 64)))")
                    }
                    Instruction::Lshr { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvlshr {current} (bvand r{src}_{step} (_ bv63 64)))")
                    }
                    Instruction::Ashr { dst, src } if usize::from(*dst) == reg => {
                        format!("(bvashr {current} (bvand r{src}_{step} (_ bv63 64)))")
                    }
                    Instruction::Eq { dst, src } if usize::from(*dst) == reg => {
                        format!("(ite (= {current} r{src}_{step}) (_ bv1 64) (_ bv0 64))")
                    }
                    Instruction::Ult { dst, src } if usize::from(*dst) == reg => {
                        format!("(ite (bvult {current} r{src}_{step}) (_ bv1 64) (_ bv0 64))")
                    }
                    Instruction::Slt { dst, src } if usize::from(*dst) == reg => {
                        format!("(ite (bvslt {current} r{src}_{step}) (_ bv1 64) (_ bv0 64))")
                    }
                    _ => current.clone(),
                };
                out.push_str(&format!("(assert (= {next} {expression}))\n"));
            }
        }
        out.push_str("(check-sat)\n");
        Ok(out)
    }
}

fn encode_regs(bytes: &mut Vec<u8>, opcode: u8, dst: u8, src: u8) {
    bytes.extend_from_slice(&[opcode, dst, src]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(instructions: Vec<Instruction>) -> Program {
        Program { instructions }
    }

    #[test]
    fn arithmetic_wraps_at_64_bits() {
        let p = program(vec![
            Instruction::MovImm {
                dst: 0,
                imm: u64::MAX,
            },
            Instruction::MovImm { dst: 1, imm: 1 },
            Instruction::Add { dst: 0, src: 1 },
            Instruction::Exit,
        ]);
        assert_eq!(p.execute().unwrap().registers[0], 0);
    }

    #[test]
    fn shifts_mask_amount_to_six_bits() {
        let p = program(vec![
            Instruction::MovImm { dst: 0, imm: 1 },
            Instruction::MovImm { dst: 1, imm: 64 },
            Instruction::Shl { dst: 0, src: 1 },
            Instruction::Exit,
        ]);
        assert_eq!(p.execute().unwrap().registers[0], 1);
    }

    #[test]
    fn signed_and_unsigned_comparisons_are_distinct() {
        let p = program(vec![
            Instruction::MovImm {
                dst: 0,
                imm: 1_u64 << 63,
            },
            Instruction::MovImm { dst: 1, imm: 1 },
            Instruction::Mov { dst: 2, src: 0 },
            Instruction::Ult { dst: 2, src: 1 },
            Instruction::Slt { dst: 0, src: 1 },
            Instruction::Exit,
        ]);
        let result = p.execute().unwrap();
        assert_eq!(result.registers[2], 0);
        assert_eq!(result.registers[0], 1);
    }

    #[test]
    fn rejects_reserved_or_out_of_range_registers() {
        let p = program(vec![
            Instruction::MovImm { dst: 10, imm: 7 },
            Instruction::Exit,
        ]);
        assert_eq!(
            p.validate(),
            Err(ValidationError::InvalidRegister {
                index: 0,
                register: 10
            })
        );
    }

    #[test]
    fn rejects_missing_or_early_exit() {
        assert_eq!(
            program(vec![]).validate(),
            Err(ValidationError::EmptyProgram)
        );
        assert_eq!(
            program(vec![Instruction::Exit, Instruction::Exit]).validate(),
            Err(ValidationError::ExitNotLast { index: 0 })
        );
        assert_eq!(
            program(vec![Instruction::MovImm { dst: 0, imm: 1 }]).validate(),
            Err(ValidationError::MissingExit)
        );
    }

    #[test]
    fn canonical_encoding_is_stable_and_versioned() {
        let p = program(vec![
            Instruction::MovImm { dst: 0, imm: 42 },
            Instruction::Exit,
        ]);
        let bytes = p.canonical_bytes().unwrap();
        assert!(bytes.starts_with(b"KALKI-APEX-BPFIR\0"));
        assert_eq!(bytes, p.canonical_bytes().unwrap());
        assert_eq!(bytes[b"KALKI-APEX-BPFIR\0".len()], IR_VERSION);
    }

    #[test]
    fn smt_emitter_uses_bitvector_and_signed_operators() {
        let p = program(vec![
            Instruction::Slt { dst: 0, src: 1 },
            Instruction::Ult { dst: 2, src: 3 },
            Instruction::Exit,
        ]);
        let smt = p.to_smt2().unwrap();
        assert!(smt.contains("(bvslt r0_0 r1_0)"));
        assert!(smt.contains("(bvult r2_1 r3_1)"));
        assert!(smt.ends_with("(check-sat)\n"));
    }

    #[test]
    fn rejects_programs_over_the_instruction_budget() {
        let mut instructions = vec![Instruction::MovImm { dst: 0, imm: 0 }; MAX_INSTRUCTIONS + 1];
        instructions.push(Instruction::Exit);
        assert!(matches!(
            program(instructions).validate(),
            Err(ValidationError::TooManyInstructions { .. })
        ));
    }
}

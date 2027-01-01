use crate::protocol::canonical::{CanonicalEncode, CanonicalError};

pub fn compute_state_root<W: CanonicalEncode, A: CanonicalEncode>(
    world: &W,
    agents: &A,
) -> Result<[u8; 32], CanonicalError> {
    let world_bytes = world.canonical_encode()?;
    let agent_bytes = agents.canonical_encode()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KALKI_SIMULATION_STATE_ROOT_V1");
    hasher.update(&(world_bytes.len() as u64).to_le_bytes());
    hasher.update(&world_bytes);
    hasher.update(&(agent_bytes.len() as u64).to_le_bytes());
    hasher.update(&agent_bytes);
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::state::{AgentState, EntityState, WorldState};

    fn fixture(tick: u64) -> (WorldState, Vec<AgentState>) {
        (
            WorldState {
                tick,
                seed: [1u8; 32],
                entities: vec![EntityState {
                    id: 7,
                    x_milli: 10,
                    y_milli: 20,
                    vx_milli: 0,
                    vy_milli: 0,
                    resource_units: 50,
                }],
            },
            vec![AgentState {
                id: 1,
                x_milli: 10,
                y_milli: 20,
                energy_units: 100,
                memory_ids: vec![1, 2],
            }],
        )
    }

    #[test]
    fn identical_inputs_produce_identical_roots() {
        let (w1, a1) = fixture(42);
        let (w2, a2) = fixture(42);
        assert_eq!(
            compute_state_root(&w1, &a1).unwrap(),
            compute_state_root(&w2, &a2).unwrap()
        );
    }

    #[test]
    fn divergent_inputs_produce_different_roots() {
        let (w1, a1) = fixture(42);
        let (w2, a2) = fixture(43);
        assert_ne!(
            compute_state_root(&w1, &a1).unwrap(),
            compute_state_root(&w2, &a2).unwrap()
        );
    }
}

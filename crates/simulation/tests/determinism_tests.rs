use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use simulation::protocol::state::{AgentState, EntityState, WorldState};
use simulation::verification::state_root::compute_state_root;

fn fixture(tick: u64) -> (WorldState, Vec<AgentState>) {
    (
        WorldState {
            tick,
            seed: [0x01; 32],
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
fn determinism_tests_identical_seed_and_state_produce_identical_roots() {
    let (world_a, agents_a) = fixture(42);
    let (world_b, agents_b) = fixture(42);
    assert_eq!(
        compute_state_root(&world_a, &agents_a).unwrap(),
        compute_state_root(&world_b, &agents_b).unwrap()
    );

    let seed = [0x01; 32];
    let mut rng_a = ChaCha20Rng::from_seed(seed);
    let mut rng_b = ChaCha20Rng::from_seed(seed);
    assert_eq!(rng_a.next_u64(), rng_b.next_u64());
}

#[test]
fn determinism_tests_divergent_state_produces_different_roots() {
    let (world_a, agents_a) = fixture(42);
    let (world_b, agents_b) = fixture(43);
    assert_ne!(
        compute_state_root(&world_a, &agents_a).unwrap(),
        compute_state_root(&world_b, &agents_b).unwrap()
    );
}

use simulation::agents::memory::BoundedMemory;
use simulation::agents::retrieval::{BoundedRetriever, RetrievalResult};

#[test]
fn memory_never_exceeds_capacity_and_evicts_fifo() {
    let mut memory = BoundedMemory::<u32, 3>::new();
    assert_eq!(memory.insert(1), None);
    assert_eq!(memory.insert(2), None);
    assert_eq!(memory.insert(3), None);
    assert_eq!(memory.insert(4), Some(1));
    assert_eq!(memory.len(), 3);
    assert_eq!(memory.iter().copied().collect::<Vec<_>>(), vec![2, 3, 4]);
}

#[test]
fn retrieval_never_visits_more_than_q_max() {
    let retriever = BoundedRetriever::default();
    let mut calls = 0usize;
    let (result, stats) = retriever.query(|| {
        calls += 1;
        Some(calls)
    });
    assert_eq!(calls, 64);
    assert_eq!(stats.visits, 64);
    assert!(stats.limit_reached);
    assert!(matches!(result, RetrievalResult::Partial(_)));
}

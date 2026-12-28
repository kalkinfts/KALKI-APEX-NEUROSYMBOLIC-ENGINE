pub const Q_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetrievalResult<T> {
    Complete(Option<T>),
    Partial(Option<T>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetrievalStats {
    pub visits: usize,
    pub limit_reached: bool,
}

pub struct BoundedRetriever {
    max_visits: usize,
}

impl Default for BoundedRetriever {
    fn default() -> Self {
        Self::new(Q_MAX)
    }
}

impl BoundedRetriever {
    pub fn new(max_visits: usize) -> Self {
        Self {
            max_visits: max_visits.min(Q_MAX),
        }
    }

    /// The callback represents exactly one graph-node visit and must itself have bounded cost.
    pub fn query<T, F>(&self, mut visit: F) -> (RetrievalResult<T>, RetrievalStats)
    where
        F: FnMut() -> Option<T>,
    {
        let mut best = None;
        let mut visits = 0;
        while visits < self.max_visits {
            visits += 1;
            if let Some(candidate) = visit() {
                best = Some(candidate);
            }
            if visits == self.max_visits {
                return (
                    RetrievalResult::Partial(best),
                    RetrievalStats {
                        visits,
                        limit_reached: true,
                    },
                );
            }
        }
        (
            RetrievalResult::Complete(best),
            RetrievalStats {
                visits,
                limit_reached: false,
            },
        )
    }
}

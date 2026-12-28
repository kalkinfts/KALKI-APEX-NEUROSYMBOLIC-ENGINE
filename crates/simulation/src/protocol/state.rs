use super::canonical::{CanonicalEncode, CanonicalError, CanonicalWriter};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldState {
    pub tick: u64,
    pub seed: [u8; 32],
    pub entities: Vec<EntityState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityState {
    pub id: u64,
    pub x_milli: i64,
    pub y_milli: i64,
    pub vx_milli: i64,
    pub vy_milli: i64,
    pub resource_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentState {
    pub id: u32,
    pub x_milli: i64,
    pub y_milli: i64,
    pub energy_units: u64,
    pub memory_ids: Vec<u64>,
}

impl CanonicalEncode for WorldState {
    fn canonical_encode(&self) -> Result<Vec<u8>, CanonicalError> {
        let mut w = CanonicalWriter::new();
        w.write_raw(b"WORLD_STATE_V1")?;
        w.write_u64(self.tick)?;
        w.write_raw(&self.seed)?;
        w.write_u32(
            u32::try_from(self.entities.len()).map_err(|_| CanonicalError::LengthOverflow)?,
        )?;
        for e in &self.entities {
            w.write_u64(e.id)?;
            w.write_i64(e.x_milli)?;
            w.write_i64(e.y_milli)?;
            w.write_i64(e.vx_milli)?;
            w.write_i64(e.vy_milli)?;
            w.write_u64(e.resource_units)?;
        }
        Ok(w.finish())
    }
}

impl CanonicalEncode for Vec<AgentState> {
    fn canonical_encode(&self) -> Result<Vec<u8>, CanonicalError> {
        let mut w = CanonicalWriter::new();
        w.write_raw(b"AGENT_STATE_V1")?;
        w.write_u32(u32::try_from(self.len()).map_err(|_| CanonicalError::LengthOverflow)?)?;
        for a in self {
            w.write_u32(a.id)?;
            w.write_i64(a.x_milli)?;
            w.write_i64(a.y_milli)?;
            w.write_u64(a.energy_units)?;
            w.write_u32(
                u32::try_from(a.memory_ids.len()).map_err(|_| CanonicalError::LengthOverflow)?,
            )?;
            for id in &a.memory_ids {
                w.write_u64(*id)?;
            }
        }
        Ok(w.finish())
    }
}

//! Bounded research simulations for quantum decoherence, toric-code syndromes,
//! and single-domain LLG spin dynamics.
//!
//! These are deterministic mathematical reference models. They do not control
//! quantum hardware, model a full surface-code decoder, or predict material
//! behavior without calibrated physical parameters.

const EPS: f64 = 1.0e-10;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Complex {
    pub re: f64,
    pub im: f64,
}

impl Complex {
    pub const fn new(re: f64, im: f64) -> Self { Self { re, im } }
    pub fn conjugate(self) -> Self { Self::new(self.re, -self.im) }
    pub fn norm_squared(self) -> f64 { self.re.mul_add(self.re, self.im * self.im) }
    fn scale(self, factor: f64) -> Self { Self::new(self.re * factor, self.im * factor) }
    fn add(self, other: Self) -> Self { Self::new(self.re + other.re, self.im + other.im) }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Density2 {
    pub entries: [[Complex; 2]; 2],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumError {
    NonFinite,
    InvalidDensityMatrix,
    InvalidProbability,
    InvalidLatticeSize,
    EdgeOutOfBounds,
    InvalidSpinParameters,
    ZeroVector,
}

impl Density2 {
    pub fn new(entries: [[Complex; 2]; 2]) -> Result<Self, QuantumError> {
        let state = Self { entries };
        state.validate()?;
        Ok(state)
    }

    pub fn plus_state() -> Self {
        Self {
            entries: [
                [Complex::new(0.5, 0.0), Complex::new(0.5, 0.0)],
                [Complex::new(0.5, 0.0), Complex::new(0.5, 0.0)],
            ],
        }
    }

    pub fn validate(&self) -> Result<(), QuantumError> {
        for row in self.entries {
            for value in row {
                if !value.re.is_finite() || !value.im.is_finite() {
                    return Err(QuantumError::NonFinite);
                }
            }
        }
        let a = self.entries[0][0];
        let b = self.entries[0][1];
        let c = self.entries[1][0];
        let d = self.entries[1][1];
        if a.im.abs() > EPS || d.im.abs() > EPS
            || (b.re - c.re).abs() > EPS
            || (b.im + c.im).abs() > EPS
            || (a.re + d.re - 1.0).abs() > EPS
            || a.re < -EPS || d.re < -EPS
        {
            return Err(QuantumError::InvalidDensityMatrix);
        }
        let determinant = a.re * d.re - b.norm_squared();
        if determinant < -EPS {
            return Err(QuantumError::InvalidDensityMatrix);
        }
        Ok(())
    }

    /// Apply a single-qubit amplitude-damping channel with probability gamma.
    pub fn amplitude_damping(&self, gamma: f64) -> Result<Self, QuantumError> {
        validate_probability(gamma)?;
        let a = self.entries[0][0];
        let b = self.entries[0][1];
        let c = self.entries[1][0];
        let d = self.entries[1][1];
        let survival = (1.0 - gamma).sqrt();
        Self::new([
            [a.add(d.scale(gamma)), b.scale(survival)],
            [c.scale(survival), d.scale(1.0 - gamma)],
        ])
    }

    /// Apply pure dephasing: populations remain fixed and coherence is reduced.
    pub fn phase_damping(&self, strength: f64) -> Result<Self, QuantumError> {
        validate_probability(strength)?;
        let a = self.entries[0][0];
        let b = self.entries[0][1].scale(1.0 - strength);
        let c = self.entries[1][0].scale(1.0 - strength);
        let d = self.entries[1][1];
        Self::new([[a, b], [c, d]])
    }

    pub fn purity(&self) -> f64 {
        let a = self.entries[0][0].re;
        let d = self.entries[1][1].re;
        let b = self.entries[0][1];
        a * a + d * d + 2.0 * b.norm_squared()
    }
}

fn validate_probability(value: f64) -> Result<(), QuantumError> {
    if !value.is_finite() { return Err(QuantumError::NonFinite); }
    if !(0.0..=1.0).contains(&value) { return Err(QuantumError::InvalidProbability); }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToricSyndrome {
    pub vertex_z_checks: Vec<bool>,
    pub plaquette_x_checks: Vec<bool>,
}

#[derive(Debug, Clone)]
pub struct ToricCode {
    size: usize,
    x_errors: Vec<bool>,
    z_errors: Vec<bool>,
}

impl ToricCode {
    pub fn new(size: usize) -> Result<Self, QuantumError> {
        if !(2..=64).contains(&size) { return Err(QuantumError::InvalidLatticeSize); }
        let edge_count = 2 * size * size;
        Ok(Self {
            size,
            x_errors: vec![false; edge_count],
            z_errors: vec![false; edge_count],
        })
    }

    fn h(&self, x: usize, y: usize) -> usize { 2 * (y * self.size + x) }
    fn v(&self, x: usize, y: usize) -> usize { 2 * (y * self.size + x) + 1 }

    pub fn horizontal_edge(&self, x: usize, y: usize) -> Result<usize, QuantumError> {
        if x >= self.size || y >= self.size { return Err(QuantumError::EdgeOutOfBounds); }
        Ok(self.h(x, y))
    }

    pub fn vertical_edge(&self, x: usize, y: usize) -> Result<usize, QuantumError> {
        if x >= self.size || y >= self.size { return Err(QuantumError::EdgeOutOfBounds); }
        Ok(self.v(x, y))
    }

    pub fn apply_x_error(&mut self, edge: usize) -> Result<(), QuantumError> {
        let slot = self.x_errors.get_mut(edge).ok_or(QuantumError::EdgeOutOfBounds)?;
        *slot = !*slot;
        Ok(())
    }

    pub fn apply_z_error(&mut self, edge: usize) -> Result<(), QuantumError> {
        let slot = self.z_errors.get_mut(edge).ok_or(QuantumError::EdgeOutOfBounds)?;
        *slot = !*slot;
        Ok(())
    }

    /// Return toric-code stabilizer syndromes for X and Z error chains.
    /// This is syndrome extraction only; no decoder or logical-state simulator.
    pub fn syndrome(&self) -> ToricSyndrome {
        let n = self.size;
        let mut vertices = vec![false; n * n];
        let mut plaquettes = vec![false; n * n];
        for y in 0..n {
            for x in 0..n {
                let left = (x + n - 1) % n;
                let up = (y + n - 1) % n;
                let vertex = y * n + x;
                vertices[vertex] = self.z_errors[self.h(x, y)]
                    ^ self.z_errors[self.h(left, y)]
                    ^ self.z_errors[self.v(x, y)]
                    ^ self.z_errors[self.v(x, up)];
                plaquettes[vertex] = self.x_errors[self.h(x, y)]
                    ^ self.x_errors[self.v((x + 1) % n, y)]
                    ^ self.x_errors[self.h(x, (y + 1) % n)]
                    ^ self.x_errors[self.v(x, y)];
            }
        }
        ToricSyndrome { vertex_z_checks: vertices, plaquette_x_checks: plaquettes }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Vec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Vec3 {
    pub const fn new(x: f64, y: f64, z: f64) -> Self { Self { x, y, z } }
    fn add(self, b: Self) -> Self { Self::new(self.x + b.x, self.y + b.y, self.z + b.z) }
    fn scale(self, k: f64) -> Self { Self::new(self.x * k, self.y * k, self.z * k) }
    fn cross(self, b: Self) -> Self {
        Self::new(
            self.y * b.z - self.z * b.y,
            self.z * b.x - self.x * b.z,
            self.x * b.y - self.y * b.x,
        )
    }
    fn norm(self) -> f64 { (self.x*self.x + self.y*self.y + self.z*self.z).sqrt() }
    fn normalized(self) -> Result<Self, QuantumError> {
        let n = self.norm();
        if !n.is_finite() { return Err(QuantumError::NonFinite); }
        if n <= EPS { return Err(QuantumError::ZeroVector); }
        Ok(self.scale(1.0 / n))
    }
}

fn llg_derivative(m: Vec3, field: Vec3, alpha: f64, gamma: f64) -> Vec3 {
    let mxh = m.cross(field);
    let double_cross = m.cross(mxh);
    mxh.add(double_cross.scale(alpha)).scale(-gamma / (1.0 + alpha * alpha))
}

/// One normalized RK4 step of the single-domain Landau-Lifshitz-Gilbert model.
pub fn llg_rk4_step(
    magnetization: Vec3,
    effective_field: Vec3,
    damping: f64,
    gyromagnetic_ratio: f64,
    dt: f64,
) -> Result<Vec3, QuantumError> {
    if !damping.is_finite() || damping < 0.0
        || !gyromagnetic_ratio.is_finite() || gyromagnetic_ratio <= 0.0
        || !dt.is_finite() || dt <= 0.0
        || !effective_field.x.is_finite() || !effective_field.y.is_finite() || !effective_field.z.is_finite()
    {
        return Err(QuantumError::InvalidSpinParameters);
    }
    let m = magnetization.normalized()?;
    let k1 = llg_derivative(m, effective_field, damping, gyromagnetic_ratio);
    let k2 = llg_derivative(m.add(k1.scale(dt * 0.5)), effective_field, damping, gyromagnetic_ratio);
    let k3 = llg_derivative(m.add(k2.scale(dt * 0.5)), effective_field, damping, gyromagnetic_ratio);
    let k4 = llg_derivative(m.add(k3.scale(dt)), effective_field, damping, gyromagnetic_ratio);
    let delta = k1.add(k2.scale(2.0)).add(k3.scale(2.0)).add(k4).scale(dt / 6.0);
    m.add(delta).normalized()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amplitude_damping_preserves_density_matrix_and_relaxes_excited_population() {
        let state = Density2::new([
            [Complex::new(0.0, 0.0), Complex::new(0.0, 0.0)],
            [Complex::new(0.0, 0.0), Complex::new(1.0, 0.0)],
        ]).unwrap();
        let relaxed = state.amplitude_damping(1.0).unwrap();
        assert_eq!(relaxed.entries[0][0], Complex::new(1.0, 0.0));
        assert_eq!(relaxed.entries[1][1], Complex::new(0.0, 0.0));
        assert!((relaxed.purity() - 1.0).abs() < EPS);
    }

    #[test]
    fn phase_damping_removes_coherence_without_changing_populations() {
        let dephased = Density2::plus_state().phase_damping(1.0).unwrap();
        assert_eq!(dephased.entries[0][0], Complex::new(0.5, 0.0));
        assert_eq!(dephased.entries[1][1], Complex::new(0.5, 0.0));
        assert_eq!(dephased.entries[0][1], Complex::new(0.0, 0.0));
    }

    #[test]
    fn rejects_non_physical_density_matrix() {
        let invalid = Density2::new([
            [Complex::new(1.2, 0.0), Complex::new(0.0, 0.0)],
            [Complex::new(0.0, 0.0), Complex::new(-0.2, 0.0)],
        ]);
        assert_eq!(invalid, Err(QuantumError::InvalidDensityMatrix));
    }

    #[test]
    fn toric_code_single_x_error_produces_two_plaquette_defects() {
        let mut code = ToricCode::new(4).unwrap();
        let edge = code.horizontal_edge(1, 1).unwrap();
        code.apply_x_error(edge).unwrap();
        let syndrome = code.syndrome();
        assert_eq!(syndrome.plaquette_x_checks.iter().filter(|v| **v).count(), 2);
        assert_eq!(syndrome.vertex_z_checks.iter().filter(|v| **v).count(), 0);
    }

    #[test]
    fn toric_code_single_z_error_produces_two_vertex_defects() {
        let mut code = ToricCode::new(4).unwrap();
        let edge = code.vertical_edge(2, 1).unwrap();
        code.apply_z_error(edge).unwrap();
        let syndrome = code.syndrome();
        assert_eq!(syndrome.vertex_z_checks.iter().filter(|v| **v).count(), 2);
        assert_eq!(syndrome.plaquette_x_checks.iter().filter(|v| **v).count(), 0);
    }

    #[test]
    fn toric_code_rejects_out_of_range_edges() {
        let mut code = ToricCode::new(3).unwrap();
        assert_eq!(code.apply_x_error(100), Err(QuantumError::EdgeOutOfBounds));
    }

    #[test]
    fn llg_step_preserves_unit_magnetization_and_moves_toward_field() {
        let next = llg_rk4_step(
            Vec3::new(1.0, 0.0, 0.0),
            Vec3::new(0.0, 0.0, 1.0),
            0.2,
            1.0,
            0.01,
        ).unwrap();
        assert!((next.norm() - 1.0).abs() < EPS);
        assert!(next.z > 0.0);
    }

    #[test]
    fn llg_rejects_invalid_parameters() {
        assert_eq!(
            llg_rk4_step(Vec3::new(1.0,0.0,0.0), Vec3::new(0.0,0.0,1.0), -1.0, 1.0, 0.1),
            Err(QuantumError::InvalidSpinParameters)
        );
    }
}

struct MatrixDims {
    m: u32,
    n: u32,
    k: u32,
    _pad: u32,
};

@group(0) @binding(0) var<uniform> dims: MatrixDims;
@group(0) @binding(1) var<storage, read> mat_a: array<i32>;
@group(0) @binding(2) var<storage, read> mat_b: array<i32>;
@group(0) @binding(3) var<storage, read_write> mat_c: array<i32>;

// Return the unsigned magnitude without signed abs(), which is undefined
// for i32::MIN in several languages/APIs.
fn magnitude_i32(value: i32) -> u32 {
    let bits = bitcast<u32>(value);
    return select(bits, 0u - bits, value < 0);
}

// Exact low 64 bits of a 32x32 unsigned product using four 16-bit limbs.
// The final Q16.16 result needs product[16..48], so no native int64 is used.
fn mul_u32_wide(a: u32, b: u32) -> vec2<u32> {
    let a0 = a & 0xFFFFu;
    let a1 = a >> 16u;
    let b0 = b & 0xFFFFu;
    let b1 = b >> 16u;

    let p0 = a0 * b0;
    let p1 = a0 * b1;
    let p2 = a1 * b0;
    let p3 = a1 * b1;

    let middle = (p0 >> 16u) + (p1 & 0xFFFFu) + (p2 & 0xFFFFu);
    let low = (p0 & 0xFFFFu) | (middle << 16u);
    let high = p3 + (p1 >> 16u) + (p2 >> 16u) + (middle >> 16u);
    return vec2<u32>(low, high);
}

// Matches Rust: ((i64(a) * i64(b)) >> 16) as i32.
// Arithmetic-floor rescaling is important for negative non-integral products.
fn q16_mul_floor(a: i32, b: i32) -> i32 {
    let negative = (a < 0) != (b < 0);
    var product = mul_u32_wide(magnitude_i32(a), magnitude_i32(b));

    if (negative) {
        let old_low = product.x;
        product.x = 0u - product.x;
        product.y = ~product.y + select(0u, 1u, old_low == 0u);
    }

    let result_bits = (product.x >> 16u) | (product.y << 16u);
    return bitcast<i32>(result_bits);
}

@compute @workgroup_size(8, 8, 1)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    let row = gid.y;
    let col = gid.x;
    if (row >= dims.m || col >= dims.n) {
        return;
    }

    let out_index = row * dims.n + col;
    if (out_index >= arrayLength(&mat_c)) {
        return;
    }

    var acc: i32 = 0;
    // Canonical sequential order: no atomics, subgroup reductions or reassociation.
    for (var inner: u32 = 0u; inner < dims.k; inner = inner + 1u) {
        let a_index = row * dims.k + inner;
        let b_index = inner * dims.n + col;
        if (a_index >= arrayLength(&mat_a) || b_index >= arrayLength(&mat_b)) {
            return;
        }
        acc = acc + q16_mul_floor(mat_a[a_index], mat_b[b_index]);
    }
    mat_c[out_index] = acc;
}

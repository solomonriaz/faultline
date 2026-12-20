//! Deterministic pseudo-random number generation (`SplitMix64` + `Xoshiro256**`)
//! and reproducible seed derivation / trace hashing utilities.

/// `SplitMix64` generator used for seed expansion and `derive_seed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    /// Creates a new `SplitMix64` stream from a 64-bit seed.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the state and returns the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// Derives an independent, avalanche-mixed 64-bit child seed from a base seed and salt.
#[inline]
pub fn derive_seed(base: u64, salt: u64) -> u64 {
    let mut sm = SplitMix64::new(base ^ salt.rotate_left(17).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    sm.next_u64()
}

/// Deterministic `Xoshiro256**` PRNG seeded via `SplitMix64`.
///
/// Guarantees identical output sequences across all platforms and Rust versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rng {
    s: [u64; 4],
    seed: u64,
}

impl Rng {
    /// Initializes `Xoshiro256**` from a 64-bit seed using `SplitMix64` expansion.
    pub fn new(seed: u64) -> Self {
        let mut sm = SplitMix64::new(seed);
        let s = [sm.next_u64(), sm.next_u64(), sm.next_u64(), sm.next_u64()];
        Self { s, seed }
    }

    /// Returns the original seed used to construct this generator.
    #[inline]
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Creates a child generator deterministically derived from this generator's seed and a salt.
    #[inline]
    pub fn fork(&self, salt: u64) -> Self {
        Self::new(derive_seed(self.seed, salt))
    }

    /// Generates the next uniformly distributed 64-bit value (`Xoshiro256**`).
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = self.s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;

        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];

        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);

        result
    }

    /// Generates the next 32-bit value using the high bits (strongest statistical quality).
    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Generates a uniform value in `[0, bound)` using Lemire-style rejection sampling.
    ///
    /// Returns `0` if `bound <= 1`.
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let b = bound as u64;
        let threshold = b.wrapping_neg() % b;
        loop {
            let x = self.next_u64();
            if x >= threshold {
                return (x % b) as usize;
            }
        }
    }

    /// Generates a uniform `u64` in the inclusive range `[min, max]`.
    ///
    /// Panics if `min > max`.
    pub fn gen_range_u64(&mut self, min: u64, max: u64) -> u64 {
        assert!(min <= max, "gen_range_u64: min ({min}) > max ({max})");
        if min == max {
            return min;
        }
        let span = max - min;
        if span == u64::MAX {
            return self.next_u64();
        }
        let width = span + 1;
        let threshold = width.wrapping_neg() % width;
        loop {
            let x = self.next_u64();
            if x >= threshold {
                return min + (x % width);
            }
        }
    }

    /// Returns `true` with probability `bps / 10_000` (integer basis points for strict determinism).
    #[inline]
    pub fn gen_bool_bps(&mut self, bps: u32) -> bool {
        if bps == 0 {
            return false;
        }
        if bps >= 10_000 {
            return true;
        }
        self.next_usize(10_000) < bps as usize
    }

    /// Returns `true` with approximate probability `p` in `[0.0, 1.0]`.
    #[inline]
    pub fn gen_bool(&mut self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        let frac = (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64);
        frac < p
    }

    /// Performs an in-place Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        let len = slice.len();
        for i in (1..len).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }

    /// Picks a random element from a slice, or `None` if empty.
    pub fn pick<'a, T>(&mut self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            None
        } else {
            Some(&slice[self.next_usize(slice.len())])
        }
    }
}

/// Deterministic 64-bit FNV-1a hasher for reproducible trace fingerprinting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceHasher {
    hash: u64,
}

impl Default for TraceHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceHasher {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;

    /// Creates a new FNV-1a trace hasher.
    pub const fn new() -> Self {
        Self {
            hash: Self::OFFSET_BASIS,
        }
    }

    /// Feeds raw bytes into the hash.
    #[inline]
    pub fn update_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.hash ^= u64::from(b);
            self.hash = self.hash.wrapping_mul(Self::PRIME);
        }
    }

    /// Feeds a `u64` in little-endian order into the hash.
    #[inline]
    pub fn update_u64(&mut self, v: u64) {
        self.update_bytes(&v.to_le_bytes());
    }

    /// Feeds a UTF-8 string preceded by its length.
    #[inline]
    pub fn update_str(&mut self, s: &str) {
        self.update_u64(s.len() as u64);
        self.update_bytes(s.as_bytes());
    }

    /// Returns the finalized 64-bit digest.
    #[inline]
    pub const fn finish(self) -> u64 {
        self.hash
    }

    /// Returns the finalized digest formatted as a 16-character lowercase hex string.
    pub fn finish_hex(self) -> String {
        format!("{:016x}", self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_and_xoshiro_are_deterministic() {
        let mut a = Rng::new(42);
        let mut b = Rng::new(42);
        for _ in 0..1000 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        let mut c = Rng::new(43);
        assert_ne!(Rng::new(42).next_u64(), c.next_u64());
    }

    #[test]
    fn derive_seed_is_sensitive_to_salt() {
        let s1 = derive_seed(12345, 1);
        let s2 = derive_seed(12345, 2);
        let s3 = derive_seed(12345, 1);
        assert_eq!(s1, s3);
        assert_ne!(s1, s2);
    }

    #[test]
    fn gen_range_stays_in_bounds() {
        let mut rng = Rng::new(0xdead_beef);
        for _ in 0..5000 {
            let v = rng.gen_range_u64(150, 300);
            assert!((150..=300).contains(&v));
        }
        assert_eq!(rng.gen_range_u64(7, 7), 7);
    }

    #[test]
    fn shuffle_preserves_elements() {
        let mut rng = Rng::new(99);
        let mut items = vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        rng.shuffle(&mut items);
        assert_ne!(items, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        items.sort_unstable();
        assert_eq!(items, vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    }
}

// Copyright 2026 The Binius Developers

//! Parallel random number generation utilities.

use rand::{Rng, SeedableRng};

use crate::rayon::prelude::*;

/// Generates values in parallel from independent sequential parent RNG seed draws.
/// Each child receives its own complete seed before any parallel expansion begins.
pub fn par_rand<InnerR, T, F>(
	n: usize,
	mut rng: impl Rng,
	f: F,
) -> impl IndexedParallelIterator<Item = T>
where
	InnerR: SeedableRng,
	InnerR::Seed: Send + Sync,
	T: Send,
	F: Fn(InnerR) -> T + Sync + Send,
{
	let seeds: Vec<InnerR::Seed> = (0..n)
		.map(|_| {
			let mut seed = InnerR::Seed::default();
			rng.fill_bytes(seed.as_mut());
			seed
		})
		.collect();
	seeds
		.into_par_iter()
		.map(move |seed| f(InnerR::from_seed(seed)))
}

use std::{borrow::Borrow, fmt};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub(crate) const SEED: usize = 32;
pub(crate) const PHRASE_X: u8 = 255;
const MAX_SHARES: usize = 254;
const REDUCTION: u8 = 0x1b;

pub(crate) const LOW_THRESHOLD: &str = "the threshold is below 2";
pub(crate) const TOO_MANY_GIVEN: &str = "the shares that are given reach the threshold";
pub(crate) const ZERO_X: &str = "a share has the position 0";
pub(crate) const RESERVED_X: &str = "a new share has the position of the phrase";
pub(crate) const DUPLICATE_X: &str = "two shares have the same position";
pub(crate) const TOO_MANY_SHARES: &str = "there are more than 254 shares";
pub(crate) const BELOW_THRESHOLD: &str = "there are fewer shares than the threshold";
pub(crate) const NO_SHARES: &str = "there are no shares";
pub(crate) const MIXED_SETS: &str = "the shares are of different sets";
pub(crate) const MIXED_THRESHOLDS: &str = "the shares have different thresholds";
pub(crate) const DISAGREE: &str = "the shares do not agree";

type Secret = Zeroizing<[u8; SEED]>;

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    for _ in 0..8 {
        product ^= a & (b & 1).wrapping_neg();
        let carry = (a >> 7).wrapping_neg();
        a = (a << 1) ^ (REDUCTION & carry);
        b >>= 1;
    }
    product
}

fn inverse(a: u8) -> u8 {
    let mut result = 1;
    let mut power = a;
    for bit in 0..8 {
        if 254u8 >> bit & 1 == 1 {
            result = mul(result, power);
        }
        power = mul(power, power);
    }
    result
}

fn weights(xs: &[u8], at: u8) -> Vec<u8> {
    xs.iter()
        .enumerate()
        .map(|(place, own)| {
            let others = || {
                xs.iter()
                    .enumerate()
                    .filter(move |(other, _)| *other != place)
                    .map(|(_, x)| *x)
            };
            let above = others().fold(1, |product, x| mul(product, at ^ x));
            let below = others().fold(1, |product, x| mul(product, own ^ x));
            mul(above, inverse(below))
        })
        .collect()
}

fn interpolate(points: &[(u8, &[u8; SEED])], at: u8) -> Secret {
    let xs: Vec<u8> = points.iter().map(|(x, _)| *x).collect();
    let mut value = Zeroizing::new([0u8; SEED]);
    for (weight, (_, y)) in weights(&xs, at).into_iter().zip(points) {
        for (byte, part) in value.iter_mut().zip(y.iter()) {
            *byte ^= mul(weight, *part);
        }
    }
    value
}

fn distinct(xs: impl Iterator<Item = u8>) -> bool {
    let mut seen = [false; 256];
    for x in xs {
        #[expect(
            clippy::indexing_slicing,
            reason = "the array has 256 places, and the index is a u8"
        )]
        if std::mem::replace(&mut seen[usize::from(x)], true) {
            return false;
        }
    }
    true
}

pub(crate) struct Share {
    set: u32,
    threshold: u8,
    x: u8,
    y: Secret,
}

impl Share {
    pub(crate) fn new(set: u32, threshold: u8, x: u8, y: Secret) -> Result<Self> {
        if threshold < 2 {
            return Err(Error::SharesDoNotCombine(LOW_THRESHOLD));
        }
        if x == 0 {
            return Err(Error::SharesDoNotCombine(ZERO_X));
        }
        Ok(Self {
            set,
            threshold,
            x,
            y,
        })
    }

    pub(crate) fn set(&self) -> u32 {
        self.set
    }

    pub(crate) fn threshold(&self) -> u8 {
        self.threshold
    }

    pub(crate) fn x(&self) -> u8 {
        self.x
    }

    pub(crate) fn y(&self) -> &[u8; SEED] {
        &self.y
    }
}

impl fmt::Debug for Share {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Share")
            .field("set", &self.set)
            .field("threshold", &self.threshold)
            .field("x", &self.x)
            .finish_non_exhaustive()
    }
}

pub(crate) fn os_random(bytes: &mut [u8; SEED]) -> Result<()> {
    getrandom::fill(bytes).map_err(|source| Error::Random(Box::new(source)))
}

pub(crate) fn check_split(threshold: u8, xs: &[u8], given: &[u8]) -> Result<()> {
    let invalid = |reason| Err(Error::InvalidSplit(reason));
    let total = given.len() + xs.len();
    if threshold < 2 {
        return invalid(LOW_THRESHOLD);
    }
    if given.len() >= usize::from(threshold) {
        return invalid(TOO_MANY_GIVEN);
    }
    if given.iter().chain(xs).any(|x| *x == 0) {
        return invalid(ZERO_X);
    }
    if xs.contains(&PHRASE_X) {
        return invalid(RESERVED_X);
    }
    if total > MAX_SHARES {
        return invalid(TOO_MANY_SHARES);
    }
    if !distinct(given.iter().chain(xs).copied()) {
        return invalid(DUPLICATE_X);
    }
    if total < usize::from(threshold) {
        return invalid(BELOW_THRESHOLD);
    }
    Ok(())
}

pub(crate) fn split_with(
    seed: &[u8; SEED],
    threshold: u8,
    xs: &[u8],
    given: &[(u8, &[u8; SEED])],
    set: u32,
    mut random: impl FnMut(&mut [u8; SEED]) -> Result<()>,
) -> Result<Vec<Share>> {
    let positions: Vec<u8> = given.iter().map(|(x, _)| *x).collect();
    check_split(threshold, xs, &positions)?;
    let needed = usize::from(threshold);

    let (fresh, computed) = xs.split_at(needed - 1 - given.len());
    let mut ys = Vec::with_capacity(xs.len());
    for _ in fresh {
        let mut y = Zeroizing::new([0u8; SEED]);
        random(&mut y)?;
        ys.push(y);
    }
    let mut points: Vec<(u8, &[u8; SEED])> = Vec::with_capacity(needed);
    points.push((0, seed));
    points.extend(given.iter().copied());
    points.extend(fresh.iter().zip(&ys).map(|(x, y)| (*x, &**y)));
    let rest: Vec<Secret> = computed.iter().map(|x| interpolate(&points, *x)).collect();
    ys.extend(rest);

    Ok(xs
        .iter()
        .zip(ys)
        .map(|(x, y)| Share {
            set,
            threshold,
            x: *x,
            y,
        })
        .collect())
}

pub(crate) fn combine<S: Borrow<Share>>(shares: &[S]) -> Result<Secret> {
    let refused = |reason| Err(Error::SharesDoNotCombine(reason));
    let shares: Vec<&Share> = shares.iter().map(Borrow::borrow).collect();
    let Some(first) = shares.first() else {
        return refused(NO_SHARES);
    };
    if shares.iter().any(|share| share.set != first.set) {
        return refused(MIXED_SETS);
    }
    if shares
        .iter()
        .any(|share| share.threshold != first.threshold)
    {
        return refused(MIXED_THRESHOLDS);
    }
    if !distinct(shares.iter().map(|share| share.x)) {
        return refused(DUPLICATE_X);
    }
    let Some((used, extra)) = shares.split_at_checked(usize::from(first.threshold)) else {
        return refused(BELOW_THRESHOLD);
    };

    let points: Vec<(u8, &[u8; SEED])> = used.iter().map(|share| (share.x, &*share.y)).collect();
    let mut difference = 0;
    for share in extra {
        let expected = interpolate(&points, share.x);
        for (ours, theirs) in expected.iter().zip(share.y.iter()) {
            difference |= ours ^ theirs;
        }
    }
    if difference != 0 {
        return refused(DISAGREE);
    }
    Ok(interpolate(&points, 0))
}

#[cfg(test)]
mod tests;

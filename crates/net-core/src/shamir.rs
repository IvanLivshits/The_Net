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

    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn x(&self) -> u8 {
        self.x
    }

    #[cfg_attr(not(test), expect(dead_code))]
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

#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn split(
    seed: &[u8; SEED],
    threshold: u8,
    xs: &[u8],
    given: &[(u8, &[u8; SEED])],
    set: u32,
) -> Result<Vec<Share>> {
    split_with(seed, threshold, xs, given, set, os_random)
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
mod tests {
    use zeroize::{ZeroizeOnDrop, Zeroizing};

    use super::{
        BELOW_THRESHOLD, DISAGREE, DUPLICATE_X, LOW_THRESHOLD, MIXED_SETS, MIXED_THRESHOLDS,
        NO_SHARES, PHRASE_X, RESERVED_X, SEED, Share, TOO_MANY_GIVEN, TOO_MANY_SHARES, ZERO_X,
        combine, interpolate, inverse, mul, split, split_with, weights,
    };
    use crate::error::{Error, Result};

    const GOLDEN_1: &str = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    const GOLDEN_2: &str = "79adca1e04d0b763835730e4fe2a4d99964225f1eb3f588c6cb8df0b11c5a276";
    const GOLDEN_3: &str = "598dea3e24f09743a37710c4de0a6db9b66205d1cb1f78ac4c98ff2b31e58256";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn seed() -> [u8; SEED] {
        std::array::from_fn(|place| place as u8)
    }

    fn counting(calls: &mut usize) -> impl FnMut(&mut [u8; SEED]) -> Result<()> + '_ {
        move |bytes| {
            for (place, byte) in bytes.iter_mut().enumerate() {
                *byte = (32 + place + 32 * *calls) as u8;
            }
            *calls += 1;
            Ok(())
        }
    }

    fn fixed(
        seed: &[u8; SEED],
        threshold: u8,
        xs: &[u8],
        given: &[(u8, &[u8; SEED])],
        set: u32,
    ) -> Result<Vec<Share>> {
        split_with(seed, threshold, xs, given, set, counting(&mut 0))
    }

    fn share(set: u32, threshold: u8, x: u8, y: &[u8; SEED]) -> Share {
        Share::new(set, threshold, x, Zeroizing::new(*y)).unwrap()
    }

    fn copy(of: &Share) -> Share {
        share(of.set(), of.threshold(), of.x(), of.y())
    }

    fn slow_mul(a: u8, b: u8) -> u8 {
        let mut product = 0u16;
        for bit in 0..8 {
            if b >> bit & 1 == 1 {
                product ^= u16::from(a) << bit;
            }
        }
        for bit in (8..16).rev() {
            if product >> bit & 1 == 1 {
                product ^= 0x11b << (bit - 8);
            }
        }
        product as u8
    }

    fn split_refused(outcome: Result<Vec<Share>>, expected: &str) {
        let error = outcome.unwrap_err();
        assert!(
            matches!(error, Error::InvalidSplit(reason) if reason == expected),
            "{error}"
        );
    }

    fn combine_refused(shares: &[Share], expected: &str) {
        let error = combine(shares).unwrap_err();
        assert!(
            matches!(error, Error::SharesDoNotCombine(reason) if reason == expected),
            "{error}"
        );
    }

    fn subsets(of: usize, size: usize) -> Vec<Vec<usize>> {
        (0u32..1 << of)
            .filter(|mask| mask.count_ones() as usize == size)
            .map(|mask| (0..of).filter(|place| mask >> place & 1 == 1).collect())
            .collect()
    }

    #[test]
    fn multiplication_gives_the_known_values_of_the_aes_field() {
        assert_eq!(mul(0x53, 0xca), 0x01);
        assert_eq!(mul(0x57, 0x83), 0xc1);
        assert_eq!(mul(0x57, 0x13), 0xfe);
        assert_eq!(mul(0x02, 0x80), 0x1b);
        assert_eq!(mul(0x02, 0x87), 0x15);
        assert_eq!(mul(0xff, 0xff), 0x13);
        assert_eq!(inverse(0x53), 0xca);
        assert_eq!(inverse(0x02), 0x8d);
    }

    #[test]
    fn multiplication_is_the_product_of_polynomials_modulo_0x11b_for_each_pair() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(mul(a, b), slow_mul(a, b), "{a} {b}");
            }
        }
    }

    #[test]
    fn the_laws_of_a_field_hold_for_all_values() {
        for a in 0..=255u8 {
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
            for b in 0..=255u8 {
                let product = mul(a, b);
                assert_eq!(product, mul(b, a));
                assert_eq!(product == 0, a == 0 || b == 0);
                for c in 0..=255u8 {
                    assert_eq!(mul(product, c), mul(a, mul(b, c)));
                    assert_eq!(mul(a, b ^ c), product ^ mul(a, c));
                }
            }
        }
    }

    #[test]
    fn each_value_but_0_has_one_inverse() {
        assert_eq!(inverse(0), 0);
        assert_eq!(inverse(1), 1);
        let mut seen = [false; 256];
        for a in 1..=255u8 {
            let other = inverse(a);
            assert_eq!(mul(a, other), 1, "{a}");
            assert_eq!(inverse(other), a);
            assert!(!std::mem::replace(&mut seen[usize::from(other)], true));
        }
    }

    #[test]
    fn interpolation_gives_the_points_back_and_the_values_of_the_polynomial() {
        let line = |x: u8| mul(7, x) ^ 0x42;
        let square = |x: u8| mul(9, mul(x, x)) ^ mul(7, x) ^ 0x42;
        let at = |curve: &dyn Fn(u8) -> u8, x: u8| [curve(x); SEED];
        let (a, b, c) = (at(&square, 3), at(&square, 200), at(&square, 255));
        let points = [(3, &a), (200, &b), (255, &c)];

        for x in 0..=255u8 {
            assert_eq!(*interpolate(&points, x), at(&square, x), "{x}");
        }
        let (a, b) = (at(&line, 1), at(&line, 2));
        assert_eq!(*interpolate(&[(1, &a), (2, &b)], 0), [0x42; SEED]);
        assert_eq!(weights(&[1, 2], 1), [1, 0]);
        assert_eq!(weights(&[1, 2], 2), [0, 1]);
        assert_eq!(
            weights(&[1, 2], 0),
            [mul(2, inverse(3)), mul(1, inverse(3))]
        );
    }

    #[test]
    fn a_split_with_a_fixed_source_gives_the_golden_shares() {
        let given = [0xaa; SEED];
        let mut calls = 0;

        let shares = split_with(
            &seed(),
            3,
            &[1, 2, 3],
            &[(PHRASE_X, &given)],
            1,
            counting(&mut calls),
        )
        .unwrap();

        assert_eq!(calls, 1);
        assert_eq!(shares.len(), 3);
        for (share, x) in shares.iter().zip([1, 2, 3]) {
            assert_eq!((share.set(), share.threshold(), share.x()), (1, 3, x));
        }
        let random: Vec<u8> = (32..64).collect();
        assert_eq!(shares[0].y()[..], random[..]);
        assert_eq!(hex(shares[0].y()), GOLDEN_1);
        assert_eq!(hex(shares[1].y()), GOLDEN_2);
        assert_eq!(hex(shares[2].y()), GOLDEN_3);

        let phrase = share(1, 3, PHRASE_X, &given);
        for pair in subsets(3, 2) {
            let chosen = [
                copy(&phrase),
                copy(&shares[pair[0]]),
                copy(&shares[pair[1]]),
            ];
            assert_eq!(*combine(&chosen).unwrap(), seed());
        }
        assert_eq!(*combine(&shares).unwrap(), seed());
    }

    #[test]
    fn any_shares_at_the_threshold_restore_the_seed() {
        let secret: [u8; SEED] = std::array::from_fn(|place| (place * 37 + 11) as u8);
        let given = [0x5c; SEED];
        for threshold in [2u8, 3, 5] {
            for total in usize::from(threshold)..=10 {
                let xs: Vec<u8> = (1..total as u8).collect();
                let new = split(&secret, threshold, &xs, &[(PHRASE_X, &given)], 9).unwrap();
                assert_eq!(new.len(), total - 1);
                let mut all = vec![share(9, threshold, PHRASE_X, &given)];
                all.extend(new);

                for chosen in subsets(total, usize::from(threshold)) {
                    let picked: Vec<Share> =
                        chosen.iter().map(|place| copy(&all[*place])).collect();
                    assert_eq!(
                        *combine(&picked).unwrap(),
                        secret,
                        "{threshold} of {total}: {chosen:?}"
                    );
                }
                assert_eq!(*combine(&all).unwrap(), secret);
            }
        }
    }

    #[test]
    fn a_split_without_a_given_share_restores_the_seed_and_differs_each_time() {
        let first = split(&seed(), 3, &[1, 2, 3, 254], &[], 1).unwrap();
        let second = split(&seed(), 3, &[1, 2, 3, 254], &[], 1).unwrap();

        for chosen in subsets(4, 3) {
            let picked: Vec<Share> = chosen.iter().map(|place| copy(&first[*place])).collect();
            assert_eq!(*combine(&picked).unwrap(), seed());
        }
        assert_ne!(first[0].y(), second[0].y());
        assert_ne!(first[3].y(), second[3].y());
    }

    #[test]
    fn the_source_gives_one_random_share_for_each_free_point_and_no_more() {
        let given = [1u8; SEED];
        for (threshold, known, expected) in [
            (2u8, 0usize, 1usize),
            (2, 1, 0),
            (5, 0, 4),
            (5, 4, 0),
            (5, 2, 2),
        ] {
            let points: Vec<(u8, &[u8; SEED])> = (0..known)
                .map(|place| (200 + place as u8, &given))
                .collect();
            let mut calls = 0;

            let shares = split_with(
                &seed(),
                threshold,
                &[1, 2, 3, 4, 5, 6],
                &points,
                1,
                counting(&mut calls),
            )
            .unwrap();

            assert_eq!(calls, expected, "{threshold} {known}");
            for (place, share) in shares.iter().enumerate().take(expected) {
                let random: Vec<u8> = (0..SEED).map(|at| (32 + at + 32 * place) as u8).collect();
                assert_eq!(share.y()[..], random[..]);
            }
        }
    }

    #[test]
    fn a_source_that_fails_gives_its_error_and_no_shares() {
        let error =
            split_with(&seed(), 2, &[1, 2], &[], 1, |_| Err(Error::EchoMismatch)).unwrap_err();

        assert!(matches!(error, Error::EchoMismatch), "{error}");
    }

    #[test]
    fn one_share_of_two_fits_each_value_of_a_seed_byte() {
        let known = [0x3d; SEED];
        let mut seen = [false; 256];
        for candidate in 0..=255u8 {
            let mut secret = seed();
            secret[0] = candidate;

            let other = fixed(&secret, 2, &[2], &[(1, &known)], 1).unwrap();

            let both = [share(1, 2, 1, &known), copy(&other[0])];
            assert_eq!(*combine(&both).unwrap(), secret, "{candidate}");
            assert!(!std::mem::replace(
                &mut seen[usize::from(other[0].y()[0])],
                true
            ));
        }
        assert!(seen.iter().all(|found| *found));
    }

    #[test]
    fn fewer_shares_than_the_threshold_give_another_seed_if_they_claim_a_lower_threshold() {
        let shares = split(&seed(), 3, &[1, 2, 3], &[], 1).unwrap();

        let claimed = [share(1, 2, 1, shares[0].y()), share(1, 2, 2, shares[1].y())];

        assert_ne!(*combine(&claimed).unwrap(), seed());
    }

    #[test]
    fn a_split_refuses_parameters_that_give_no_sound_set() {
        let given = [7u8; SEED];
        let one = [(PHRASE_X, &given)];
        let two = [(PHRASE_X, &given), (200, &given)];
        let many: Vec<u8> = (1..=254).collect();

        split_refused(fixed(&seed(), 0, &[1, 2], &[], 1), LOW_THRESHOLD);
        split_refused(fixed(&seed(), 1, &[1, 2], &[], 1), LOW_THRESHOLD);
        split_refused(fixed(&seed(), 1, &[1, 2], &one, 1), LOW_THRESHOLD);
        split_refused(fixed(&seed(), 2, &[1, 2], &two, 1), TOO_MANY_GIVEN);
        split_refused(
            fixed(&seed(), 3, &[1, 2], &[one[0], two[1], (201, &given)], 1),
            TOO_MANY_GIVEN,
        );
        split_refused(fixed(&seed(), 2, &[1, 0], &[], 1), ZERO_X);
        split_refused(fixed(&seed(), 2, &[1, 2], &[(0, &given)], 1), ZERO_X);
        split_refused(fixed(&seed(), 2, &[1, PHRASE_X], &[], 1), RESERVED_X);
        split_refused(fixed(&seed(), 2, &[1, 2, 1], &[], 1), DUPLICATE_X);
        split_refused(
            fixed(&seed(), 2, &[1, 200], &[(200, &given)], 1),
            DUPLICATE_X,
        );
        split_refused(
            fixed(&seed(), 3, &[1, 2], &[(9, &given), (9, &given)], 1),
            DUPLICATE_X,
        );
        split_refused(fixed(&seed(), 2, &many, &one, 1), TOO_MANY_SHARES);
        split_refused(fixed(&seed(), 3, &[1, 2], &[], 1), BELOW_THRESHOLD);
        split_refused(fixed(&seed(), 3, &[1], &one, 1), BELOW_THRESHOLD);
        split_refused(fixed(&seed(), 3, &[], &[], 1), BELOW_THRESHOLD);

        assert_eq!(fixed(&seed(), 2, &many, &[], 1).unwrap().len(), 254);
        assert_eq!(fixed(&seed(), 2, &many[..253], &one, 1).unwrap().len(), 253);
        assert_eq!(fixed(&seed(), 3, &[1], &two, 1).unwrap().len(), 1);
        assert_eq!(
            fixed(&seed(), 255, &many, &[], 1).unwrap_err().to_string(),
            "the seed cannot be split into these shares: there are fewer shares than the threshold"
        );
    }

    #[test]
    fn a_share_needs_a_position_that_is_not_0_and_a_threshold_of_2_or_more() {
        let y = || Zeroizing::new([1u8; SEED]);

        for (threshold, x, expected) in [
            (2u8, 0u8, ZERO_X),
            (1, 1, LOW_THRESHOLD),
            (0, 1, LOW_THRESHOLD),
        ] {
            let error = Share::new(1, threshold, x, y()).unwrap_err();
            assert!(
                matches!(error, Error::SharesDoNotCombine(reason) if reason == expected),
                "{error}"
            );
        }
        let made = Share::new(7, 2, PHRASE_X, y()).unwrap();
        assert_eq!((made.set(), made.threshold(), made.x()), (7, 2, 255));
        assert_eq!(made.y(), &[1u8; SEED]);
    }

    #[test]
    fn combine_refuses_shares_that_are_not_one_sound_set() {
        let shares = fixed(&seed(), 3, &[1, 2, 3, 4], &[], 1).unwrap();
        let other_set = fixed(
            &seed(),
            3,
            &[5],
            &[(1, shares[0].y()), (2, shares[1].y())],
            2,
        )
        .unwrap();
        let other_threshold = share(1, 4, 5, &[0; SEED]);

        combine_refused(&[], NO_SHARES);
        combine_refused(&[copy(&shares[0]), copy(&shares[1])], BELOW_THRESHOLD);
        combine_refused(&[copy(&shares[0])], BELOW_THRESHOLD);
        combine_refused(
            &[copy(&shares[0]), copy(&shares[1]), copy(&other_set[0])],
            MIXED_SETS,
        );
        combine_refused(
            &[
                copy(&shares[0]),
                copy(&shares[1]),
                copy(&shares[2]),
                copy(&other_set[0]),
            ],
            MIXED_SETS,
        );
        combine_refused(
            &[copy(&shares[0]), copy(&shares[1]), copy(&other_threshold)],
            MIXED_THRESHOLDS,
        );
        combine_refused(
            &[
                copy(&shares[0]),
                copy(&shares[1]),
                copy(&shares[2]),
                copy(&other_threshold),
            ],
            MIXED_THRESHOLDS,
        );
        combine_refused(
            &[copy(&shares[0]), copy(&shares[1]), copy(&shares[0])],
            DUPLICATE_X,
        );
        combine_refused(
            &[
                copy(&shares[0]),
                copy(&shares[1]),
                copy(&shares[2]),
                copy(&shares[2]),
            ],
            DUPLICATE_X,
        );
        assert_eq!(
            combine::<Share>(&[]).unwrap_err().to_string(),
            "the shares do not combine: there are no shares"
        );
    }

    #[test]
    fn shares_of_two_sets_of_one_seed_never_combine() {
        let first = fixed(&seed(), 2, &[1, 2], &[], 1).unwrap();
        let mut calls = 5;
        let second = split_with(&seed(), 2, &[1, 2], &[], 2, counting(&mut calls)).unwrap();

        combine_refused(&[copy(&first[0]), copy(&second[1])], MIXED_SETS);
        assert_eq!(*combine(&second).unwrap(), seed());

        let relabelled = [copy(&first[0]), share(1, 2, 2, second[1].y())];
        assert_ne!(*combine(&relabelled).unwrap(), seed());
    }

    #[test]
    fn an_extra_share_must_lie_on_the_polynomial_of_the_others() {
        let shares = fixed(&seed(), 2, &[1, 2, 3, 4], &[], 1).unwrap();
        for wrong_byte in [0, SEED - 1] {
            for place in [2, 3] {
                let mut y = *shares[place].y();
                y[wrong_byte] ^= 0x01;
                let mut tampered: Vec<Share> = shares.iter().map(copy).collect();
                tampered[place] = share(1, 2, shares[place].x(), &y);

                combine_refused(&tampered, DISAGREE);
            }
        }

        let mut y = *shares[0].y();
        y[0] ^= 0x01;
        let first_wrong = [share(1, 2, 1, &y), copy(&shares[1]), copy(&shares[2])];
        combine_refused(&first_wrong, DISAGREE);
        assert_ne!(*combine(&first_wrong[..2]).unwrap(), seed());
    }

    #[test]
    fn debug_of_a_share_shows_no_y_and_an_error_holds_no_secret() {
        let shares = fixed(&seed(), 2, &[17, 2], &[], 3).unwrap();

        let shown = format!("{:?}", shares[0]);

        assert_eq!(shown, "Share { set: 3, threshold: 2, x: 17, .. }");
        assert!(!format!("{shares:?}").contains("32"), "{shares:?}");
        let error = combine(&shares[..1]).unwrap_err();
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(&hex(shares[0].y())), "{text}");
            assert!(!text.contains("32, 33"), "{text}");
        }
    }

    #[test]
    fn the_y_of_a_share_and_a_combined_seed_are_wiped_on_drop() {
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let shares = fixed(&seed(), 2, &[1, 2], &[], 1).unwrap();

        wiped_on_drop(&shares[0].y);
        wiped_on_drop(&combine(&shares).unwrap());
    }
}

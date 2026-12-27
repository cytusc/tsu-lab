//! Tsubasa baseline stream stripes. Layout and field arithmetic follow
//! tsubasa/internal/{stream/stripe,fec/block,fec/gf}.go at 09bcc544.
use crate::tsu::{invalid, put, take, uv};
use std::{collections::BTreeMap, io};

fn mul(mut x: u8, mut y: u8) -> u8 {
    let mut out = 0;
    while y != 0 {
        if y & 1 != 0 {
            out ^= x;
        }
        x = (x << 1) ^ if x & 128 != 0 { 0x1d } else { 0 };
        y >>= 1;
    }
    out
}
fn add(dst: &mut [u8], src: &[u8], scale: u8) {
    if scale == 0 {
        return;
    }
    for (a, b) in dst.iter_mut().zip(src) {
        *a ^= mul(*b, scale);
    }
}
fn coefficients(seed: u32, count: usize) -> Vec<u8> {
    const STEP: u64 = 0x9e3779b97f4a7c15;
    let mut state = u64::from(seed).wrapping_mul(STEP);
    let mut row = vec![0; count];
    for chunk in row.chunks_mut(8) {
        state = state.wrapping_add(STEP);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        for (slot, b) in chunk.iter_mut().zip((z ^ (z >> 31)).to_le_bytes()) {
            *slot = b.max(1);
        }
    }
    row
}

#[derive(Default)]
struct Stripe {
    data: BTreeMap<usize, Vec<u8>>,
    count: usize,
    whole: bool,
    repairs: Vec<(u32, Vec<u8>)>,
}
impl Stripe {
    fn recover(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let width = if self.whole { 1 } else { 2 };
        let missing: Vec<_> = (0..self.count)
            .filter(|i| !self.data.contains_key(i))
            .collect();
        let n = missing.len() * width;
        if n == 0 || self.repairs.len() < n {
            return Ok(vec![]);
        }
        if n > 32 {
            return Err(invalid());
        }
        let mut basis: Vec<Option<Vec<u8>>> = vec![None; n];
        for (seed, bytes) in &self.repairs {
            let coeff = coefficients(*seed, self.count * width);
            let mut row = Vec::with_capacity(n + bytes.len());
            for i in &missing {
                row.extend_from_slice(&coeff[i * width..(i + 1) * width]);
            }
            row.extend(bytes);
            for (&i, packet) in &self.data {
                let step = packet.len().div_ceil(width);
                for (j, part) in packet.chunks(step).enumerate() {
                    let factor = *coeff.get(i * width + j).ok_or_else(invalid)?;
                    if part.len() + 2 > bytes.len() {
                        return Err(invalid());
                    }
                    add(&mut row[n..], &(part.len() as u16).to_be_bytes(), factor);
                    add(&mut row[n + 2..], part, factor);
                }
            }
            for (i, pivot) in basis.iter().enumerate() {
                if let Some(pivot) = pivot {
                    let scale = row[i];
                    add(&mut row, pivot, scale);
                }
            }
            let Some(i) = row[..n].iter().position(|b| *b != 0) else {
                continue;
            };
            let inv = (1..=255)
                .find(|b| mul(*b, row[i]) == 1)
                .ok_or_else(invalid)?;
            for v in &mut row {
                *v = mul(*v, inv);
            }
            for pivot in basis.iter_mut().flatten() {
                let scale = pivot[i];
                add(pivot, &row, scale);
            }
            basis[i] = Some(row);
            if basis.iter().all(Option::is_some) {
                break;
            }
        }
        if basis.iter().any(Option::is_none) {
            return Ok(vec![]);
        }
        let mut recovered = vec![];
        for chunk in basis.chunks(width) {
            let mut packet = vec![];
            for row in chunk.iter().flatten() {
                let size = u16::from_be_bytes([row[n], row[n + 1]]) as usize;
                packet.extend_from_slice(row.get(n + 2..n + 2 + size).ok_or_else(invalid)?);
            }
            recovered.push(packet);
        }
        self.repairs.clear();
        Ok(recovered)
    }
}
#[derive(Default)]
pub(crate) struct Stripes(BTreeMap<u64, Stripe>);
impl Stripes {
    pub fn advance(&mut self, base: u64) {
        self.0.retain(|k, _| *k >= base)
    }
    pub fn member(&mut self, first: u64, index: u64, data: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        if first == 0 || index >= 256 || self.0.len() > 512 || data.is_empty() {
            return Err(invalid());
        }
        let stripe = self.0.entry(first).or_default();
        stripe
            .data
            .entry(index as usize)
            .or_insert_with(|| data.to_vec());
        stripe.recover()
    }
    pub fn repair(
        &mut self,
        frame: &mut &[u8],
        whole: bool,
        base: u64,
        seq: u64,
    ) -> io::Result<Vec<Vec<u8>>> {
        let first = uv(frame)?;
        let span = uv(frame)?;
        let k = uv(frame)?;
        let seed = u32::from_be_bytes(take(frame, 4)?.try_into().unwrap());
        let len = uv(frame)?;
        let payload = take(frame, len)?;
        if first < base {
            return Ok(vec![]);
        }
        if first == 0
            || first > seq
            || span > 8192
            || k == 0
            || k > 256
            || k > span + 1
            || len < 2
            || self.0.len() > 512
        {
            return Err(invalid());
        }
        let stripe = self.0.entry(first).or_default();
        if stripe.data.len() == k as usize {
            return Ok(vec![]);
        }
        if stripe.count != 0 && stripe.count != k as usize {
            return Err(invalid());
        }
        if stripe.whole != whole {
            stripe.repairs.clear();
        }
        stripe.count = k as usize;
        stripe.whole = whole;
        if stripe.repairs.len() >= 40 {
            return Err(invalid());
        }
        if !stripe.repairs.iter().any(|r| r.0 == seed) {
            stripe.repairs.push((seed, payload.to_vec()));
        }
        stripe.recover()
    }
    pub fn report(&self, out: &mut Vec<u8>, largest: u64, next: u64) {
        let mut named = self
            .0
            .iter()
            .filter(|(first, _)| **first <= largest)
            .take(33)
            .peekable();
        let mut last = None;
        let mut fields = vec![];
        let mut count = 0;
        for (&first, stripe) in named.by_ref().take(32) {
            if first < next && stripe.data.len() as u64 + first <= next && stripe.count == 0 {
                continue;
            }
            put(
                &mut fields,
                last.map_or(largest - first, |prev| first - prev),
            );
            last = Some(first);
            put(&mut fields, stripe.data.len() as u64 + 1);
            put(&mut fields, stripe.repairs.len() as u64);
            count += 1;
        }
        put(out, 2 * count + u64::from(named.peek().is_some()));
        out.extend(fields);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Go fec.NewBlock on "abc", "defghi", "jk" and the same packets split in halves.
    #[test]
    fn go_vectors() {
        for (whole, repairs) in [
            (
                true,
                vec![
                    (0, vec![0, 66, 131, 191, 1, 236, 147, 94]),
                    (885181228, vec![0, 141, 145, 24, 24, 135, 116, 195]),
                ],
            ),
            (
                false,
                vec![
                    (0, vec![0, 181, 127, 253, 46]),
                    (885181228, vec![0, 113, 89, 48, 93]),
                    (1694925799, vec![0, 102, 162, 72, 26]),
                    (167303374, vec![0, 71, 0, 117, 101]),
                ],
            ),
        ] {
            let mut stripe = Stripe {
                whole,
                repairs,
                count: 3,
                data: BTreeMap::from([(0, b"abc".to_vec())]),
            };
            assert_eq!(
                stripe.recover().unwrap(),
                vec![b"defghi".to_vec(), b"jk".to_vec()]
            );
        }
    }
    #[test]
    fn refuse_corrupt_symbol() {
        let mut stripe = Stripe {
            count: 1,
            whole: true,
            repairs: vec![(0, vec![255, 255])],
            ..Default::default()
        };
        assert!(stripe.recover().is_err());
    }
}

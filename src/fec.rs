//! Tsubasa baseline stream stripes. Layout and field arithmetic follow
//! tsubasa/internal/{stream/stripe,fec/block,fec/gf}.go at 09bcc544.
use crate::tsu::{invalid, put, take, uv};
use std::{collections::BTreeMap, io, sync::OnceLock};

const MAX_PACKETS: usize = 256;

const fn mul_slow(mut x: u8, mut y: u8) -> u8 {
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

fn gf_tables() -> &'static (Box<[[u8; 256]; 256]>, [u8; 256]) {
    static TABLES: OnceLock<(Box<[[u8; 256]; 256]>, [u8; 256])> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut mul = Box::new([[0u8; 256]; 256]);
        let mut inv = [0u8; 256];
        for a in 0..256 {
            for b in 0..256 {
                let prod = mul_slow(a as u8, b as u8);
                mul[a][b] = prod;
                if prod == 1 {
                    inv[a] = b as u8;
                }
            }
        }
        (mul, inv)
    })
}

#[inline]
fn mul(x: u8, y: u8) -> u8 {
    gf_tables().0[x as usize][y as usize]
}

#[inline]
fn inv(x: u8) -> Option<u8> {
    let v = gf_tables().1[x as usize];
    (v != 0).then_some(v)
}

fn add(dst: &mut [u8], src: &[u8], scale: u8) {
    if scale == 0 {
        return;
    }
    if scale == 1 {
        for (a, &b) in dst.iter_mut().zip(src) {
            *a ^= b;
        }
        return;
    }
    let row = &gf_tables().0[scale as usize];
    for (a, &b) in dst.iter_mut().zip(src) {
        *a ^= row[b as usize];
    }
}
fn coefficients(seed: u32, row: &mut [u8]) {
    const STEP: u64 = 0x9e3779b97f4a7c15;
    let mut state = u64::from(seed).wrapping_mul(STEP);
    for chunk in row.chunks_mut(8) {
        state = state.wrapping_add(STEP);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        for (slot, b) in chunk.iter_mut().zip((z ^ (z >> 31)).to_le_bytes()) {
            *slot = b.max(1);
        }
    }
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
        if self.repairs.is_empty() {
            return Ok(vec![]);
        }
        let width = if self.whole { 1 } else { 2 };
        let mut indices = [0; MAX_PACKETS];
        let mut missing_count = 0;
        for i in (0..self.count).filter(|i| !self.data.contains_key(i)) {
            indices[missing_count] = i;
            missing_count += 1;
        }
        let missing = &indices[..missing_count];
        let n = missing_count * width;
        if n == 0 || self.repairs.len() < n {
            return Ok(vec![]);
        }
        let mut coeff = [0; 2 * MAX_PACKETS];
        let coeff = &mut coeff[..self.count * width];
        let mut basis: Vec<Option<Vec<u8>>> = vec![None; n];
        let mut row = Vec::new();
        for (seed, bytes) in &self.repairs {
            coefficients(*seed, coeff);
            row.clear();
            row.reserve_exact(n + bytes.len());
            for i in missing {
                row.extend_from_slice(&coeff[i * width..(i + 1) * width]);
            }
            row.extend_from_slice(bytes);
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
            let inv = inv(row[i]).ok_or_else(invalid)?;
            for v in &mut row {
                *v = mul(*v, inv);
            }
            for pivot in basis.iter_mut().flatten() {
                let scale = pivot[i];
                add(pivot, &row, scale);
            }
            basis[i] = Some(std::mem::take(&mut row));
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
        while self
            .0
            .first_key_value()
            .is_some_and(|(&first, _)| first < base)
        {
            self.0.pop_first();
        }
    }
    pub fn member(&mut self, first: u64, index: u64, data: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        if first == 0 || index >= MAX_PACKETS as u64 || self.0.len() > 512 || data.is_empty() {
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
            || k > MAX_PACKETS as u64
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
        // Match the reference receiver's per-stripe limit for surplus symbols.
        if stripe.repairs.len() >= 2 * stripe.count + 8 {
            return Ok(vec![]);
        }
        if !stripe.repairs.iter().any(|r| r.0 == seed) {
            stripe.repairs.push((seed, payload.to_vec()));
        }
        stripe.recover()
    }
    pub fn report(&self, out: &mut Vec<u8>, largest: u64, next: u64) {
        let mut named = self.0.range(..=largest).take(33).peekable();
        let mut last = None;
        // Up to 32 entries and one continuation bit fit in a single varint byte.
        let count_pos = out.len();
        out.push(0);
        let mut count = 0;
        for (&first, stripe) in named.by_ref().take(32) {
            if first < next && stripe.data.len() as u64 + first <= next && stripe.count == 0 {
                continue;
            }
            put(out, last.map_or(largest - first, |prev| first - prev));
            last = Some(first);
            put(out, stripe.data.len() as u64 + 1);
            put(out, stripe.repairs.len() as u64);
            count += 1;
        }
        out[count_pos] = 2 * count + u8::from(named.peek().is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_counts_only_written_entries_and_keeps_continuation_bit() {
        let stripes = Stripes((1..=34).map(|first| (first, Stripe::default())).collect());
        let mut report = vec![13];
        stripes.report(&mut report, 33, 2);
        assert_eq!(&report[..5], &[13, 63, 31, 1, 0]);
        assert_eq!(&report[5..], &[1, 1, 0].repeat(30));

        report.clear();
        stripes.report(&mut report, 2, 2);
        assert_eq!(report, [2, 0, 1, 0]);
    }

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
                repairs: vec![repairs[0].clone(); repairs.len()],
                count: 3,
                data: BTreeMap::from([(0, b"abc".to_vec())]),
            };
            assert!(stripe.recover().unwrap().is_empty());
            stripe.repairs = repairs;
            assert_eq!(
                stripe.recover().unwrap(),
                vec![b"defghi".to_vec(), b"jk".to_vec()]
            );
        }
    }

    #[test]
    fn recover_more_than_forty_missing_symbols() {
        let packets: Vec<_> = (0..21u8).map(|byte| vec![byte, byte + 1]).collect();
        let count = packets.len();
        let mut stripes = Stripes::default();
        let mut coefficients_for_packets = [0; 42];
        for seed in 0..(2 * count + 8) as u32 {
            coefficients(seed, &mut coefficients_for_packets);
            let mut symbol = [0; 3];
            for (bytes, &factor) in packets.iter().flatten().zip(&coefficients_for_packets) {
                add(&mut symbol, &[0, 1, *bytes], factor);
            }

            let mut frame = vec![];
            put(&mut frame, 1);
            put(&mut frame, count as u64 - 1);
            put(&mut frame, count as u64);
            frame.extend(seed.to_be_bytes());
            put(&mut frame, symbol.len() as u64);
            frame.extend(symbol);
            let recovered = stripes.repair(&mut frame.as_slice(), false, 1, 22).unwrap();
            if !recovered.is_empty() {
                assert_eq!(recovered, packets);
                return;
            }
        }
        panic!("the stripe should be recoverable within the repair limit");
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

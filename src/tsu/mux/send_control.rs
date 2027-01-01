//! Per-session data congestion window and bounded, batched pacing.
//!
//! This module owns no I/O or timers. Only data admission and data transmissions
//! use the pacer; incoming packets, outgoing ACKs and reserved control traffic
//! must stay runnable while a data pacing deadline is pending.
use std::time::Duration;
use tokio::time::Instant;

const INITIAL_DATA: usize = 128;
const MIN_DATA: usize = 16;
const MAX_DATA: usize = 2048;
const CONTROL_RESERVE: usize = 64;
const INITIAL_BURST: u128 = 16;
const MAX_BURST: u128 = 128;
const QUANTUM: u128 = 8;
// Fixed-point packet credit avoids floats and retains sub-packet refill credit.
const PACKET: u128 = 1_000_000_000;
const MIN_RTT: Duration = Duration::from_millis(1);
const MAX_RTT: Duration = Duration::from_secs(60);
const MIN_PACING_DELAY: Duration = Duration::from_millis(1);

pub(super) struct SendControl {
    cwnd: usize,
    slow_start_threshold: usize,
    acknowledged_credit: usize,
    last_loss: Option<(Instant, Duration)>,
    tokens: u128,
    updated_at: Instant,
}

impl SendControl {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            cwnd: INITIAL_DATA,
            slow_start_threshold: MAX_DATA,
            acknowledged_credit: 0,
            last_loss: None,
            tokens: INITIAL_BURST * PACKET,
            updated_at: now,
        }
    }

    /// Maximum unacknowledged data packets, independent of the control reserve.
    pub(super) fn data_limit(&self) -> usize {
        self.cwnd
    }

    /// Maximum total tracked packets, including at most 64 reserved controls.
    pub(super) fn total_limit(&self) -> usize {
        self.cwnd + CONTROL_RESERVE
    }

    /// Returns `now` if a data packet can be sent, otherwise a pacing deadline.
    ///
    /// On depletion, wait for an eight-packet quantum rather than sleeping for
    /// each individual packet. The caller polls this through its outer select
    /// and rechecks it after wakeup; it must not await it inside a send helper.
    /// A readiness check does not consume credit or reserve a packet.
    pub(super) fn ready_at(&mut self, now: Instant, rtt: Duration) -> Instant {
        let rtt = bounded_rtt(rtt);
        self.refill(now, rtt);
        if self.tokens >= PACKET {
            return now;
        }
        let needed = QUANTUM * PACKET - self.tokens;
        let rate = self.cwnd as u128 * PACKET;
        // Bounds on RTT, cwnd and tokens keep this multiplication within u128.
        let nanos = (needed * rtt.as_nanos()).div_ceil(rate);
        let delay = Duration::from_nanos(nanos as u64).max(MIN_PACING_DELAY);
        // An artificially unrepresentable Instant must not panic the session.
        self.updated_at.max(now).checked_add(delay).unwrap_or(now)
    }

    /// Consume one token after a successful paced data transmission.
    ///
    /// Count retransmitted data here if the caller paces retransmissions too.
    /// Outgoing ACKs and reserved control packets do not consume these tokens.
    pub(super) fn sent(&mut self, now: Instant, rtt: Duration) {
        self.refill(now, bounded_rtt(rtt));
        self.tokens = self.tokens.saturating_sub(PACKET);
    }

    /// Grow using only newly acknowledged data packets, never duplicate ACKs.
    ///
    /// Slow start gains one packet per ACK until the first loss or the maximum
    /// window. Congestion avoidance gains one per current window of ACKs, with
    /// fractional credit retained across calls. Grouping the same ACKs into
    /// different reports therefore gives exactly the same window growth.
    pub(super) fn acknowledged(&mut self, mut packets: usize) {
        if self.cwnd < self.slow_start_threshold {
            let increase = packets.min(self.slow_start_threshold - self.cwnd);
            self.cwnd += increase;
            packets -= increase;
        }
        if self.cwnd == MAX_DATA {
            self.acknowledged_credit = 0;
            return;
        }
        self.acknowledged_credit = self.acknowledged_credit.saturating_add(packets);
        while self.cwnd < MAX_DATA && self.acknowledged_credit >= self.cwnd {
            self.acknowledged_credit -= self.cwnd;
            self.cwnd += 1;
        }
        if self.cwnd == MAX_DATA {
            self.acknowledged_credit = 0;
        }
    }

    /// Halve at most once per RTT, with a persistent sixteen-packet floor.
    ///
    /// The RTT captured at the last accepted loss defines its entire recovery
    /// interval; a later shorter sample cannot trigger another cut early.
    pub(super) fn lost(&mut self, now: Instant, rtt: Duration) {
        if self
            .last_loss
            .is_some_and(|(last, recovery)| now.saturating_duration_since(last) < recovery)
        {
            return;
        }
        let rtt = bounded_rtt(rtt);
        self.refill(now, rtt);
        self.cwnd = (self.cwnd / 2).max(MIN_DATA);
        self.slow_start_threshold = self.cwnd;
        self.acknowledged_credit = 0;
        self.last_loss = Some((now, rtt));
        // Do not mint new credit or retain a full pre-loss burst at the old rate.
        self.tokens = self.tokens.min(QUANTUM * PACKET);
    }

    // Hold one timer tick of traffic, bounded even after a long idle. The
    // sixteen-packet floor keeps slower paths batched; the larger ceiling lets
    // fast paths use the timer's 1ms grain without imposing a 16k packet/s cap.
    fn capacity(&self, rtt: Duration) -> u128 {
        let packets = (self.cwnd as u128 * MIN_PACING_DELAY.as_nanos())
            .div_ceil(rtt.as_nanos())
            .clamp(INITIAL_BURST, MAX_BURST);
        packets * PACKET
    }

    fn refill(&mut self, now: Instant, rtt: Duration) {
        let capacity = self.capacity(rtt);
        // A slower RTT can shrink capacity even without forward time. Growing
        // capacity never grants credit: only positive elapsed time can do so.
        self.tokens = self.tokens.min(capacity);
        if now <= self.updated_at {
            return;
        }
        let elapsed = now.duration_since(self.updated_at);
        self.updated_at = now;
        if elapsed >= rtt {
            // capacity <= cwnd, so one RTT always refills the bucket. This
            // shortcut also bounds arithmetic after arbitrarily long idle.
            self.tokens = capacity;
        } else {
            let added = elapsed.as_nanos() * self.cwnd as u128 * PACKET / rtt.as_nanos();
            self.tokens = (self.tokens + added).min(capacity);
        }
    }
}

fn bounded_rtt(rtt: Duration) -> Duration {
    rtt.clamp(MIN_RTT, MAX_RTT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(control: &mut SendControl, now: Instant, rtt: Duration) -> usize {
        let mut sent = 0;
        while control.ready_at(now, rtt) <= now {
            assert!(sent < MAX_BURST as usize, "unbounded immediate burst");
            control.sent(now, rtt);
            sent += 1;
        }
        sent
    }

    #[test]
    fn initial_window_and_control_reserve_are_bounded() {
        let now = Instant::now();
        let mut control = SendControl::new(now);
        assert_eq!(control.data_limit(), 128);
        assert_eq!(control.total_limit(), 192);
        for _ in 0..32 {
            control.acknowledged(usize::MAX);
            assert_eq!(control.total_limit() - control.data_limit(), 64);
            assert!(control.total_limit() <= 2112);
        }
        assert_eq!(control.data_limit(), 2048);
        assert_eq!(control.total_limit(), 2112);
    }

    #[test]
    fn slow_start_doubles_per_window_of_new_acks() {
        let mut control = SendControl::new(Instant::now());
        control.acknowledged(0);
        assert_eq!(control.data_limit(), 128);
        for expected in [256, 512, 1024, 2048] {
            control.acknowledged(control.data_limit());
            assert_eq!(control.data_limit(), expected);
        }
        control.acknowledged(usize::MAX);
        assert_eq!(control.data_limit(), 2048);
    }

    #[test]
    fn avoidance_grows_one_packet_per_window_of_new_acks() {
        let now = Instant::now();
        let mut control = SendControl::new(now);
        control.lost(now, Duration::from_millis(100));
        assert_eq!(control.data_limit(), 64);
        control.acknowledged(63);
        assert_eq!(control.data_limit(), 64);
        control.acknowledged(0);
        assert_eq!(control.data_limit(), 64);
        control.acknowledged(1);
        assert_eq!(control.data_limit(), 65);
        control.acknowledged(64);
        assert_eq!(control.data_limit(), 65);
        control.acknowledged(1);
        assert_eq!(control.data_limit(), 66);
    }

    #[test]
    fn ack_grouping_does_not_change_growth_or_credit() {
        let now = Instant::now();
        for after_loss in [false, true] {
            let mut grouped = SendControl::new(now);
            let mut individual = SendControl::new(now);
            if after_loss {
                grouped.lost(now, Duration::from_millis(100));
                individual.lost(now, Duration::from_millis(100));
            }
            for batch in [1, 7, 23, 127, 255, 511, 2048, 8192] {
                grouped.acknowledged(batch);
                for _ in 0..batch {
                    individual.acknowledged(1);
                }
                assert_eq!(grouped.data_limit(), individual.data_limit());
                assert_eq!(grouped.acknowledged_credit, individual.acknowledged_credit);
            }
        }
    }

    #[test]
    fn one_avoidance_window_gives_equal_absolute_growth() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut small = SendControl::new(now);
        let mut large = SendControl::new(now);
        large.acknowledged(128);
        small.lost(now, rtt);
        large.lost(now, rtt);
        let difference = large.data_limit() - small.data_limit();
        for _ in 0..64 {
            let small_before = small.data_limit();
            let large_before = large.data_limit();
            small.acknowledged(small_before);
            large.acknowledged(large_before);
            assert_eq!(small.data_limit(), small_before + 1);
            assert_eq!(large.data_limit(), large_before + 1);
            assert_eq!(large.data_limit() - small.data_limit(), difference);
        }
    }

    #[test]
    fn loss_cuts_once_per_original_rtt_and_clears_ack_credit() {
        let now = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut control = SendControl::new(now);
        control.lost(now, rtt);
        control.acknowledged(63);
        control.lost(now + Duration::from_millis(99), Duration::from_millis(1));
        assert_eq!(control.data_limit(), 64);
        assert_eq!(control.acknowledged_credit, 63);
        control.lost(now + rtt, rtt);
        assert_eq!(control.data_limit(), 32);
        assert_eq!(control.acknowledged_credit, 0);
        control.acknowledged(31);
        assert_eq!(control.data_limit(), 32);
        control.acknowledged(1);
        assert_eq!(control.data_limit(), 33);
    }

    #[test]
    fn repeated_loss_keeps_window_floor_and_control_reserve() {
        let mut now = Instant::now();
        let rtt = Duration::from_millis(100);
        let mut control = SendControl::new(now);
        for expected in [64, 32, 16, 16, 16, 16] {
            control.lost(now, rtt);
            assert_eq!(control.data_limit(), expected);
            assert_eq!(control.total_limit(), expected + 64);
            now += rtt;
        }
        control.acknowledged(usize::MAX);
        assert_eq!(control.data_limit(), MAX_DATA);
        assert_eq!(control.acknowledged_credit, 0);
    }

    #[test]
    fn pacer_sends_bursts_and_waits_for_a_quantum() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        assert_eq!(drain(&mut control, now, rtt), 16);
        let ready = control.ready_at(now, rtt);
        assert_eq!(ready - now, Duration::from_millis(8));
        assert_eq!(control.ready_at(now, rtt), ready);
        assert_eq!(drain(&mut control, ready, rtt), 8);
        assert_eq!(
            control.ready_at(ready, rtt) - ready,
            Duration::from_millis(8)
        );
    }

    #[test]
    fn repeated_checks_retain_fractional_credit_and_do_not_postpone_deadline() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        drain(&mut control, now, rtt);
        let ready = control.ready_at(now, rtt);
        for micros in [100, 200, 400, 500, 900] {
            assert_eq!(
                control.ready_at(now + Duration::from_micros(micros), rtt),
                ready
            );
        }
        let first_token = now + Duration::from_millis(1);
        assert_eq!(control.ready_at(first_token, rtt), first_token);
        control.sent(first_token, rtt);
        assert_eq!(control.tokens, 0);
    }

    #[test]
    fn sustained_pacing_matches_window_over_rtt() {
        let start = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(start);
        let mut now = start;
        let mut total = drain(&mut control, now, rtt);
        for _ in 0..100 {
            now = control.ready_at(now, rtt);
            total += drain(&mut control, now, rtt);
        }
        assert_eq!(now - start, Duration::from_millis(800));
        assert_eq!(total, 16 + 800);
    }

    #[test]
    fn pacing_rate_tracks_window_and_rtt() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        drain(&mut control, now, rtt);
        assert_eq!(control.ready_at(now, rtt) - now, Duration::from_millis(8));
        control.acknowledged(128);
        assert_eq!(control.ready_at(now, rtt) - now, Duration::from_millis(4));
        assert_eq!(
            control.ready_at(now, rtt * 2) - now,
            Duration::from_millis(8)
        );
        control.lost(now, rtt);
        assert_eq!(control.ready_at(now, rtt) - now, Duration::from_millis(8));
    }

    #[test]
    fn long_idle_cannot_accumulate_more_than_one_bounded_burst() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        drain(&mut control, now, rtt);
        let later = now + Duration::from_secs(365 * 24 * 60 * 60);
        assert_eq!(drain(&mut control, later, rtt), 16);
        assert_eq!(
            control.ready_at(later, rtt) - later,
            Duration::from_millis(8)
        );
        control.sent(later, rtt);
        assert_eq!(control.tokens, 0);
    }

    #[test]
    fn zero_and_extreme_rtts_produce_bounded_nonzero_waits() {
        let now = Instant::now();
        for (rtt, delay) in [
            (Duration::ZERO, Duration::from_millis(1)),
            (Duration::from_nanos(1), Duration::from_millis(1)),
            (Duration::MAX, Duration::from_millis(3750)),
        ] {
            let mut control = SendControl::new(now);
            assert_eq!(drain(&mut control, now, rtt), 16);
            assert_eq!(control.ready_at(now, rtt) - now, delay);
            let ready = control.ready_at(now, rtt);
            assert!((QUANTUM as usize..=MAX_BURST as usize).contains(&drain(
                &mut control,
                ready,
                rtt
            )));
        }
    }

    #[test]
    fn backward_time_does_not_mint_tokens_or_repeat_loss() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(later);
        drain(&mut control, later, rtt);
        assert_eq!(control.ready_at(now, rtt), later + Duration::from_millis(8));
        assert_eq!(control.tokens, 0);
        control.lost(later, rtt);
        control.lost(now, Duration::ZERO);
        assert_eq!(control.data_limit(), 64);
    }

    #[test]
    fn low_rate_capacity_stays_sixteen_even_at_max_window() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        control.acknowledged(usize::MAX);
        assert_eq!(control.capacity(rtt), 16 * PACKET);
        assert_eq!(drain(&mut control, now, rtt), 16);
        assert_eq!(drain(&mut control, now + Duration::from_secs(60), rtt), 16);
    }

    #[test]
    fn fast_path_uses_one_timer_tick_of_capacity_with_a_hard_ceiling() {
        let now = Instant::now();
        let rtt = Duration::from_millis(4);
        let mut control = SendControl::new(now);
        // 128 packets / 4ms = 32 packets per tick, but start with only 16.
        assert_eq!(control.capacity(rtt), 32 * PACKET);
        assert_eq!(drain(&mut control, now, rtt), 16);
        assert_eq!(drain(&mut control, now + Duration::from_millis(1), rtt), 32);
        control.acknowledged(usize::MAX);
        assert_eq!(control.capacity(rtt), MAX_BURST * PACKET);
        assert_eq!(
            drain(&mut control, now + Duration::from_millis(2), rtt),
            128
        );
    }

    #[test]
    fn high_rate_sustained_pacing_is_not_capped_at_sixteen_per_tick() {
        let start = Instant::now();
        let rtt = Duration::from_millis(1);
        let mut control = SendControl::new(start);
        control.acknowledged(usize::MAX);
        let mut now = start;
        let mut total = drain(&mut control, now, rtt);
        assert_eq!(total, 16);
        for _ in 0..100 {
            now = control.ready_at(now, rtt);
            assert_eq!(drain(&mut control, now, rtt), 128);
            total += 128;
        }
        assert_eq!(now - start, Duration::from_millis(100));
        assert_eq!(total, 16 + 12_800);
    }

    #[test]
    fn capacity_rounds_up_and_stays_bounded_for_all_window_and_rtt_edges() {
        let now = Instant::now();
        let mut control = SendControl::new(now);
        assert_eq!(control.capacity(Duration::from_micros(7500)), 18 * PACKET);
        for cwnd in [MIN_DATA, INITIAL_DATA, MAX_DATA] {
            control.cwnd = cwnd;
            for rtt in [
                Duration::ZERO,
                Duration::from_nanos(1),
                Duration::from_millis(1),
                Duration::from_millis(7),
                Duration::MAX,
            ] {
                let capacity = control.capacity(bounded_rtt(rtt));
                assert!((16 * PACKET..=128 * PACKET).contains(&capacity));
                assert!(capacity <= cwnd as u128 * PACKET);
            }
        }
    }

    #[test]
    fn increasing_capacity_never_mints_tokens_without_forward_time() {
        let now = Instant::now();
        let fast = Duration::from_millis(1);
        let slow = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        drain(&mut control, now, slow);
        control.acknowledged(usize::MAX);
        assert!(control.ready_at(now, fast) > now);
        assert_eq!(control.tokens, 0);
        control.ready_at(now, slow);
        control.ready_at(now, fast);
        assert_eq!(control.tokens, 0);

        let later = now + Duration::from_millis(1);
        control.ready_at(later, slow);
        let earned = control.tokens;
        assert_eq!(earned, 16 * PACKET);
        control.ready_at(later, fast);
        assert_eq!(control.tokens, earned);
        assert_eq!(drain(&mut control, later, fast), 16);
    }

    #[test]
    fn rtt_increase_clamps_credit_even_at_same_or_backward_time() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let fast = Duration::from_millis(1);
        let slow = Duration::from_millis(128);
        let mut control = SendControl::new(now);
        control.acknowledged(usize::MAX);
        control.ready_at(later, fast);
        assert_eq!(control.tokens, 128 * PACKET);
        control.ready_at(later, slow);
        assert_eq!(control.tokens, 16 * PACKET);
        control.ready_at(later, fast);
        assert_eq!(control.tokens, 16 * PACKET);
        control.ready_at(later + fast, fast);
        assert_eq!(control.tokens, 128 * PACKET);
        control.ready_at(now, slow);
        assert_eq!(control.tokens, 16 * PACKET);
        assert_eq!(control.updated_at, later + fast);
        control.ready_at(now, fast);
        assert_eq!(control.tokens, 16 * PACKET);
        assert_eq!(drain(&mut control, now, fast), 16);
        assert!(control.ready_at(now, fast) > later);
    }

    #[test]
    fn fast_path_long_idle_and_loss_keep_their_respective_burst_bounds() {
        let now = Instant::now();
        let rtt = Duration::from_millis(1);
        let mut control = SendControl::new(now);
        control.acknowledged(usize::MAX);
        drain(&mut control, now, rtt);
        let later = now + Duration::from_secs(365 * 24 * 60 * 60);
        assert_eq!(drain(&mut control, later, rtt), 128);
        let after = later + Duration::from_secs(1);
        control.ready_at(after, rtt);
        assert_eq!(control.tokens, 128 * PACKET);
        control.lost(after, rtt);
        assert_eq!(control.data_limit(), 1024);
        assert_eq!(drain(&mut control, after, rtt), 8);
        // A second notification in this RTT creates no credit and no extra cut.
        control.lost(after, rtt);
        assert_eq!(control.data_limit(), 1024);
        assert_eq!(control.tokens, 0);
        assert_eq!(
            control.ready_at(after, rtt) - after,
            Duration::from_millis(1)
        );
    }

    #[test]
    fn sent_clamps_a_smaller_capacity_before_consuming_one_token() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let mut control = SendControl::new(now);
        control.acknowledged(usize::MAX);
        control.ready_at(later, Duration::from_millis(1));
        assert_eq!(control.tokens, 128 * PACKET);
        control.sent(later, Duration::from_millis(128));
        assert_eq!(control.tokens, 15 * PACKET);
    }

    #[test]
    fn loss_does_not_create_tokens_or_preserve_an_old_full_burst() {
        let now = Instant::now();
        let rtt = Duration::from_millis(128);
        let mut full = SendControl::new(now);
        full.lost(now, rtt);
        assert_eq!(drain(&mut full, now, rtt), 8);
        let mut empty = SendControl::new(now);
        drain(&mut empty, now, rtt);
        empty.lost(now, rtt);
        assert_eq!(empty.tokens, 0);
        assert_eq!(empty.ready_at(now, rtt) - now, Duration::from_millis(16));
    }
}

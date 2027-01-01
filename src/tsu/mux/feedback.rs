//! Transport feedback timing. TALLY's second integer is a settled-number distance,
//! not a delay. The owner calls `settled` when building a report, then `sent`.
use std::{collections::VecDeque, time::Duration};
use tokio::time::Instant;

const MAX_MARKS: usize = 8192;
const MAX_DELAY: Duration = Duration::from_millis(5);
const LATE_SPAN: usize = 512;
// This single-path client budgets at most 100ms for learned reordering, below its
// 120ms minimum retransmission timeout. A repair arriving after an outage must
// not turn seconds of recovery time into seconds of future loss-report delay.
const MAX_LATENESS: Duration = Duration::from_millis(100);

pub(super) struct Feedback {
    frequency_seq: u64,
    every: u64,
    delay: Duration,
    pending: u64,
    pending_since: Option<Instant>,
    ack_due: Option<Instant>,
    last_sent: Option<Instant>,
    largest: u64,
    next: u64,
    settled: u64,
    // Increasing upper boundaries and their original arrival times. Repeated
    // packets never refresh these times, including when the connection is idle.
    marks: VecDeque<(u64, Instant)>,
    // Upstream's single-path order.lateness: maxima over this and the previous
    // 512 fresh arrivals. Initial lateness is zero; it is not derived from RTT.
    late: Duration,
    late_was: Duration,
    late_in: usize,
    tops: VecDeque<(u64, Instant)>,
    // Direct-mapped recent sequence tags avoid per-packet allocations and stop
    // duplicate packets from being learned as progressively later reordering.
    seen: Box<[u64]>,
}

impl Feedback {
    pub(super) fn new() -> Self {
        Self {
            frequency_seq: 0,
            every: 8,
            delay: MAX_DELAY,
            pending: 0,
            pending_since: None,
            ack_due: None,
            last_sent: None,
            largest: 0,
            next: 1,
            settled: 1,
            marks: VecDeque::new(),
            late: Duration::ZERO,
            late_was: Duration::ZERO,
            late_in: 0,
            tops: VecDeque::new(),
            seen: vec![0; MAX_MARKS].into_boxed_slice(),
        }
    }

    pub(super) fn configure(&mut self, seq: u64, every: u64, delay_micros: u64) {
        if seq <= self.frequency_seq {
            return;
        }
        self.frequency_seq = seq;
        self.every = every.clamp(1, 8);
        self.delay = Duration::from_micros(delay_micros.clamp(1, 5000));
        // An already promised deadline is never moved later by reconfiguration.
        if let (Some(due), Some(since)) = (self.ack_due, self.pending_since) {
            let adjusted = if self.pending >= self.every {
                since
            } else {
                since + self.delay
            };
            self.ack_due = Some(due.min(self.earliest(adjusted)));
        }
    }

    fn spacing(&self) -> Duration {
        // Honour even a peer requesting less than the normal 100us floor.
        (self.delay / 16)
            .max(Duration::from_micros(100))
            .min(self.delay)
    }

    fn earliest(&self, at: Instant) -> Instant {
        self.last_sent
            .map_or(at, |last| at.max(last + self.spacing()))
    }

    pub(super) fn received(
        &mut self,
        seq: u64,
        largest: u64,
        next: u64,
        now: Instant,
        _rtt: Duration,
    ) {
        let previous = self.largest;
        // seq=0 is an optional feedback-only notification for FEC-rebuilt data:
        // acknowledge its progress without treating repair latency as reordering.
        self.observe(seq, now);
        self.advance(largest, next, now);
        self.largest = self.largest.max(largest);
        self.next = self.next.max(next).min(self.largest.saturating_add(1));
        if self.next <= self.largest {
            let boundary = self.largest.saturating_add(1);
            if boundary > self.settled && self.marks.back().is_none_or(|&(end, _)| end < boundary) {
                let mark = (boundary, now);
                if self.marks.len() == MAX_MARKS {
                    // Coalesce only the newest record. Its later time is
                    // conservative; older records retain their original times.
                    *self.marks.back_mut().unwrap() = mark;
                } else {
                    self.marks.push_back(mark);
                }
            }
        }
        self.pending_since.get_or_insert(now);
        self.pending = self.pending.saturating_add(1);
        let urgent = self.last_sent.is_none()
            || self.next <= self.largest
            || seq <= previous
            || self.pending >= self.every;
        let due = self.earliest(if urgent { now } else { now + self.delay });
        self.ack_due = Some(self.ack_due.map_or(due, |old| old.min(due)));
    }

    fn observe(&mut self, seq: u64, now: Instant) {
        if seq == 0 || seq < self.next || seq < self.largest.saturating_sub(MAX_MARKS as u64 - 1) {
            return;
        }
        let slot = (seq % MAX_MARKS as u64) as usize;
        if self.seen[slot] == seq {
            return;
        }
        self.seen[slot] = seq;
        self.late_in += 1;
        if self.late_in == LATE_SPAN {
            self.late_was = self.late;
            self.late = Duration::ZERO;
            self.late_in = 0;
        }
        if seq > self.largest {
            if self.tops.len() == MAX_MARKS {
                self.tops.pop_front();
            }
            self.tops.push_back((seq, now));
        } else {
            // The first higher top is when this number first became missing,
            // rather than the arrival of the newest packet above the gap.
            let at = self.tops.partition_point(|&(top, _)| top <= seq);
            if let Some(&(_, first)) = self.tops.get(at) {
                let sample = now.saturating_duration_since(first).min(MAX_LATENESS);
                self.late = self.late.max(sample);
            }
        }
    }

    fn lateness(&self) -> Duration {
        self.late.max(self.late_was)
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        let settle = self
            .marks
            .front()
            .map(|&(_, at)| self.earliest(at + self.lateness()));
        match (self.ack_due, settle) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub(super) fn ready(&self, now: Instant) -> bool {
        self.deadline().is_some_and(|due| due <= now)
    }

    pub(super) fn sent(&mut self, now: Instant) {
        self.pending = 0;
        self.pending_since = None;
        self.ack_due = None;
        self.last_sent = Some(now);
    }

    pub(super) fn settled(&mut self, largest: u64, next: u64, now: Instant, _rtt: Duration) -> u64 {
        self.advance(largest, next, now);
        self.settled
    }

    fn advance(&mut self, largest: u64, next: u64, now: Instant) {
        let end = largest.saturating_add(1);
        self.settled = self.settled.max(next.min(end));
        let wait = self.lateness();
        while let Some(&(boundary, at)) = self.marks.front() {
            let due = at + wait;
            if boundary <= self.settled || due <= now {
                self.marks.pop_front();
                if due <= now {
                    self.settled = self.settled.max(boundary.min(end));
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(80);

    fn learned_reordering(now: Instant) -> Feedback {
        let mut feedback = Feedback::new();
        feedback.received(2, 2, 1, now, RTT);
        assert_eq!(feedback.settled(2, 1, now, RTT), 3);
        feedback.received(1, 2, 3, now + Duration::from_millis(10), RTT);
        assert_eq!(feedback.lateness(), Duration::from_millis(10));
        feedback.settled(2, 3, now + Duration::from_millis(10), RTT);
        feedback.sent(now + Duration::from_millis(10));
        feedback
    }

    #[test]
    fn no_observed_reordering_settles_a_gap_immediately() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(3, 3, 1, now, RTT);
        assert_eq!(feedback.lateness(), Duration::ZERO);
        assert_eq!(feedback.settled(3, 1, now, RTT), 4);
        feedback.sent(now);
        assert!(feedback.deadline().is_none());
    }

    #[test]
    fn learned_reordering_protects_three_packets_until_they_arrive() {
        let start = Instant::now();
        let mut feedback = learned_reordering(start);
        let now = start + Duration::from_millis(20);
        feedback.received(5, 5, 3, now, RTT);
        assert_eq!(feedback.settled(5, 3, now, RTT), 3);
        feedback.received(3, 5, 4, now + Duration::from_millis(1), RTT);
        assert_eq!(
            feedback.settled(5, 4, now + Duration::from_millis(1), RTT),
            4
        );
        feedback.received(4, 5, 6, now + Duration::from_millis(2), RTT);
        assert_eq!(
            feedback.settled(5, 6, now + Duration::from_millis(2), RTT),
            6
        );
        feedback.sent(now + Duration::from_millis(2));
        assert!(feedback.deadline().is_none());
    }

    #[test]
    fn persistent_gap_has_progress_and_an_independent_timer() {
        let start = Instant::now();
        let mut feedback = learned_reordering(start);
        let now = start + Duration::from_millis(20);
        feedback.received(4, 4, 3, now, RTT);
        feedback.settled(4, 3, now, RTT);
        feedback.sent(now);
        assert_eq!(feedback.deadline(), Some(now + Duration::from_millis(10)));
        feedback.received(5, 5, 3, now + Duration::from_millis(9), RTT);
        feedback.settled(5, 3, now + Duration::from_millis(9), RTT);
        feedback.sent(now + Duration::from_millis(9));
        assert!(feedback.ready(now + Duration::from_millis(10)));
        assert_eq!(
            feedback.settled(5, 3, now + Duration::from_millis(10), RTT),
            5
        );
        feedback.sent(now + Duration::from_millis(10));
        assert_eq!(feedback.deadline(), Some(now + Duration::from_millis(19)));
        assert_eq!(
            feedback.settled(5, 3, now + Duration::from_millis(19), RTT),
            6
        );
    }

    #[test]
    fn duplicate_or_already_acknowledged_packets_do_not_extend_the_gap() {
        let start = Instant::now();
        let mut feedback = learned_reordering(start);
        let now = start + Duration::from_millis(20);
        feedback.received(5, 5, 3, now, RTT);
        feedback.sent(now);
        feedback.received(5, 5, 3, now + Duration::from_millis(9), RTT);
        feedback.received(1, 5, 3, now + Duration::from_millis(9), RTT);
        feedback.sent(now + Duration::from_millis(9));
        assert_eq!(feedback.lateness(), Duration::from_millis(10));
        assert_eq!(feedback.deadline(), Some(now + Duration::from_millis(10)));
        assert_eq!(
            feedback.settled(5, 3, now + Duration::from_millis(10), RTT),
            6
        );
    }

    #[test]
    fn reordering_uses_the_first_higher_top_not_the_latest() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(3, 3, 1, now, RTT);
        feedback.received(5, 5, 1, now + Duration::from_millis(7), RTT);
        feedback.received(2, 5, 1, now + Duration::from_millis(9), RTT);
        assert_eq!(feedback.lateness(), Duration::from_millis(9));
    }

    #[test]
    fn lateness_sample_decays_after_two_fresh_arrival_spans() {
        let start = Instant::now();
        let mut feedback = learned_reordering(start);
        let now = start + Duration::from_millis(20);
        for seq in 3..=514 {
            feedback.received(seq, seq, seq + 1, now, RTT);
        }
        assert_eq!(feedback.lateness(), Duration::from_millis(10));
        for seq in 515..=1026 {
            feedback.received(seq, seq, seq + 1, now, RTT);
        }
        assert_eq!(feedback.lateness(), Duration::ZERO);
        feedback.received(1028, 1028, 1027, now, RTT);
        assert_eq!(feedback.settled(1028, 1027, now, RTT), 1029);
    }

    #[test]
    fn long_gap_is_bounded_and_fec_notification_does_not_train_lateness() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(2, 2, 1, now, RTT);
        feedback.received(0, 2, 3, now + Duration::from_secs(30), RTT);
        assert_eq!(feedback.lateness(), Duration::ZERO);
        let mut delayed = Feedback::new();
        delayed.received(2, 2, 1, now, RTT);
        delayed.received(1, 2, 3, now + Duration::from_secs(30), RTT);
        assert_eq!(delayed.lateness(), MAX_LATENESS);
        let later = now + Duration::from_secs(31);
        delayed.received(4, 4, 3, later, RTT);
        delayed.settled(4, 3, later, RTT);
        delayed.sent(later);
        assert_eq!(delayed.deadline(), Some(later + MAX_LATENESS));
        assert_eq!(delayed.settled(4, 3, later + MAX_LATENESS, RTT), 5);
    }

    #[test]
    fn tail_ack_is_not_postponed_by_later_packets() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(1, 1, 2, now, RTT);
        assert!(feedback.ready(now));
        feedback.sent(now);
        feedback.received(2, 2, 3, now + Duration::from_millis(1), RTT);
        feedback.received(3, 3, 4, now + Duration::from_millis(2), RTT);
        assert!(!feedback.ready(now + Duration::from_millis(5)));
        assert!(feedback.ready(now + Duration::from_millis(6)));
    }

    #[test]
    fn repeated_loss_reports_observe_the_spacing_floor() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(3, 3, 1, now, RTT);
        feedback.sent(now);
        feedback.received(3, 3, 1, now, RTT);
        let due = now + MAX_DELAY / 16;
        assert_eq!(feedback.deadline(), Some(due));
        assert!(!feedback.ready(due - Duration::from_nanos(1)));
        assert!(feedback.ready(due));
    }

    #[test]
    fn peer_frequency_sequence_and_bounds_are_respected() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.configure(1, 0, 0);
        assert_eq!(feedback.every, 1);
        assert_eq!(feedback.delay, Duration::from_micros(1));
        feedback.configure(1, 8, 5000);
        feedback.configure(0, 8, 5000);
        assert_eq!(feedback.every, 1);
        feedback.configure(2, u64::MAX, u64::MAX);
        assert_eq!(feedback.every, 8);
        assert_eq!(feedback.delay, MAX_DELAY);
        feedback.configure(3, 2, 1000);
        feedback.received(1, 1, 2, now, RTT);
        feedback.sent(now);
        feedback.received(2, 2, 3, now + Duration::from_micros(200), RTT);
        assert!(!feedback.ready(now + Duration::from_micros(200)));
        feedback.received(3, 3, 4, now + Duration::from_micros(400), RTT);
        assert!(feedback.ready(now + Duration::from_micros(400)));
    }

    #[test]
    fn peer_can_shorten_an_already_pending_ack_deadline() {
        let now = Instant::now();
        let mut feedback = Feedback::new();
        feedback.received(1, 1, 2, now, RTT);
        feedback.sent(now);
        feedback.received(2, 2, 3, now + Duration::from_millis(1), RTT);
        feedback.configure(1, 8, 1000);
        assert_eq!(feedback.deadline(), Some(now + Duration::from_millis(2)));
        feedback.configure(2, 8, 5000);
        assert_eq!(feedback.deadline(), Some(now + Duration::from_millis(2)));
    }

    #[test]
    fn tracking_is_bounded_and_continuous_loss_still_expires() {
        let start = Instant::now();
        let mut feedback = learned_reordering(start);
        let now = start + Duration::from_millis(20);
        let last = MAX_MARKS as u64 + 30;
        for seq in 4..=last {
            feedback.received(seq, seq, 3, now, RTT);
            assert!(feedback.marks.len() <= MAX_MARKS);
        }
        assert_eq!(feedback.tops.len(), MAX_MARKS);
        assert_eq!(feedback.seen.len(), MAX_MARKS);
        assert_eq!(feedback.settled(last, 3, now + MAX_LATENESS, RTT), last + 1);
        assert!(feedback.marks.is_empty());
    }
}

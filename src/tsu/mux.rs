//! One owner of the socket, packet sequence space, retransmissions and FEC per TCP session.
mod feedback;
mod send_control;
use super::{RECEIVE_WINDOW, RelayStream, Session, invalid, put, take, uv};
use feedback::Feedback;
use send_control::SendControl;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::poll_fn,
    io::{self, ErrorKind},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};

const MAX_STREAMS: usize = 32;
const CONNECTION_WINDOW: u64 = 32 << 20;
const IDLE: Duration = Duration::from_secs(20);
const MAX_RECV_BATCH: usize = 32;
const MAX_REUSABLE_FRAMES: usize = 64;
const MAX_RETRIES: u8 = 8;
const MAX_RETRANSMIT_BATCH: usize = 16;
const MAX_TRACKED_PACKETS: usize = 2048 + 64;

struct Rtt {
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
}

impl Rtt {
    const MIN_RTO: Duration = Duration::from_millis(120);
    const MAX_RTO: Duration = Duration::from_millis(1500);
    const INITIAL_RTO: Duration = Duration::from_millis(400);

    fn new() -> Self {
        Self {
            srtt: None,
            rttvar: Duration::ZERO,
            rto: Self::INITIAL_RTO,
        }
    }

    fn update(&mut self, sample: Duration) {
        let sample = sample.clamp(Duration::from_millis(1), Self::MAX_RTO);
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
            Some(srtt) => {
                let diff = srtt.abs_diff(sample);
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = Some((srtt * 7 + sample) / 8);
            }
        }
        let srtt = self.srtt.unwrap();
        let raw = srtt + (self.rttvar * 4).max(Duration::from_millis(20));
        self.rto = raw.clamp(Self::MIN_RTO, Self::MAX_RTO);
    }

    fn rto(&self) -> Duration {
        self.rto
    }
}

struct PendingPacket {
    bytes: Vec<u8>,
    sent_at: Instant,
    retransmit_at: Instant,
    retries: u8,
    data: bool,
}

impl PendingPacket {
    fn expedite(&mut self, now: Instant, rtt: Duration) {
        let grace = (rtt / 8).clamp(Duration::from_millis(2), Duration::from_millis(25));
        self.retransmit_at = self.retransmit_at.min((self.sent_at + grace).max(now));
    }
}

// Require advancing evidence, not copies of one ACK, before repairing a hole.
#[derive(Default)]
struct GapLoss {
    cutoff: u64,
    top: u64,
    reports: u8,
    repaired: bool,
}

impl GapLoss {
    fn observe(&mut self, top: u64, cutoff: u64) -> Option<u64> {
        if cutoff < self.cutoff {
            return None; // Delayed feedback cannot reopen an old loss episode.
        }
        if cutoff != self.cutoff {
            *self = Self {
                cutoff,
                ..Self::default()
            };
        }
        if top <= cutoff || top <= self.top {
            return None;
        }
        self.top = top;
        self.reports = self.reports.saturating_add(1);
        if self.reports >= 3 && !self.repaired {
            self.repaired = true;
            Some(cutoff)
        } else {
            None
        }
    }
}

fn tally_edges(p: &mut &[u8], sent: u64) -> io::Result<(u64, u64)> {
    let top = uv(p)?;
    let settled_gap = uv(p)?;
    let gap = uv(p)?;
    if top > sent || top == u64::MAX || settled_gap > top + 1 || gap > top + 1 {
        return Err(invalid());
    }
    Ok((top, top + 1 - gap))
}

pub(super) struct Channel {
    pub tx: mpsc::Sender<Request>,
    slots: std::sync::Arc<Semaphore>,
}

impl Channel {
    pub fn new() -> (Self, mpsc::Receiver<Request>) {
        let (tx, rx) = mpsc::channel(MAX_STREAMS);
        let slots = std::sync::Arc::new(Semaphore::new(MAX_STREAMS));
        (Self { tx, slots }, rx)
    }

    pub fn reserve(&self) -> Option<OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().ok()
    }
}

pub(super) struct Request {
    pub slot: OwnedSemaphorePermit,
    pub addr: String,
    pub reply: oneshot::Sender<RelayStream>,
}

struct Flow {
    _slot: OwnedSemaphorePermit,
    id: u64,
    pipe: DuplexStream,
    cancel: Option<oneshot::Receiver<()>>,
    sent: u64,
    credit: u64,
    told: bool,
    eof: bool,
    received: u64,
    high: u64,
    window: u64,
    parts: BTreeMap<u64, Vec<u8>>,
    fin_at: Option<u64>,
    remote_eof: bool,
}

impl Flow {
    fn new(id: u64, credit: u64, slot: OwnedSemaphorePermit) -> (Self, RelayStream) {
        let (local, pipe) = tokio::io::duplex(1024 * 1024);
        let (cancel, wait) = oneshot::channel();
        let stream = RelayStream {
            pipe: local,
            cancel: Some(cancel),
            read_eof: false,
            write_shutdown: false,
        };
        let flow = Self {
            _slot: slot,
            id,
            pipe,
            cancel: Some(wait),
            sent: 0,
            credit,
            told: false,
            eof: false,
            received: 0,
            high: 0,
            window: RECEIVE_WINDOW,
            parts: BTreeMap::new(),
            fin_at: None,
            remote_eof: false,
        };
        (flow, stream)
    }

    fn receive(&mut self, off: u64, data: &[u8], fin: bool) -> io::Result<()> {
        let end = off.checked_add(data.len() as u64).ok_or_else(invalid)?;
        if end > self.window
            || self.fin_at.is_some_and(|limit| end > limit)
            || (fin && (end < self.high || self.fin_at.is_some_and(|n| n != end)))
        {
            return Err(invalid());
        }
        if fin {
            self.fin_at = Some(end);
        }
        if end > self.received && !data.is_empty() {
            if self.parts.len() >= 8192 && !self.parts.contains_key(&off) {
                return Err(invalid());
            }
            self.high = self.high.max(end);
            let part = self.parts.entry(off).or_default();
            if data.len() > part.len() {
                part.extend_from_slice(&data[part.len()..]);
            }
        }
        Ok(())
    }

    // Never await an individual reader in the socket loop. An unread response
    // stops earning credit for this stream while other streams continue.
    fn poll_io(&mut self, cx: &mut Context<'_>, input: &mut [u8], available: u64) -> Poll<Event> {
        if let Some(cancel) = &mut self.cancel {
            match Pin::new(cancel).poll(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Event::Reset),
                Poll::Ready(Err(_)) => self.cancel = None,
                Poll::Pending => {}
            }
        }
        // Go may retransmit the same bytes on different frame boundaries.
        // Consume only the suffix not yet written to this stream's pipe.
        let mut delivered = 0;
        while let Some((&off, data)) = self.parts.first_key_value() {
            if off > self.received {
                break;
            }
            let skip = (self.received - off) as usize;
            if skip >= data.len() {
                self.parts.pop_first();
                continue;
            }
            match Pin::new(&mut self.pipe).poll_write(cx, &data[skip..]) {
                Poll::Ready(Ok(0) | Err(_)) => return Poll::Ready(Event::Reset),
                Poll::Ready(Ok(n)) => {
                    self.received += n as u64;
                    delivered = n as u64;
                    if skip + n == data.len() {
                        self.parts.pop_first();
                    }
                }
                Poll::Pending => {}
            }
            break;
        }
        if !self.remote_eof && self.fin_at == Some(self.received) {
            match Pin::new(&mut self.pipe).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    self.remote_eof = true;
                    self.parts.clear();
                    return Poll::Ready(Event::Delivered(delivered));
                }
                Poll::Ready(Err(_)) => return Poll::Ready(Event::Reset),
                Poll::Pending => {}
            }
        }
        if delivered > 0 {
            return Poll::Ready(Event::Delivered(delivered));
        }
        let size = self
            .credit
            .saturating_sub(self.sent)
            .min(available)
            .min(input.len() as u64) as usize;
        if size != 0 && !self.eof {
            let mut read = ReadBuf::new(&mut input[..size]);
            match Pin::new(&mut self.pipe).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => return Poll::Ready(Event::Send(read.filled().len())),
                Poll::Ready(Err(_)) => return Poll::Ready(Event::Reset),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }
}

enum Event {
    Send(usize),
    Delivered(u64),
    Reset,
}

struct Streams {
    flows: VecDeque<Flow>,
    next_id: u64,
    initial_credit: u64,
    credit: u64,
    told: bool,
    sent: u64,
    consumed: u64,
    window: u64,
}

impl Streams {
    fn new() -> Self {
        Self {
            flows: VecDeque::new(),
            next_id: 1,
            initial_credit: 8 << 20,
            credit: 32 << 20,
            told: false,
            sent: 0,
            consumed: 0,
            window: CONNECTION_WINDOW,
        }
    }

    fn open(&mut self, addr: &str, slot: OwnedSemaphorePermit, frame: &mut Vec<u8>) -> RelayStream {
        let id = self.next_id;
        self.next_id += 2;
        if id == 1 {
            frame.push(14);
            put(frame, RECEIVE_WINDOW);
            put(frame, CONNECTION_WINDOW);
        }
        frame.push(5);
        put(frame, id);
        frame.push(addr.len() as u8);
        frame.extend_from_slice(addr.as_bytes());
        let (flow, stream) = Flow::new(id, self.initial_credit, slot);
        self.flows.push_back(flow);
        stream
    }

    fn poll(&mut self, cx: &mut Context<'_>, input: &mut [u8], writable: bool) -> Poll<Event> {
        let available = if writable {
            self.credit.saturating_sub(self.sent)
        } else {
            0
        };
        for _ in 0..self.flows.len() {
            self.flows.rotate_left(1);
            let flow = self.flows.front_mut().unwrap();
            if let Poll::Ready(event) = flow.poll_io(cx, input, available) {
                return Poll::Ready(event);
            }
        }
        Poll::Pending
    }

    fn handle(&mut self, event: Event, input: &[u8], frame: &mut Vec<u8>) {
        let flow = self.flows.front_mut().unwrap();
        match event {
            Event::Reset => {
                frame.push(4);
                put(frame, flow.id);
                frame.push(4);
                self.consumed += flow.high - flow.received;
                self.flows.pop_front();
            }
            Event::Send(size) => {
                flow.eof = size == 0;
                frame.extend([1, flow.eof as u8]);
                put(frame, flow.id);
                put(frame, flow.sent);
                put(frame, size as u64);
                frame.extend_from_slice(&input[..size]);
                self.sent += size as u64;
                flow.sent += size as u64;
            }
            Event::Delivered(size) => {
                self.consumed += size;
                if !flow.remote_eof && flow.received + RECEIVE_WINDOW / 2 > flow.window {
                    flow.window = flow.received + RECEIVE_WINDOW;
                    frame.push(3);
                    put(frame, flow.id);
                    put(frame, flow.window);
                }
            }
        }
    }

    fn update_window(&mut self, frame: &mut Vec<u8>) {
        if self.consumed > self.window - CONNECTION_WINDOW + RECEIVE_WINDOW / 2 {
            self.window = self.consumed + CONNECTION_WINDOW;
            frame.extend([3, 0]);
            put(frame, self.window);
        }
    }

    fn process(&mut self, kind: u8, p: &mut &[u8]) -> io::Result<()> {
        match kind {
            1 => {
                let fin = take(p, 1)?[0] & 1 != 0;
                let id = uv(p)?;
                let off = uv(p)?;
                let len = uv(p)?;
                let data = take(p, len)?;
                if let Some(flow) = self.flows.iter_mut().find(|s| s.id == id) {
                    flow.receive(off, data, fin)?;
                }
            }
            3 => {
                let id = uv(p)?;
                let max = uv(p)?;
                if id == 0 {
                    self.credit = self.credit.max(max);
                    self.told = true;
                } else if let Some(flow) = self.flows.iter_mut().find(|s| s.id == id) {
                    flow.credit = if flow.told { flow.credit.max(max) } else { max };
                    flow.told = true;
                }
            }
            4 => {
                let id = uv(p)?;
                take(p, 1)?;
                if let Some(index) = self.flows.iter().position(|s| s.id == id) {
                    let flow = self.flows.remove(index).unwrap();
                    self.consumed += flow.high - flow.received;
                }
            }
            14 => {
                self.initial_credit = uv(p)?;
                let credit = uv(p)?;
                if !self.told {
                    self.credit = credit;
                }
                for flow in &mut self.flows {
                    if !flow.told {
                        flow.credit = self.initial_credit;
                    }
                }
            }
            _ => return Err(invalid()),
        }
        Ok(())
    }
}

impl Session {
    pub(super) async fn relay(&mut self, mut requests: mpsc::Receiver<Request>) -> io::Result<()> {
        let mut streams = Streams::new();
        let mut pending: BTreeMap<u64, PendingPacket> = BTreeMap::new();
        let mut pending_data = 0usize;
        let mut rtt = Rtt::new();
        let mut control = SendControl::new(Instant::now());
        let mut gap_loss = GapLoss::default();
        let mut feedback = Feedback::new();
        let mut sent_since_yield = 0usize;
        let mut pn = 0u64;
        let mut next = 1u64;
        let mut input = [0; 1200];
        let mut wire = [0; 4096];
        let mut seen = BTreeSet::new();
        let mut stripes = crate::fec::Stripes::default();
        let mut largest = 0u64;
        let mut base = 1u64;
        let mut timer = Instant::now() + rtt.rto();
        let mut recovered: Vec<Vec<u8>> = Vec::new();
        let mut report = Vec::new();
        let mut ack = Vec::new();
        // Pool acknowledged frame buffers per session to avoid per-packet allocations under load.
        let mut reusable_frames: Vec<Vec<u8>> = Vec::new();
        let mut accepting = true;
        let mut frame = Vec::with_capacity(1280);
        let mut idle_since = None;
        loop {
            streams.flows.retain(|s| !(s.remote_eof && s.eof));
            let idle = streams.flows.is_empty() && pending.is_empty();
            if idle && !accepting && feedback.deadline().is_none() {
                return Ok(());
            }
            // Peer keepalives must not pin an unused local session indefinitely.
            let deadline = if idle {
                *idle_since.get_or_insert_with(Instant::now) + IDLE
            } else {
                idle_since = None;
                Instant::now() + Duration::from_secs(120)
            };
            let mut opened = None;
            let now = Instant::now();
            let pacing_rtt = rtt.srtt.unwrap_or(Duration::from_millis(100));
            let paced_at = control.ready_at(now, pacing_rtt);
            let data_writable =
                pending_data < control.data_limit() && pending.len() < MAX_TRACKED_PACKETS;
            // A reduced data window must not withdraw the reserved control channel
            // from data that was already in flight before congestion was observed.
            let control_writable = pending.len().saturating_sub(pending_data)
                < control.total_limit() - control.data_limit()
                && pending.len() < MAX_TRACKED_PACKETS;
            let ack_deadline = feedback.deadline();
            let mut sent_data = false;
            frame.clear();
            tokio::select! {
                request = requests.recv(), if accepting && streams.flows.len() < MAX_STREAMS && control_writable => {
                    let Some(request) = request else {
                        accepting = false;
                        continue;
                    };
                    if request.reply.is_closed() {
                        continue;
                    }
                    let stream = streams.open(&request.addr, request.slot, &mut frame);
                    opened = Some((request.reply, stream));
                }
                event = poll_fn(|cx| streams.poll(cx, &mut input, data_writable && paced_at <= now)), if !streams.flows.is_empty() && control_writable => {
                    sent_data = matches!(event, Event::Send(size) if size > 0);
                    streams.handle(event, &input, &mut frame);
                }
                _ = tokio::time::sleep_until(paced_at), if !streams.flows.is_empty() && data_writable && paced_at > now => {}
                _ = tokio::time::sleep_until(ack_deadline.unwrap_or(deadline)), if ack_deadline.is_some() => {}
                _ = tokio::time::sleep_until(timer), if !pending.is_empty() => {
                    let now = Instant::now();
                    let mut sent = 0usize;
                    let mut next_deadline: Option<Instant> = None;
                    for pkt in pending.values_mut() {
                        if pkt.data && pkt.retransmit_at <= now {
                            let ready = control.ready_at(now, pacing_rtt);
                            if ready > now {
                                pkt.retransmit_at = ready;
                            }
                        }
                        if pkt.retransmit_at <= now && sent < MAX_RETRANSMIT_BATCH {
                            if pkt.retries >= MAX_RETRIES {
                                return Err(ErrorKind::TimedOut.into());
                            }
                            self.send(&pkt.bytes).await?;
                            if pkt.data {
                                control.lost(now, pacing_rtt);
                                control.sent(now, pacing_rtt);
                            }
                            pkt.retries += 1;
                            let backoff =
                                (rtt.rto() * (1u32 << pkt.retries.min(3))).min(Rtt::MAX_RTO);
                            pkt.retransmit_at = now + backoff;
                            sent += 1;
                        }
                        next_deadline = Some(match next_deadline {
                            Some(cur) => cur.min(pkt.retransmit_at),
                            None => pkt.retransmit_at,
                        });
                    }
                    timer = next_deadline.unwrap_or(now + rtt.rto());
                }
                _ = tokio::time::sleep_until(deadline) => {
                    if idle {
                        requests.close();
                        if requests.is_empty() {
                            return Ok(());
                        }
                    } else {
                        return Err(ErrorKind::TimedOut.into());
                    }
                }
                size = self.socket.recv(&mut wire) => {
                    let mut next_size = size?;
                    let mut handled = 0;
                    loop {
                        if let Some(mut p) = self.open(&mut wire[..next_size]) {
                            if p.first() == Some(&0) {
                                p = &p[1..];
                                let len = uv(&mut p)?;
                                let mut feedback = take(&mut p, len)?;
                                if feedback.first() == Some(&15) {
                                    return Err(invalid());
                                }
                                if feedback.first() == Some(&13) {
                                    feedback = &feedback[1..];
                                    let (top, cutoff) = tally_edges(&mut feedback, pn)?;
                                    let before = pending.len();
                                    let now = Instant::now();
                                    let mut rtt_sample: Option<Duration> = None;
                                    let mut acknowledged_data = 0;
                                    while pending.first_key_value().is_some_and(|(&seq, _)| seq < cutoff) {
                                        let (_, pkt) = pending.pop_first().unwrap();
                                        acknowledged_data += usize::from(pkt.data);
                                        // Karn's algorithm: only sample RTT from non-retransmitted packets.
                                        if pkt.retries == 0 {
                                            rtt_sample = Some(now.saturating_duration_since(pkt.sent_at));
                                        }
                                        if reusable_frames.len() < MAX_REUSABLE_FRAMES {
                                            reusable_frames.push(pkt.bytes);
                                        }
                                    }
                                    pending_data -= acknowledged_data;
                                    control.acknowledged(acknowledged_data);
                                    if let Some(sample) = rtt_sample {
                                        rtt.update(sample);
                                    }
                                    if let Some(missing) = gap_loss.observe(top, cutoff)
                                        && let Some(pkt) = pending.get_mut(&missing)
                                        && pkt.retries == 0
                                    {
                                        // Keep a young hole scheduled even when no further ACK arrives.
                                        // The timer path applies the same pacing budget as other recovery.
                                        pkt.expedite(now, pacing_rtt);
                                        timer = timer.min(pkt.retransmit_at);
                                    }
                                    if pending.len() < before {
                                        timer = pending
                                            .values()
                                            .map(|pkt| pkt.retransmit_at)
                                            .min()
                                            .unwrap_or(now + rtt.rto());
                                    }
                                }
                            }
                            if !p.is_empty() {
                                // Borrow the incoming plaintext. Only FEC recovery enqueues owned packets.
                                let mut incoming = Some(p);
                                loop {
                                    let rebuilt;
                                    let recovered_packet = incoming.is_none();
                                    let packet = if let Some(packet) = incoming.take() {
                                        packet
                                    } else if let Some(packet) = recovered.pop() {
                                        rebuilt = packet;
                                        rebuilt.as_slice()
                                    } else {
                                        break;
                                    };
                                    let mut p = packet;
                                    let seq = uv(&mut p)?;
                                    let below = uv(&mut p)?;
                                    if seq == 0 || seq > next + 8192 || below > seq {
                                        continue;
                                    }
                                    largest = largest.max(seq);
                                    base = base.max(seq - below);
                                    stripes.advance(base);
                                    next = next.max(base);
                                    if seq < next || !seen.insert(seq) {
                                        feedback.received(if recovered_packet { 0 } else { seq }, largest, next, Instant::now(), pacing_rtt);
                                        continue;
                                    }
                                    while !p.is_empty() {
                                        match take(&mut p, 1)?[0] {
                                            ty @ (1 | 3 | 4 | 14) => streams.process(ty, &mut p)?,
                                            6 => {}
                                            9 => {
                                                let seq = uv(&mut p)?;
                                                let every = uv(&mut p)?;
                                                let delay_micros = uv(&mut p)?;
                                                feedback.configure(seq, every, delay_micros);
                                            }
                                            11 => {
                                                let index = uv(&mut p)?;
                                                let delta = uv(&mut p)?;
                                                let first = seq.checked_sub(delta).ok_or_else(invalid)?;
                                                if first >= base {
                                                    recovered.extend(stripes.member(first, index, packet)?);
                                                }
                                            }
                                            kind @ (7 | 20) => recovered.extend(stripes.repair(&mut p, kind == 20, base, seq)?),
                                            _ => return Err(invalid()),
                                        }
                                    }
                                    while let Some(seq) = seen.first().copied().filter(|seq| *seq <= next) {
                                        seen.pop_first();
                                        if seq == next {
                                            next += 1;
                                        }
                                    }
                                    feedback.received(if recovered_packet { 0 } else { seq }, largest, next, Instant::now(), pacing_rtt);
                                }
                            }
                        }
                        handled += 1;
                        if handled >= MAX_RECV_BATCH {
                            break;
                        }
                        match self.socket.try_recv(&mut wire) {
                            Ok(n) => next_size = n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                            Err(e) => return Err(e),
                        }
                    }
                    if handled >= MAX_RECV_BATCH {
                        // Bound work in one task turn while bulk traffic fills the socket.
                        tokio::task::yield_now().await;
                    }
                }
            }
            let now = Instant::now();
            if feedback.ready(now) {
                let settled = feedback.settled(largest, next, now, pacing_rtt);
                report.clear();
                report.push(13);
                put(&mut report, largest);
                put(&mut report, largest + 1 - settled);
                put(&mut report, largest + 1 - next);
                if next <= largest {
                    stripes.report(&mut report, largest, next);
                } else {
                    report.push(0);
                }
                ack.clear();
                ack.push(0);
                put(&mut ack, report.len() as u64);
                ack.extend_from_slice(&report);
                self.send(&ack).await?;
                feedback.sent(now);
            }
            streams.update_window(&mut frame);
            if !frame.is_empty() {
                pn += 1;
                let mut packet = reusable_frames.pop().unwrap_or_default();
                packet.clear();
                put(&mut packet, pn);
                put(
                    &mut packet,
                    pn - pending.keys().next().copied().unwrap_or(pn),
                );
                packet.extend_from_slice(&frame);
                let now = Instant::now();
                let retransmit_at = now + rtt.rto();
                if pending.is_empty() {
                    timer = retransmit_at;
                }
                self.send(&packet).await?;
                if sent_data {
                    pending_data += 1;
                    control.sent(now, pacing_rtt);
                    sent_since_yield += 1;
                }
                pending.insert(
                    pn,
                    PendingPacket {
                        bytes: packet,
                        sent_at: now,
                        retransmit_at,
                        retries: 0,
                        data: sent_data,
                    },
                );
                if let Some((reply, stream)) = opened {
                    let _ = reply.send(stream);
                }
                if sent_since_yield >= 128 {
                    sent_since_yield = 0;
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;

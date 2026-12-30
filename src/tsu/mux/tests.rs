use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn slots_cover_queued_and_active_streams() {
    let (channel, _rx) = Channel::new();
    let mut streams = Streams::new();
    let mut clients = Vec::new();
    for n in 0..MAX_STREAMS {
        let mut open = Vec::new();
        clients.push(streams.open("example.test:443", channel.reserve().unwrap(), &mut open));
        assert_eq!(streams.flows.back().unwrap().id, 2 * n as u64 + 1);
        assert_eq!(open[0], if n == 0 { 14 } else { 5 });
    }
    assert!(channel.reserve().is_none());
    streams.process(4, &mut &[3, 4][..]).unwrap();
    assert_eq!(clients[1].read(&mut [0]).await.unwrap(), 0);
    assert!(channel.reserve().is_some());
    assert_eq!(streams.flows.len(), MAX_STREAMS - 1);
}

#[tokio::test]
async fn blocked_download_and_cancellation_do_not_stall_siblings() {
    let (channel, _rx) = Channel::new();
    let mut streams = Streams::new();
    let mut frame = Vec::new();
    let slow = streams.open("a:1", channel.reserve().unwrap(), &mut frame);
    let mut fast = streams.open("b:2", channel.reserve().unwrap(), &mut frame);
    let mut input = [0; 1024];
    let mut step = async |streams: &mut Streams, frame: &mut Vec<u8>| {
        let event = poll_fn(|cx| streams.poll(cx, &mut input, true)).await;
        frame.clear();
        streams.handle(event, &input, frame);
    };
    let work = async {
        streams.flows[0]
            .receive(0, &vec![1; 160 << 10], false)
            .unwrap();
        step(&mut streams, &mut frame).await;
        fast.write_all(b"hello").await.unwrap();
        step(&mut streams, &mut frame).await;
        assert_eq!(frame, b"\x01\x00\x03\x00\x05hello");
        streams.process(1, &mut &b"\x01\x03\x02\x01c"[..]).unwrap();
        streams.process(1, &mut &b"\x00\x03\x00\x02ab"[..]).unwrap();
        step(&mut streams, &mut frame).await;
        step(&mut streams, &mut frame).await;
        let mut result = Vec::new();
        fast.read_to_end(&mut result).await.unwrap();
        assert_eq!(result, b"abc");
        drop(slow);
        step(&mut streams, &mut frame).await;
        assert_eq!(frame, [4, 1, 4]);
        assert_eq!(streams.flows.len(), 1);
        fast.write_all(b"after").await.unwrap();
        step(&mut streams, &mut frame).await;
        assert_eq!(frame, b"\x01\x00\x03\x05\x05after");
    };
    tokio::time::timeout(Duration::from_secs(3), work)
        .await
        .unwrap();
}

#[tokio::test]
async fn window_updates_are_scoped_to_stream_or_connection() {
    let (channel, _rx) = Channel::new();
    let mut streams = Streams::new();
    let mut frame = Vec::new();
    let _first = streams.open("a:1", channel.reserve().unwrap(), &mut frame);
    let _second = streams.open("b:2", channel.reserve().unwrap(), &mut frame);
    streams.process(14, &mut &[8, 32][..]).unwrap();
    streams.process(3, &mut &[1, 16][..]).unwrap();
    streams.process(3, &mut &[0, 64][..]).unwrap();
    streams.process(14, &mut &[8, 32][..]).unwrap();
    assert_eq!(streams.flows[0].credit, 16);
    assert_eq!(streams.flows[1].credit, 8);
    assert_eq!(streams.credit, 64);
    streams.process(4, &mut &[1, 4][..]).unwrap();
    streams.process(1, &mut &[0, 1, 0, 1, 99][..]).unwrap();
    assert_eq!(streams.flows[0].id, 3);
    assert!(streams.flows[0].parts.is_empty());
}

#[tokio::test]
async fn overlapping_retransmissions_keep_the_suffix_and_fin() {
    let (channel, _rx) = Channel::new();
    let (mut flow, mut client) = Flow::new(1, 1024, channel.reserve().unwrap());
    flow.receive(5, b"fgh", true).unwrap();
    flow.receive(0, b"abc", false).unwrap();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(matches!(
        flow.poll_io(&mut cx, &mut [], 0),
        Poll::Ready(Event::Delivered(3))
    ));
    flow.receive(1, b"bcde", false).unwrap();
    flow.receive(1, b"bcdef", false).unwrap();
    for _ in 0..4 {
        if flow.remote_eof {
            break;
        }
        assert!(flow.poll_io(&mut cx, &mut [], 0).is_ready());
    }
    assert!(flow.remote_eof);
    assert_eq!(flow.received, 8);
    let mut data = Vec::new();
    client.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"abcdefgh");
}

#[test]
fn adaptive_rtt_estimator_clamps_and_converges() {
    let mut rtt = Rtt::new();
    assert_eq!(rtt.rto(), Rtt::INITIAL_RTO);
    rtt.update(Duration::from_millis(80));
    assert_eq!(rtt.srtt, Some(Duration::from_millis(80)));
    assert_eq!(rtt.rto(), Duration::from_millis(240));
    // Very low RTT is clamped to MIN_RTO.
    for _ in 0..32 {
        rtt.update(Duration::from_millis(2));
    }
    assert_eq!(rtt.rto(), Rtt::MIN_RTO);
    // Extreme spike is clamped to MAX_RTO.
    rtt.update(Duration::from_secs(10));
    assert!(rtt.rto() <= Rtt::MAX_RTO);
}

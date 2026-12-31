//! `DuplexStream`: an `AsyncRead`/`AsyncWrite` view of one proxied TCP stream,
//! bridged to the quiche driver over channels. Reads pull decoded payload from a
//! per-stream channel the driver fills (the hysteria2 TCP response is parsed and
//! stripped by the driver); writes are forwarded to the driver as `Cmd::Write`,
//! with a byte budget released only when QUIC accepts the queued data.
//!
//! The read and write halves share no mutable state — only `Arc`s for the
//! driver's read wakeup and shutdown flag — so [`DuplexStream::into_split`]
//! produces lock-free [`ReadHalf`] / [`WriteHalf`] pairs. The write half also
//! implements [`WriteBytes`], letting the relay move a `BytesMut` slab straight
//! into `Cmd::Write` with no `to_vec()` copy.

use super::driver::{Cmd, ReadItem};
use bytes::BytesMut;
use meow_common::{ConnWriteHalf, WriteBytes};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio_util::sync::{PollSemaphore, PollSender};

pub(crate) const WRITE_BUFFER_BYTES: u32 = 64 * 1024;
/// Cap for the slice-based `AsyncWrite::poll_write` path. The owned-buffer
/// `WriteBytes` path accepts whole slabs up to [`WRITE_BUFFER_BYTES`].
const WRITE_CHUNK_BYTES: usize = 16 * 1024;

pub struct DuplexStream {
    read: ReadHalf,
    write: WriteHalf,
    connected: Option<oneshot::Receiver<super::Result<()>>>,
}

/// Lock-free read half of a split [`DuplexStream`].
pub struct ReadHalf {
    read_rx: mpsc::Receiver<ReadItem>,
    read_notify: Arc<Notify>,
    leftover: Vec<u8>,
    leftover_pos: usize,
    read_done: bool,
}

/// Lock-free write half of a split [`DuplexStream`], with owned-buffer writes.
pub struct WriteHalf {
    id: u64,
    writer: PollSender<Cmd>,
    write_capacity: PollSemaphore,
    shutdown_sent: bool,
    shutdown: Arc<AtomicBool>,
    read_notify: Arc<Notify>,
}

impl DuplexStream {
    pub(crate) fn new(
        id: u64,
        read_rx: mpsc::Receiver<ReadItem>,
        read_notify: Arc<Notify>,
        cmd_tx: mpsc::Sender<Cmd>,
        capacity: Arc<Semaphore>,
        connected: oneshot::Receiver<super::Result<()>>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        Self {
            read: ReadHalf {
                read_rx,
                read_notify: Arc::clone(&read_notify),
                leftover: Vec::new(),
                leftover_pos: 0,
                read_done: false,
            },
            write: WriteHalf {
                id,
                writer: PollSender::new(cmd_tx),
                write_capacity: PollSemaphore::new(capacity),
                shutdown_sent: false,
                shutdown,
                read_notify,
            },
            connected: Some(connected),
        }
    }

    pub(crate) async fn wait_connected(&mut self) -> super::Result<()> {
        if let Some(connected) = self.connected.take() {
            connected.await.map_err(|_| super::Error::Closed)??;
        }
        Ok(())
    }

    /// Separate this stream into lock-free read and write halves.
    pub fn into_split(self) -> (ReadHalf, WriteHalf) {
        (self.read, self.write)
    }
}

impl ReadHalf {
    fn drain_leftover(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.leftover_pos >= self.leftover.len() {
            return false;
        }
        let avail = &self.leftover[self.leftover_pos..];
        let n = avail.len().min(buf.remaining());
        buf.put_slice(&avail[..n]);
        self.leftover_pos += n;
        true
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain_leftover(buf) {
            return Poll::Ready(Ok(()));
        }
        if this.read_done {
            return Poll::Ready(Ok(()));
        }
        match this.read_rx.poll_recv(cx) {
            Poll::Ready(Some(ReadItem::Data(v))) => {
                this.leftover = v;
                this.leftover_pos = 0;
                // Free the driver to read more into this stream's channel.
                this.read_notify.notify_one();
                this.drain_leftover(buf);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(ReadItem::Eof)) => {
                this.read_done = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "hysteria2 driver closed",
                )))
            }
            Poll::Ready(Some(ReadItem::Err(kind))) => {
                this.read_done = true;
                Poll::Ready(Err(io::Error::new(kind, "hysteria2 stream error")))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for ReadHalf {
    fn drop(&mut self) {
        // Cancellation must work even if the command channel is full.
        self.read_rx.close();
        self.read_notify.notify_one();
    }
}

impl WriteHalf {
    fn poll_write_slice(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(WRITE_CHUNK_BYTES);
        let permit = match self.write_capacity.poll_acquire_many(cx, n as u32) {
            Poll::Ready(Some(permit)) => permit,
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        };
        match self.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                match self.writer.send_item(Cmd::Write {
                    id: self.id,
                    data: BytesMut::from(&buf[..n]),
                    permit,
                }) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "hysteria2 connection closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria2 connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_owned(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Some(buf) = bytes.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        if buf.is_empty() {
            *bytes = None;
            return Poll::Ready(Ok(()));
        }
        // A single slab fits the stream's write budget (the relay sizes it to
        // `preferred_bulk_write_size`). Larger callers get a prefix drained and
        // re-present the remainder on the next poll — the `WriteBytes` contract.
        let n = buf.len().min(WRITE_BUFFER_BYTES as usize);
        let permit = match self.write_capacity.poll_acquire_many(cx, n as u32) {
            Poll::Ready(Some(permit)) => permit,
            Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => return Poll::Pending,
        };
        match self.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let data = if n == buf.len() {
                    std::mem::take(buf)
                } else {
                    buf.split_to(n)
                };
                if buf.is_empty() {
                    *bytes = None;
                }
                match self.writer.send_item(Cmd::Write {
                    id: self.id,
                    data,
                    permit,
                }) {
                    Ok(()) => Poll::Ready(Ok(())),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "hysteria2 connection closed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "hysteria2 connection closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush_half(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // All permits being available means every prior write has entered
        // QUIC's bounded send buffer. Acquiring them also registers our waker.
        match self
            .write_capacity
            .poll_acquire_many(cx, WRITE_BUFFER_BYTES)
        {
            Poll::Ready(Some(_permit)) => Poll::Ready(Ok(())),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown_half(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        std::task::ready!(self.poll_flush_half(cx))?;
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_sent = true;
        self.read_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_write_slice(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_half(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_shutdown_half(cx)
    }
}

impl WriteBytes for WriteHalf {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().poll_write_owned(cx, bytes)
    }
}

impl ConnWriteHalf for WriteHalf {
    fn write_bytes(&mut self) -> Option<&mut dyn WriteBytes> {
        Some(self)
    }

    fn preferred_bulk_write_size(&self) -> Option<usize> {
        Some(WRITE_BUFFER_BYTES as usize)
    }
}

impl AsyncRead for DuplexStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for DuplexStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().write.poll_write_slice(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write.poll_flush_half(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().write.poll_shutdown_half(cx)
    }
}

impl WriteBytes for DuplexStream {
    fn poll_write_bytes(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut Option<BytesMut>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().write.poll_write_owned(cx, bytes)
    }
}

impl Unpin for DuplexStream {}

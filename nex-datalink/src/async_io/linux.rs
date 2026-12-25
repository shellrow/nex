//! Asynchronous raw socket support for Linux using epoll.

use crate::Config;
use crate::async_io::{AsyncChannel, AsyncRawSender};
use crate::linux::{LoopbackFilter, receive_packet};
use async_io::Async;
use futures_core::stream::Stream;
use nex_core::interface::Interface;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[derive(Debug)]
struct Inner {
    fd: Async<OwnedFd>,
    send_addr: libc::sockaddr_ll,
}

/// Sender half of an asynchronous raw socket.
#[derive(Clone, Debug)]
pub struct AsyncRawSocketSender {
    inner: Arc<Inner>,
}

impl AsyncRawSender for AsyncRawSocketSender {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<()>> {
        // SAFETY: The descriptor is open, `packet` remains readable, and
        // `send_addr` remains valid throughout sendto.
        let ret = unsafe {
            libc::sendto(
                self.inner.fd.as_raw_fd(),
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &self.inner.send_addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret >= 0 {
            return Poll::Ready(if ret as usize == packet.len() {
                Ok(())
            } else {
                Err(io::ErrorKind::WriteZero.into())
            });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            let readiness = self.inner.fd.poll_writable(cx);
            super::retry_when_ready(cx, readiness)
        } else {
            Poll::Ready(Err(err))
        }
    }
}

/// Receiver half of an asynchronous raw socket.
#[derive(Debug)]
pub struct AsyncRawSocketReceiver {
    inner: Arc<Inner>,
    read_buffer: Vec<u8>,
    filter: LoopbackFilter,
}

impl Stream for AsyncRawSocketReceiver {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let me = self.get_mut();
        match poll_receive_filtered(cx, || {
            receive_packet(me.inner.fd.as_raw_fd(), &mut me.read_buffer, me.filter)
        }) {
            Poll::Ready(Ok(length)) => Poll::Ready(Some(Ok(me.read_buffer[..length].to_vec()))),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                let readiness = me.inner.fd.poll_readable(cx);
                super::retry_when_ready(cx, readiness).map(Some)
            }
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

// Bound the work of a single poll even if the socket never becomes empty.
const RECEIVE_BUDGET: usize = 64;

fn poll_receive_filtered(
    cx: &mut Context<'_>,
    mut receive: impl FnMut() -> io::Result<(usize, bool)>,
) -> Poll<io::Result<usize>> {
    for _ in 0..RECEIVE_BUDGET {
        match receive() {
            Ok((_, true)) => continue,
            Ok((length, false)) => return Poll::Ready(Ok(length)),
            Err(error) => return Poll::Ready(Err(error)),
        }
    }
    // The budget expired with potentially more packets ready.
    cx.waker().wake_by_ref();
    Poll::Pending
}

/// Create a new asynchronous raw socket channel.
pub fn channel(network_interface: &Interface, config: Config) -> io::Result<AsyncChannel> {
    let (fd, send_addr) = crate::linux::open_socket(network_interface, (&config).into())?;
    let inner = Arc::new(Inner {
        fd: Async::new_nonblocking(fd)?,
        send_addr,
    });
    let tx = AsyncRawSocketSender {
        inner: inner.clone(),
    };
    let rx = AsyncRawSocketReceiver {
        inner,
        read_buffer: vec![0u8; config.read_buffer_size],
        filter: LoopbackFilter::new(network_interface, config.linux_suppress_loopback_duplicates),
    };
    Ok(AsyncChannel::Ethernet(Box::new(tx), Box::new(rx)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::poll_fn;

    #[derive(Default)]
    struct WakeCount(std::sync::atomic::AtomicUsize);

    impl futures::task::ArcWake for WakeCount {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn filtered_receive_yields_and_guarantees_repoll() {
        use std::sync::atomic::Ordering::SeqCst;
        let wakes = Arc::new(WakeCount::default());
        let waker = futures::task::waker(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut calls = 0;
        assert!(
            poll_receive_filtered(&mut cx, || {
                calls += 1;
                assert!(calls <= RECEIVE_BUDGET);
                Ok((52, true))
            })
            .is_pending()
        );
        assert_eq!(calls, RECEIVE_BUDGET);
        assert_eq!(wakes.0.load(SeqCst), 1);
        assert!(matches!(
            poll_receive_filtered(&mut cx, || Ok((17, false))),
            Poll::Ready(Ok(17))
        ));
        assert!(
            matches!(poll_receive_filtered(&mut cx, || Err(io::ErrorKind::WouldBlock.into())), Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert_eq!(wakes.0.load(SeqCst), 1);
        for code in [libc::EBADF, libc::EINTR] {
            let Poll::Ready(Err(error)) =
                poll_receive_filtered(&mut cx, || Err(io::Error::from_raw_os_error(code)))
            else {
                panic!("expected error")
            };
            assert_eq!(error.raw_os_error(), Some(code));
        }
    }

    #[test]
    fn continuous_suppression_allows_other_future_and_cancellation() {
        use futures::future::{Either, select};
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        let calls = AtomicUsize::new(0);
        let progress = AtomicUsize::new(0);
        futures::executor::block_on(async {
            let receive = Box::pin(poll_fn(|cx| {
                poll_receive_filtered(cx, || {
                    calls.fetch_add(1, SeqCst);
                    Ok((52, true))
                })
            }));
            let other = Box::pin(async {
                progress.fetch_add(1, SeqCst);
            });
            let Either::Right(((), pending_receive)) = select(receive, other).await else {
                panic!("suppressed copy escaped")
            };
            drop(pending_receive);
        });
        assert_eq!(progress.load(SeqCst), 1);
        assert!(calls.load(SeqCst) <= RECEIVE_BUDGET);
    }
}

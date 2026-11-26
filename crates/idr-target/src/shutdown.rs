use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{broadcast, Notify};
use tokio::time::{sleep, Instant};

#[derive(Clone)]
pub struct ShutdownCoordinator {
    inner: Arc<Inner>,
}

struct Inner {
    draining: AtomicBool,
    shutdown: AtomicBool,
    notify: Notify,
    broadcast: broadcast::Sender<()>,
}

impl ShutdownCoordinator {
    pub fn new() -> Self {
        let (broadcast, _) = broadcast::channel(1);
        Self {
            inner: Arc::new(Inner {
                draining: AtomicBool::new(false),
                shutdown: AtomicBool::new(false),
                notify: Notify::new(),
                broadcast,
            }),
        }
    }

    pub fn begin_drain(&self) {
        self.inner.draining.store(true, Ordering::SeqCst);
        let _ = self.inner.broadcast.send(());
        self.inner.notify.notify_waiters();
    }

    pub fn shutdown_now(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.begin_drain();
    }

    pub fn is_draining(&self) -> bool {
        self.inner.draining.load(Ordering::SeqCst)
    }

    pub fn is_shutdown(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.inner.broadcast.subscribe()
    }

    pub async fn wait_for_drain(&self) {
        // Register before checking the flag: a drain between the check and the
        // await would otherwise be missed (`notify_waiters` keeps no permit).
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_draining() {
            return;
        }
        notified.await;
    }

    pub async fn wait_grace_period(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if self.is_shutdown() {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Default for ShutdownCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A waiter wakes for a drain that starts before, during or after it waits.
    #[tokio::test]
    async fn wait_for_drain_never_misses_the_drain() {
        let done = ShutdownCoordinator::new();
        done.begin_drain();
        tokio::time::timeout(Duration::from_millis(100), done.wait_for_drain())
            .await
            .expect("already draining returns at once");

        for delay_ms in [0u64, 1, 20] {
            let s = ShutdownCoordinator::new();
            let waiter = tokio::spawn({
                let s = s.clone();
                async move { s.wait_for_drain().await }
            });
            sleep(Duration::from_millis(delay_ms)).await;
            s.begin_drain();
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("waiter woke")
                .unwrap();
        }
    }
}

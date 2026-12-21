pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        let mut terminate =
            signal(SignalKind::terminate()).expect("could not install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// A stream of `SIGHUP` notifications, used to trigger configuration reloads.
///
/// On non-Unix platforms [`HangupSignal::recv`] never resolves.
pub struct HangupSignal {
    #[cfg(unix)]
    inner: tokio::signal::unix::Signal,
}

impl HangupSignal {
    /// Installs the `SIGHUP` handler. Must be called inside a Tokio runtime.
    pub fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};

            Ok(Self {
                inner: signal(SignalKind::hangup())?,
            })
        }

        #[cfg(not(unix))]
        {
            Ok(Self {})
        }
    }

    /// Waits for the next `SIGHUP`. Several signals delivered at once may coalesce.
    pub async fn recv(&mut self) {
        #[cfg(unix)]
        {
            if self.inner.recv().await.is_some() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use super::HangupSignal;

    #[tokio::test]
    async fn receives_sighup() {
        let mut hangup = HangupSignal::new().unwrap();
        // Signal our own process; the handler above is already installed.
        let status = std::process::Command::new("kill")
            .args(["-HUP", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        tokio::time::timeout(Duration::from_secs(5), hangup.recv())
            .await
            .expect("SIGHUP was not delivered");
    }
}

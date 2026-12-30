//! An independent health monitor that drives a dead man's switch.
//!
//! The monitor runs on its own OS thread with its own small runtime. It never vouches
//! for the client on its own account: relay probes and a liveness task run on the
//! client's main runtime, and the monitor only waits for them with a deadline of its own.
//! A deadlocked main runtime therefore stops the heartbeat just like a dead relay does,
//! and whatever depends on the heartbeat (such as a firewall rule with a timeout)
//! releases itself.

use std::{
    fmt,
    future::Future,
    io::{self, ErrorKind},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    runtime::{Builder, Handle},
    sync::oneshot,
    time::{Instant, MissedTickBehavior, interval, sleep, timeout},
};

use crate::{
    TransportError, dns, selector::RelayGroup, socket, status::RingLog, transport::OpenContext,
};

pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_FAIL_THRESHOLD: u32 = 6;
pub const DEFAULT_RECOVER_THRESHOLD: u32 = 12;

/// Hard limit for one run of the heartbeat command.
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);
/// How often a running heartbeat command is checked for completion.
const HEARTBEAT_POLL: Duration = Duration::from_millis(10);
/// How many times a killed command is polled before it is left to the kernel.
const KILL_POLLS: u32 = 50;

/// The overall state of the client, as seen by the monitor.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum HealthPhase {
    /// No relay has answered since the start.
    Bootstrap,
    Healthy,
    /// The relay group stopped answering and has not recovered for long enough.
    RelayDown,
    /// The internet connection itself is down; the relays are not judged.
    WanDown,
    /// The client's own listeners or its main runtime do not respond.
    LocalFailed,
}

impl HealthPhase {
    /// A stable lowercase name, as shown by `qiankui status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::Healthy => "healthy",
            Self::RelayDown => "relay_down",
            Self::WanDown => "wan_down",
            Self::LocalFailed => "local_failed",
        }
    }

    fn from_u8(value: u8) -> Self {
        [
            Self::Bootstrap,
            Self::Healthy,
            Self::RelayDown,
            Self::WanDown,
        ]
        .into_iter()
        .find(|phase| *phase as u8 == value)
        .unwrap_or(Self::LocalFailed)
    }
}

impl fmt::Display for HealthPhase {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The outcome of one round of checks.
#[derive(Clone, Copy, Debug)]
struct Observation {
    wan: bool,
    local: bool,
    relay: bool,
}

/// Turns observations into phases, with hysteresis so that a flapping relay does not
/// flap the phase.
#[derive(Debug)]
struct PhaseMachine {
    fail_threshold: u32,
    recover_threshold: u32,
    /// `Bootstrap`, `Healthy`, or `RelayDown`; kept while another failure hides it.
    relay: HealthPhase,
    failures: u32,
    successes: u32,
}

impl PhaseMachine {
    fn new(fail_threshold: u32, recover_threshold: u32) -> Self {
        Self {
            fail_threshold,
            recover_threshold,
            relay: HealthPhase::Bootstrap,
            failures: 0,
            successes: 0,
        }
    }

    fn observe(&mut self, observation: Observation) -> HealthPhase {
        // Without a working WAN or client, a failed relay probe says nothing about the
        // relay, so its counters stay as they are.
        if !observation.wan {
            return HealthPhase::WanDown;
        }
        if !observation.local {
            return HealthPhase::LocalFailed;
        }
        if observation.relay {
            self.failures = 0;
            self.successes = self.successes.saturating_add(1);
            // The first contact needs no hysteresis: nothing has failed yet.
            if self.relay == HealthPhase::Bootstrap || self.successes >= self.recover_threshold {
                self.relay = HealthPhase::Healthy;
            }
        } else {
            self.successes = 0;
            self.failures = self.failures.saturating_add(1);
            if self.failures >= self.fail_threshold {
                self.relay = HealthPhase::RelayDown;
            }
        }
        self.relay
    }
}

/// What happens after every round of checks that leaves the client healthy.
pub enum Heartbeat {
    /// Only track the phase.
    Disabled,
    /// Called on the monitor thread. A call that blocks also blocks later heartbeats.
    Callback(Box<dyn FnMut() + Send>),
    /// A program and its arguments, killed if it runs for more than three seconds.
    Command(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct HealthOptions {
    /// Time between the starts of two rounds of checks.
    pub interval: Duration,
    /// Hard deadline for every check. All checks of a round run concurrently.
    pub probe_timeout: Duration,
    /// An address on the internet that is reachable without any relay. Accepting or
    /// refusing a TCP connection both prove that the WAN works.
    pub wan_check_addr: Option<SocketAddr>,
    /// The client's own TCP listeners; every one has to accept a connection.
    pub local_listeners: Vec<SocketAddr>,
    /// The client's own DNS server, which has to answer a [`dns::probe`].
    pub dns_listener: Option<SocketAddr>,
    /// Consecutive failed relay probes before the relay counts as down.
    pub fail_threshold: u32,
    /// Consecutive successful relay probes before it counts as healthy again.
    pub recover_threshold: u32,
    /// Linux `SO_MARK` for the WAN check.
    pub outbound_mark: Option<u32>,
}

impl Default for HealthOptions {
    fn default() -> Self {
        Self {
            interval: DEFAULT_INTERVAL,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            wan_check_addr: None,
            local_listeners: Vec::new(),
            dns_listener: None,
            fail_threshold: DEFAULT_FAIL_THRESHOLD,
            recover_threshold: DEFAULT_RECOVER_THRESHOLD,
            outbound_mark: None,
        }
    }
}

/// A shared view of the current [`HealthPhase`].
#[derive(Clone, Debug)]
pub struct SharedPhase(Arc<AtomicU8>);

impl SharedPhase {
    fn new() -> Self {
        Self(Arc::new(AtomicU8::new(HealthPhase::Bootstrap as u8)))
    }

    pub fn get(&self) -> HealthPhase {
        HealthPhase::from_u8(self.0.load(Ordering::Relaxed))
    }

    fn set(&self, phase: HealthPhase) {
        self.0.store(phase as u8, Ordering::Relaxed);
    }
}

type ProbeFuture = Pin<Box<dyn Future<Output = Result<(), TransportError>> + Send>>;
/// Checks a relay end to end. The returned future runs on the main runtime.
type RelayProbe = Box<dyn Fn(OpenContext) -> ProbeFuture + Send>;

/// A running monitor. Dropping it stops the heartbeat without waiting for the thread.
pub struct HealthMonitor {
    phase: SharedPhase,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl HealthMonitor {
    /// Starts the monitor thread.
    ///
    /// `main` is the runtime that serves the client's traffic; relay probes run there, on
    /// the same pooled sessions as that traffic.
    pub fn start(
        options: HealthOptions,
        group: Arc<RelayGroup>,
        main: Handle,
        heartbeat: Heartbeat,
        log: Option<Arc<RingLog>>,
    ) -> io::Result<Self> {
        let probe: RelayProbe = Box::new(move |ctx| {
            let group = group.clone();
            Box::pin(async move { group.probe(&ctx).await.map(drop) })
        });
        Self::start_with_probe(options, probe, main, heartbeat, log)
    }

    fn start_with_probe(
        options: HealthOptions,
        probe: RelayProbe,
        main: Handle,
        heartbeat: Heartbeat,
        log: Option<Arc<RingLog>>,
    ) -> io::Result<Self> {
        if options.interval.is_zero() || options.probe_timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "health interval and probe timeout must be greater than zero",
            ));
        }
        let phase = SharedPhase::new();
        let (stop, stopped) = oneshot::channel();
        let monitor = Monitor {
            machine: PhaseMachine::new(options.fail_threshold, options.recover_threshold),
            options,
            probe,
            main,
            heartbeat,
            heartbeat_failing: false,
            log,
            phase: phase.clone(),
        };
        let (built, ready) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("qiankui-health".to_owned())
            .spawn(move || {
                // Built and dropped here, because a runtime must not be dropped inside
                // another one.
                let runtime = match Builder::new_current_thread().enable_all().build() {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = built.send(Err(error));
                        return;
                    }
                };
                let _ = built.send(Ok(()));
                runtime.block_on(async {
                    tokio::select! {
                        // Resolves when the monitor is stopped or dropped.
                        _ = stopped => {}
                        () = monitor.run() => {}
                    }
                });
            })?;
        ready
            .recv()
            .map_err(|_| io::Error::other("the health thread ended during its start"))??;
        Ok(Self {
            phase,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn phase(&self) -> HealthPhase {
        self.phase.get()
    }

    pub fn shared_phase(&self) -> SharedPhase {
        self.phase.clone()
    }

    /// Stops the monitor and waits for its thread. No heartbeat fires afterwards.
    pub fn stop(mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Monitor {
    options: HealthOptions,
    probe: RelayProbe,
    main: Handle,
    machine: PhaseMachine,
    heartbeat: Heartbeat,
    heartbeat_failing: bool,
    log: Option<Arc<RingLog>>,
    phase: SharedPhase,
}

/// Reports a failure if the monitor panics, for example in a callback.
struct PanicGuard(SharedPhase);

impl Drop for PanicGuard {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.set(HealthPhase::LocalFailed);
        }
    }
}

impl Monitor {
    async fn run(mut self) {
        let _guard = PanicGuard(self.phase.clone());
        let mut ticker = interval(self.options.interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let observation = self.check().await;
            let phase = self.machine.observe(observation);
            let previous = self.phase.get();
            if phase != previous {
                self.phase.set(phase);
                self.report(
                    phase == HealthPhase::Healthy,
                    &format!("{previous} -> {phase}"),
                );
            }
            if phase == HealthPhase::Healthy {
                self.beat().await;
            }
        }
    }

    fn report(&self, good: bool, message: &str) {
        if let Some(log) = &self.log {
            let message = format!("health: {message}");
            if good {
                log.info(&message);
            } else {
                log.warn(&message);
            }
        }
    }

    /// Runs every check concurrently, so a round takes one probe timeout at most and
    /// the heartbeat stays regular even while checks are slow.
    async fn check(&self) -> Observation {
        let (wan, local, relay) =
            tokio::join!(self.check_wan(), self.check_local(), self.check_relay());
        Observation { wan, local, relay }
    }

    async fn check_wan(&self) -> bool {
        let Some(address) = self.options.wan_check_addr else {
            return true;
        };
        let connect = socket::connect(address, self.options.outbound_mark);
        match timeout(self.options.probe_timeout, connect).await {
            Ok(Ok(_)) => true,
            Ok(Err(error)) => error.kind() == ErrorKind::ConnectionRefused,
            Err(_) => false,
        }
    }

    /// The kernel accepts TCP connections on behalf of a stuck process, so a task also
    /// has to complete on the main runtime.
    async fn check_local(&self) -> bool {
        let limit = self.options.probe_timeout;
        let scheduled = self.main.spawn(async {});
        let serving = timeout(limit, async {
            for address in &self.options.local_listeners {
                TcpStream::connect(reachable(*address)).await?;
            }
            match self.options.dns_listener {
                Some(address) => dns::probe(reachable(address)).await,
                None => Ok(()),
            }
        });
        let (scheduled, serving) = tokio::join!(timeout(limit, scheduled), serving);
        matches!(scheduled, Ok(Ok(()))) && matches!(serving, Ok(Ok(())))
    }

    async fn check_relay(&self) -> bool {
        let limit = self.options.probe_timeout;
        // The probe itself gives up slightly earlier, so that it can still mark a silent
        // session as dead instead of being cancelled.
        let ctx = OpenContext {
            route_id: Some("health".to_owned()),
            ..OpenContext::with_timeout(limit - limit / 10)
        };
        let mut probe = self.main.spawn((self.probe)(ctx));
        match timeout(limit, &mut probe).await {
            // A full local pool, or an authenticated relay that answers that it is full,
            // means busy with traffic, not down: the heartbeat must go on.
            Ok(Ok(
                Ok(()) | Err(TransportError::LocalOverloaded(_) | TransportError::RelayOverloaded),
            )) => true,
            Ok(_) => false,
            Err(_) => {
                probe.abort();
                false
            }
        }
    }

    async fn beat(&mut self) {
        let result = match &mut self.heartbeat {
            Heartbeat::Disabled => return,
            Heartbeat::Callback(callback) => {
                callback();
                return;
            }
            Heartbeat::Command(command) => run_command(command, HEARTBEAT_TIMEOUT).await,
        };
        // Logged on change only.
        if self.heartbeat_failing != result.is_err() {
            self.heartbeat_failing = result.is_err();
            match result {
                Ok(()) => self.report(true, "heartbeat command works again"),
                Err(error) => self.report(false, &format!("heartbeat command failed: {error}")),
            }
        }
    }
}

/// Where to connect to reach a listener that may be bound to every address.
fn reachable(mut address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        address.set_ip(match address.ip() {
            IpAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    address
}

/// A child process that is killed, with everything it started, unless it finished.
struct RunningCommand {
    child: Child,
    finished: bool,
}

impl RunningCommand {
    fn poll(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        self.finished = status.is_some();
        Ok(status)
    }
}

impl Drop for RunningCommand {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        #[cfg(target_os = "linux")]
        if let Ok(group) = i32::try_from(self.child.id()) {
            // SAFETY: `kill` takes no pointers. The child leads its own process group, and
            // it has not been waited for, so its ID cannot have been reused.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = self.child.kill();
        // Blocking briefly is fine on the monitor thread. The wait is bounded because even
        // a killed process can linger while it is stuck inside the kernel.
        for _ in 0..KILL_POLLS {
            if !matches!(self.poll(), Ok(None)) {
                return;
            }
            thread::sleep(HEARTBEAT_POLL);
        }
    }
}

async fn run_command(command: &[String], limit: Duration) -> io::Result<()> {
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "no program is configured"))?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let deadline = Instant::now() + limit;
    let mut running = RunningCommand {
        child: command.spawn()?,
        finished: false,
    };
    loop {
        if let Some(status) = running.poll()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(status.to_string()))
            };
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "still running at its deadline and was killed",
            ));
        }
        sleep(HEARTBEAT_POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{TcpListener, UdpSocket},
        sync::atomic::{AtomicBool, AtomicUsize},
    };

    use super::*;

    const UP: Observation = Observation {
        wan: true,
        local: true,
        relay: true,
    };
    const RELAY_FAILS: Observation = Observation { relay: false, ..UP };
    /// Without a WAN the relay probe fails as well.
    const WAN_FAILS: Observation = Observation {
        wan: false,
        ..RELAY_FAILS
    };

    fn repeat(machine: &mut PhaseMachine, observation: Observation, count: u32) -> HealthPhase {
        (0..count)
            .map(|_| machine.observe(observation))
            .last()
            .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn u29_overload_is_healthy_and_a_timed_out_probe_is_dropped() {
        struct DropFlag {
            dropped: Arc<AtomicBool>,
            finished: Arc<tokio::sync::Notify>,
        }

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                self.finished.notify_one();
            }
        }

        let mut monitor = Monitor {
            options: HealthOptions::default(),
            probe: Box::new(|_| {
                Box::pin(async { Err(TransportError::LocalOverloaded("test pool")) })
            }),
            main: Handle::current(),
            machine: PhaseMachine::new(1, 1),
            heartbeat: Heartbeat::Disabled,
            heartbeat_failing: false,
            log: None,
            phase: SharedPhase::new(),
        };
        let observed = monitor.check().await;
        assert!(observed.relay);
        assert_eq!(monitor.machine.observe(observed), HealthPhase::Healthy);
        let started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(tokio::sync::Notify::new());
        monitor.probe = Box::new({
            let started = started.clone();
            let dropped = dropped.clone();
            let finished = finished.clone();
            move |_| {
                let started = started.clone();
                let guard = DropFlag {
                    dropped: dropped.clone(),
                    finished: finished.clone(),
                };
                Box::pin(async move {
                    let _guard = guard;
                    started.store(true, Ordering::SeqCst);
                    std::future::pending().await
                })
            }
        });
        let before = Instant::now();
        assert!(!monitor.check_relay().await);
        assert!(started.load(Ordering::SeqCst));
        assert!(before.elapsed() >= monitor.options.probe_timeout);
        timeout(Duration::from_secs(1), finished.notified())
            .await
            .expect("the aborted probe must drop its guard");
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn phases_change_with_hysteresis() {
        let mut machine = PhaseMachine::new(6, 12);
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);

        assert_eq!(
            repeat(&mut machine, RELAY_FAILS, 5),
            HealthPhase::Healthy,
            "fewer failures than the threshold"
        );
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);
        assert_eq!(repeat(&mut machine, RELAY_FAILS, 5), HealthPhase::Healthy);
        assert_eq!(machine.observe(RELAY_FAILS), HealthPhase::RelayDown);

        assert_eq!(repeat(&mut machine, UP, 11), HealthPhase::RelayDown);
        assert_eq!(machine.observe(RELAY_FAILS), HealthPhase::RelayDown);
        assert_eq!(
            repeat(&mut machine, UP, 11),
            HealthPhase::RelayDown,
            "the successes must be consecutive"
        );
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);
    }

    #[test]
    fn a_relay_that_never_answers_ends_the_bootstrap() {
        let mut machine = PhaseMachine::new(3, 2);
        assert_eq!(repeat(&mut machine, RELAY_FAILS, 2), HealthPhase::Bootstrap);
        assert_eq!(machine.observe(RELAY_FAILS), HealthPhase::RelayDown);
        assert_eq!(machine.observe(UP), HealthPhase::RelayDown);
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);
    }

    #[test]
    fn wan_and_local_failures_freeze_the_relay_counters() {
        let mut machine = PhaseMachine::new(3, 2);
        machine.observe(UP);
        repeat(&mut machine, RELAY_FAILS, 2);

        assert_eq!(repeat(&mut machine, WAN_FAILS, 50), HealthPhase::WanDown);
        assert_eq!(machine.failures, 2);
        let local_fails = Observation {
            local: false,
            ..RELAY_FAILS
        };
        assert_eq!(
            repeat(&mut machine, local_fails, 50),
            HealthPhase::LocalFailed
        );
        assert_eq!(machine.failures, 2);

        // The relay is judged again from where it was.
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);
        repeat(&mut machine, RELAY_FAILS, 2);
        repeat(&mut machine, WAN_FAILS, 50);
        assert_eq!(machine.observe(RELAY_FAILS), HealthPhase::RelayDown);
        // An outage does not count as recovery either.
        machine.observe(UP);
        assert_eq!(machine.observe(WAN_FAILS), HealthPhase::WanDown);
        assert_eq!(machine.observe(UP), HealthPhase::Healthy);
    }

    #[test]
    fn phase_names_match_their_serialized_form() {
        #[derive(Deserialize, Serialize)]
        struct Wrapper {
            phase: HealthPhase,
        }

        for phase in [
            HealthPhase::Bootstrap,
            HealthPhase::Healthy,
            HealthPhase::RelayDown,
            HealthPhase::WanDown,
            HealthPhase::LocalFailed,
        ] {
            let text = toml::to_string(&Wrapper { phase }).unwrap();
            assert_eq!(text.trim(), format!("phase = \"{phase}\""));
            assert_eq!(toml::from_str::<Wrapper>(&text).unwrap().phase, phase);
            assert_eq!(HealthPhase::from_u8(phase as u8), phase);
        }
    }

    /// A monitor whose relay is a switch, with a counter as its heartbeat.
    struct Harness {
        relay_up: Arc<AtomicBool>,
        beats: Arc<AtomicUsize>,
        log: Arc<RingLog>,
        monitor: HealthMonitor,
    }

    impl Harness {
        fn start(options: HealthOptions, main: Handle) -> Self {
            let relay_up = Arc::new(AtomicBool::new(true));
            let beats = Arc::new(AtomicUsize::new(0));
            let log = Arc::new(RingLog::default());
            let (switch, counter) = (relay_up.clone(), beats.clone());
            let probe: RelayProbe = Box::new(move |_| {
                let up = switch.load(Ordering::SeqCst);
                Box::pin(async move {
                    if up {
                        Ok(())
                    } else {
                        Err(TransportError::RelayConnectFailed("down".to_owned()))
                    }
                })
            });
            let heartbeat = Heartbeat::Callback(Box::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }));
            let monitor =
                HealthMonitor::start_with_probe(options, probe, main, heartbeat, Some(log.clone()))
                    .unwrap();
            Self {
                relay_up,
                beats,
                log,
                monitor,
            }
        }

        fn wait_for(&self, phase: HealthPhase) {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while self.monitor.phase() != phase {
                assert!(
                    std::time::Instant::now() < deadline,
                    "still {} instead of {phase}",
                    self.monitor.phase()
                );
                thread::sleep(Duration::from_millis(2));
            }
        }

        fn wait_for_beats(&self, more: usize) {
            let target = self.beats.load(Ordering::SeqCst) + more;
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while self.beats.load(Ordering::SeqCst) < target {
                assert!(std::time::Instant::now() < deadline, "no heartbeat");
                thread::sleep(Duration::from_millis(2));
            }
        }

        /// Heartbeats during several intervals.
        fn beats_during_a_pause(&self) -> usize {
            let before = self.beats.load(Ordering::SeqCst);
            thread::sleep(Duration::from_millis(150));
            self.beats.load(Ordering::SeqCst) - before
        }
    }

    fn fast_options() -> HealthOptions {
        HealthOptions {
            interval: Duration::from_millis(10),
            probe_timeout: Duration::from_millis(500),
            fail_threshold: 3,
            recover_threshold: 3,
            ..HealthOptions::default()
        }
    }

    fn main_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn heartbeats_fire_only_while_healthy() {
        let main = main_runtime();
        let harness = Harness::start(fast_options(), main.handle().clone());
        harness.wait_for(HealthPhase::Healthy);
        harness.wait_for_beats(3);

        harness.relay_up.store(false, Ordering::SeqCst);
        harness.wait_for(HealthPhase::RelayDown);
        assert_eq!(harness.beats_during_a_pause(), 0);

        harness.relay_up.store(true, Ordering::SeqCst);
        harness.wait_for(HealthPhase::Healthy);
        harness.wait_for_beats(3);

        let events: Vec<_> = harness
            .log
            .entries()
            .into_iter()
            .map(|entry| entry.message)
            .collect();
        assert_eq!(
            events,
            [
                "health: bootstrap -> healthy",
                "health: healthy -> relay_down",
                "health: relay_down -> healthy"
            ]
        );

        let Harness { beats, monitor, .. } = harness;
        monitor.stop();
        let stopped = beats.load(Ordering::SeqCst);
        thread::sleep(Duration::from_millis(50));
        assert_eq!(beats.load(Ordering::SeqCst), stopped);
    }

    #[test]
    fn a_blocked_main_runtime_stops_the_heartbeat() {
        let main = main_runtime();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let options = HealthOptions {
            probe_timeout: Duration::from_millis(100),
            local_listeners: vec![listener.local_addr().unwrap()],
            ..fast_options()
        };
        let harness = Harness::start(options, main.handle().clone());
        harness.wait_for(HealthPhase::Healthy);

        // The kernel still accepts connections to the listener, but no task can run.
        let (release, blocked) = mpsc::channel::<()>();
        main.spawn(async move {
            let _ = blocked.recv();
        });
        harness.wait_for(HealthPhase::LocalFailed);
        assert_eq!(harness.beats_during_a_pause(), 0);

        drop(release);
        harness.wait_for(HealthPhase::Healthy);
        harness.wait_for_beats(1);
    }

    #[test]
    fn every_local_listener_has_to_accept() {
        let main = main_runtime();
        let closed = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let open = TcpListener::bind("0.0.0.0:0").unwrap();
        let start = |local_listeners| {
            let options = HealthOptions {
                local_listeners,
                ..fast_options()
            };
            Harness::start(options, main.handle().clone())
        };
        let open = open.local_addr().unwrap();
        start(vec![open, open]).wait_for(HealthPhase::Healthy);
        let harness = start(vec![open, closed]);
        harness.wait_for(HealthPhase::LocalFailed);
        assert_eq!(harness.beats_during_a_pause(), 0);
    }

    #[test]
    fn a_dead_dns_listener_pauses_the_heartbeat() {
        const ANSWER: u8 = 0;
        const SILENCE: u8 = 1;
        const WRONG_ID: u8 = 2;

        let main = main_runtime();
        let inbound = TcpListener::bind("0.0.0.0:0").unwrap();
        let dns = UdpSocket::bind("0.0.0.0:0").unwrap();
        let options = HealthOptions {
            probe_timeout: Duration::from_millis(100),
            local_listeners: vec![inbound.local_addr().unwrap()],
            dns_listener: Some(dns.local_addr().unwrap()),
            ..fast_options()
        };
        let behavior = Arc::new(AtomicU8::new(ANSWER));
        let current = behavior.clone();
        thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while let Ok((length, peer)) = dns.recv_from(&mut buffer) {
                match current.load(Ordering::SeqCst) {
                    SILENCE => continue,
                    WRONG_ID => buffer[0] ^= 1,
                    _ => {}
                }
                // An empty NOERROR response to the question.
                buffer[2] |= 0x80;
                buffer[6..12].fill(0);
                let _ = dns.send_to(&buffer[..length], peer);
            }
        });

        let harness = Harness::start(options, main.handle().clone());
        harness.wait_for(HealthPhase::Healthy);
        harness.wait_for_beats(3);
        for failure in [SILENCE, WRONG_ID] {
            behavior.store(failure, Ordering::SeqCst);
            harness.wait_for(HealthPhase::LocalFailed);
            assert_eq!(harness.beats_during_a_pause(), 0);
            behavior.store(ANSWER, Ordering::SeqCst);
            harness.wait_for(HealthPhase::Healthy);
            harness.wait_for_beats(1);
        }
    }

    #[test]
    fn an_unreachable_wan_pauses_the_heartbeat() {
        let main = main_runtime();
        // Connecting to a broadcast address fails at once, without any traffic.
        let options = HealthOptions {
            wan_check_addr: Some("255.255.255.255:9".parse().unwrap()),
            ..fast_options()
        };
        let harness = Harness::start(options, main.handle().clone());
        harness.wait_for(HealthPhase::WanDown);
        assert_eq!(harness.beats_during_a_pause(), 0);

        // A refused connection proves that something answered.
        let refused = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let options = HealthOptions {
            wan_check_addr: Some(refused),
            ..fast_options()
        };
        Harness::start(options, main.handle().clone()).wait_for(HealthPhase::Healthy);
    }

    #[test]
    fn a_panicking_callback_is_reported() {
        let main = main_runtime();
        let monitor = HealthMonitor::start_with_probe(
            fast_options(),
            Box::new(|_| Box::pin(async { Ok(()) })),
            main.handle().clone(),
            Heartbeat::Callback(Box::new(|| panic!("expected by this test"))),
            None,
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while monitor.phase() != HealthPhase::LocalFailed {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(2));
        }
    }

    #[test]
    fn rejects_zero_durations() {
        let main = main_runtime();
        let options = HealthOptions {
            interval: Duration::ZERO,
            ..HealthOptions::default()
        };
        let started = HealthMonitor::start_with_probe(
            options,
            Box::new(|_| Box::pin(async { Ok(()) })),
            main.handle().clone(),
            Heartbeat::Disabled,
            None,
        );
        assert!(started.is_err_and(|error| error.kind() == ErrorKind::InvalidInput));
    }

    #[cfg(unix)]
    mod commands {
        use super::*;

        fn shell(script: &str) -> Vec<String> {
            ["/bin/sh", "-c", script].map(str::to_owned).to_vec()
        }

        #[tokio::test]
        async fn commands_report_their_status() {
            let limit = Duration::from_secs(10);
            run_command(&shell("exit 0"), limit).await.unwrap();
            let error = run_command(&shell("exit 3"), limit).await.unwrap_err();
            assert!(error.to_string().contains('3'), "{error}");
            let missing = ["/does/not/exist".to_owned()];
            let error = run_command(&missing, limit).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::NotFound);
            assert!(run_command(&[], limit).await.is_err());
        }

        #[tokio::test]
        async fn slow_commands_are_killed_with_their_children() {
            let directory = tempfile::tempdir().unwrap();
            let marker = directory.path().join("marker");
            // The marker would be written by a grandchild that outlives the shell.
            let script = format!("(sleep 1; : > '{}') & sleep 30", marker.display());
            let started = Instant::now();
            let error = run_command(&shell(&script), Duration::from_millis(100))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(5));
            if cfg!(target_os = "linux") {
                sleep(Duration::from_millis(1_500)).await;
                assert!(!marker.exists());
            }
        }

        #[test]
        fn the_monitor_runs_the_command_and_logs_failures_once() {
            let main = main_runtime();
            let directory = tempfile::tempdir().unwrap();
            let allowed = directory.path().join("allowed");
            let log = Arc::new(RingLog::default());
            let monitor = HealthMonitor::start_with_probe(
                fast_options(),
                Box::new(|_| Box::pin(async { Ok(()) })),
                main.handle().clone(),
                Heartbeat::Command(vec![
                    "test".to_owned(),
                    "-e".to_owned(),
                    allowed.display().to_string(),
                ]),
                Some(log.clone()),
            )
            .unwrap();
            let wait_for_events = |count| {
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                while log.len() < count {
                    assert!(std::time::Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
            };
            wait_for_events(2);
            thread::sleep(Duration::from_millis(100));
            assert_eq!(log.len(), 2, "a repeated failure is logged once");
            std::fs::write(&allowed, "").unwrap();
            wait_for_events(3);
            monitor.stop();
            let events = log.entries();
            assert!(events[1].message.contains("heartbeat command failed"));
            assert!(events[2].message.contains("works again"));
        }
    }
}

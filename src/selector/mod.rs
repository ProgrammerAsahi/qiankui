//! Relay groups with per-member circuit breakers.
//!
//! A [`RelayGroup`] holds relay members in priority order. Each member has its own
//! health state machine (`Healthy -> Suspect -> Open -> HalfOpen -> Healthy`), kept
//! per group so that one group's view of a shared relay never affects another group.
//!
//! Opening a stream tries members in priority order and fails over only for errors that
//! are [retryable before data](TransportError::is_retryable_before_data). A member whose
//! local stream pool is full counts as busy, not as unhealthy: the stream spills over to
//! the next member, and only if none can take it waits for a slot. A group never
//! borrows members from another group: when all of its members fail, it rejects the
//! request (or, only if configured, dials the target directly).

use std::{
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::SocketAddr,
    sync::Mutex,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};

use crate::{
    Target,
    error::{TARGET_DIAL_STAGE, TransportError},
    socket,
    transport::{BoxedStream, Carrier, OpenContext, OpenError, StreamOpener},
};

/// How long a stream waits for a slot in a full pool before it tries the next member.
const SPILL_WAIT: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HealthState {
    Healthy,
    Suspect,
    Open,
    HalfOpen,
}

impl HealthState {
    /// A stable lowercase name, as shown by `qiankui status`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Suspect => "suspect",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }
}

impl std::fmt::Display for HealthState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectorPolicy {
    /// Consecutive relay failures that mark a member suspect (deprioritized).
    pub suspect_threshold: u32,
    /// Consecutive relay failures that open the breaker.
    pub open_threshold: u32,
    /// Cooldown after the first opening; doubled on every re-opening.
    pub base_cooldown: Duration,
    /// Upper bound for the cooldown, including jitter.
    pub max_cooldown: Duration,
    /// Extra cooldown of up to this percentage, derived deterministically per member.
    pub jitter_percent: u32,
    /// Minimum time a member stays in a degraded state before it may improve.
    pub min_state_hold: Duration,
    /// Concurrent probes admitted while half-open.
    pub half_open_probes: u32,
    /// Consecutive successful probes needed to close the breaker again.
    pub recovery_successes: u32,
}

impl Default for SelectorPolicy {
    fn default() -> Self {
        Self {
            suspect_threshold: 1,
            open_threshold: 3,
            base_cooldown: Duration::from_secs(10),
            max_cooldown: Duration::from_secs(120),
            jitter_percent: 20,
            min_state_hold: Duration::from_secs(2),
            half_open_probes: 1,
            recovery_successes: 2,
        }
    }
}

impl SelectorPolicy {
    pub fn validate(&self) -> Result<(), TransportError> {
        let invalid = |message: &str| Err(TransportError::InvalidConfig(message.to_owned()));
        if self.suspect_threshold == 0 || self.open_threshold < self.suspect_threshold {
            return invalid("selector thresholds require 1 <= suspect_threshold <= open_threshold");
        }
        if self.base_cooldown.is_zero() || self.max_cooldown < self.base_cooldown {
            return invalid("selector cooldowns require 0 < base_cooldown <= max_cooldown");
        }
        if self.half_open_probes == 0 || self.recovery_successes == 0 {
            return invalid("selector half-open probes and recovery successes must be positive");
        }
        if self.jitter_percent > 100 {
            return invalid("selector jitter must be at most 100 percent");
        }
        Ok(())
    }
}

/// What a group does when none of its members can carry a request.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupFailurePolicy {
    /// Fail the request. Traffic never leaves through another group or directly.
    #[default]
    Reject,
    /// Dial the target directly from this machine (fail-open; reveals the local IP).
    Direct,
}

impl GroupFailurePolicy {
    /// The configuration spelling (`reject` or `direct`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Direct => "direct",
        }
    }
}

/// A point-in-time view of one member's circuit breaker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberHealth {
    pub name: String,
    pub state: HealthState,
    /// How many times the breaker has opened since the member was last stably healthy.
    pub openings: u32,
}

/// How a member may be used for the next attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Normal,
    Probe,
}

/// Circuit-breaker state for one member of one group.
#[derive(Debug)]
pub struct HealthTracker {
    state: HealthState,
    since: Instant,
    consecutive_failures: u32,
    consecutive_successes: u32,
    openings: u32,
    open_until: Instant,
    probes_in_flight: u32,
    failed_epochs: Vec<u64>,
    jitter_seed: u64,
    identity_failed: bool,
    overload_only_failures: bool,
    opened_by_overload: bool,
}

impl HealthTracker {
    pub fn new(jitter_seed: u64, now: Instant) -> Self {
        Self {
            state: HealthState::Healthy,
            since: now,
            consecutive_failures: 0,
            consecutive_successes: 0,
            openings: 0,
            open_until: now,
            probes_in_flight: 0,
            failed_epochs: Vec::new(),
            jitter_seed,
            identity_failed: false,
            overload_only_failures: true,
            opened_by_overload: false,
        }
    }

    pub fn state(&self) -> HealthState {
        self.state
    }

    /// How many times the breaker has opened since the member was last stably healthy.
    pub fn openings(&self) -> u32 {
        self.openings
    }

    pub fn is_identity_failed(&self) -> bool {
        self.identity_failed
    }

    /// Whether the breaker opened solely because the authenticated relay reported
    /// saturation (`RelayOverloaded`). Such a member is still probed for liveness so the
    /// health monitor does not fail open while traffic is actively being served.
    pub fn is_overload_open(&self) -> bool {
        self.state == HealthState::Open && self.opened_by_overload && !self.identity_failed
    }

    fn enter(&mut self, state: HealthState, now: Instant) {
        self.state = state;
        self.since = now;
    }

    /// Whether the member may be used now, without reserving anything.
    pub fn is_available(&self, policy: &SelectorPolicy, now: Instant) -> bool {
        match self.state {
            HealthState::Healthy | HealthState::Suspect => true,
            HealthState::Open => now >= self.open_until,
            HealthState::HalfOpen => self.probes_in_flight < policy.half_open_probes,
        }
    }

    /// Reserves an attempt. Probes must be finished with a report or [`Self::release`].
    pub fn try_admit(&mut self, policy: &SelectorPolicy, now: Instant) -> Option<Admission> {
        match self.state {
            HealthState::Healthy | HealthState::Suspect => Some(Admission::Normal),
            HealthState::Open if now < self.open_until => None,
            HealthState::Open => {
                self.enter(HealthState::HalfOpen, now);
                self.consecutive_successes = 0;
                self.probes_in_flight = 1;
                Some(Admission::Probe)
            }
            HealthState::HalfOpen if self.probes_in_flight < policy.half_open_probes => {
                self.probes_in_flight += 1;
                Some(Admission::Probe)
            }
            HealthState::HalfOpen => None,
        }
    }

    /// Releases a probe slot without recording an outcome.
    pub fn release(&mut self, admission: Admission) {
        if admission == Admission::Probe {
            self.probes_in_flight = self.probes_in_flight.saturating_sub(1);
        }
    }

    pub fn record_success(&mut self, admission: Admission, policy: &SelectorPolicy, now: Instant) {
        self.release(admission);
        self.consecutive_failures = 0;
        self.failed_epochs.clear();
        self.identity_failed = false;
        self.overload_only_failures = true;
        if self.state != HealthState::Open {
            self.opened_by_overload = false;
        }
        match self.state {
            HealthState::Healthy => {
                // A long healthy stretch forgets earlier openings.
                if now.saturating_duration_since(self.since) >= policy.max_cooldown {
                    self.openings = 0;
                }
            }
            HealthState::Suspect => {
                if now.saturating_duration_since(self.since) >= policy.min_state_hold {
                    self.enter(HealthState::Healthy, now);
                }
            }
            HealthState::HalfOpen => {
                if admission != Admission::Probe {
                    return;
                }
                self.consecutive_successes += 1;
                if self.consecutive_successes >= policy.recovery_successes
                    && now.saturating_duration_since(self.since) >= policy.min_state_hold
                {
                    self.consecutive_successes = 0;
                    self.enter(HealthState::Healthy, now);
                }
            }
            // A stream admitted before the breaker opened succeeded late; it is not
            // enough to close the breaker early.
            HealthState::Open => {}
        }
    }

    /// Records a failure. Returns whether it counted against the member.
    ///
    /// Failures that do not implicate the relay are ignored (and target-scoped protocol
    /// responses during a HalfOpen probe prove the relay itself is alive), as are repeated
    /// failures reported for the same `session_epoch` (one dead session is one fault).
    pub fn record_failure(
        &mut self,
        admission: Admission,
        error: &TransportError,
        session_epoch: Option<u64>,
        policy: &SelectorPolicy,
        now: Instant,
    ) -> bool {
        if !error.counts_against_relay() {
            if admission == Admission::Probe
                && matches!(error.scope(), crate::error::ErrorScope::Target)
            {
                self.record_success(admission, policy, now);
            } else {
                self.release(admission);
            }
            return false;
        }
        self.release(admission);
        // Ignore late Normal failures that arrive after the member has already entered
        // HalfOpen so stale pre-breaker requests cannot re-open a fresh probe cycle.
        if self.state == HealthState::HalfOpen && admission == Admission::Normal {
            return false;
        }
        // Only session failures carry an epoch. Independent responses on a live
        // session each contribute to the breaker; distinct dead sessions arriving
        // interleaved (e.g. A, B, A) still count only once per epoch.
        if let Some(epoch) = session_epoch {
            if self.failed_epochs.contains(&epoch) {
                return false;
            }
            const MAX_TRACKED_EPOCHS: usize = 16;
            if self.failed_epochs.len() >= MAX_TRACKED_EPOCHS {
                self.failed_epochs.remove(0);
            }
            self.failed_epochs.push(epoch);
        }
        if matches!(error, TransportError::TlsIdentityFailed(_)) {
            self.identity_failed = true;
        }
        let is_overload = matches!(error, TransportError::RelayOverloaded);
        if self.consecutive_failures == 0 || self.state == HealthState::HalfOpen {
            self.overload_only_failures = is_overload;
        } else if !is_overload {
            self.overload_only_failures = false;
        }
        self.consecutive_successes = 0;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        match self.state {
            HealthState::HalfOpen => self.open(policy, now),
            HealthState::Open => {
                if !is_overload {
                    self.opened_by_overload = false;
                }
            }
            HealthState::Healthy | HealthState::Suspect => {
                if self.consecutive_failures >= policy.open_threshold {
                    self.open(policy, now);
                } else if self.consecutive_failures >= policy.suspect_threshold
                    && self.state == HealthState::Healthy
                {
                    self.enter(HealthState::Suspect, now);
                }
            }
        }
        true
    }

    fn open(&mut self, policy: &SelectorPolicy, now: Instant) {
        self.openings = self.openings.saturating_add(1);
        let cooldown = self.cooldown(policy).max(policy.min_state_hold);
        self.open_until = now + cooldown;
        self.probes_in_flight = 0;
        self.opened_by_overload = self.overload_only_failures && !self.identity_failed;
        self.enter(HealthState::Open, now);
    }

    /// Exponential cooldown with deterministic, bounded jitter.
    pub fn cooldown(&self, policy: &SelectorPolicy) -> Duration {
        let exponent = self.openings.saturating_sub(1).min(16);
        let base = policy
            .base_cooldown
            .saturating_mul(1 << exponent)
            .min(policy.max_cooldown);
        let mut hasher = DefaultHasher::new();
        (self.jitter_seed, self.openings).hash(&mut hasher);
        let percent = if policy.jitter_percent == 0 {
            0
        } else {
            hasher.finish() % (u64::from(policy.jitter_percent) + 1)
        };
        let jitter = base.mul_f64(percent as f64 / 100.0);
        (base + jitter).min(policy.max_cooldown)
    }
}

struct Member<C> {
    name: String,
    opener: C,
    health: Mutex<HealthTracker>,
}

/// A prioritized set of relays that serves one route.
pub struct RelayGroup<C = Carrier> {
    name: String,
    members: Vec<Member<C>>,
    policy: SelectorPolicy,
    on_failure: GroupFailurePolicy,
    outbound_mark: Option<u32>,
}

impl<C> RelayGroup<C> {
    pub fn new(
        name: impl Into<String>,
        members: Vec<(String, C)>,
        policy: SelectorPolicy,
        on_failure: GroupFailurePolicy,
    ) -> Result<Self, TransportError> {
        let name = name.into();
        policy.validate()?;
        if members.is_empty() {
            return Err(TransportError::InvalidConfig(format!(
                "group {name} has no members"
            )));
        }
        let now = Instant::now();
        let members = members
            .into_iter()
            .map(|(member, opener)| {
                let mut hasher = DefaultHasher::new();
                (&name, &member).hash(&mut hasher);
                Member {
                    health: Mutex::new(HealthTracker::new(hasher.finish(), now)),
                    name: member,
                    opener,
                }
            })
            .collect();
        Ok(Self {
            name,
            members,
            policy,
            on_failure,
            outbound_mark: None,
        })
    }

    /// Sets the Linux `SO_MARK` used by [`GroupFailurePolicy::Direct`] connections.
    pub fn with_outbound_mark(mut self, mark: Option<u32>) -> Self {
        self.outbound_mark = mark;
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn on_failure(&self) -> GroupFailurePolicy {
        self.on_failure
    }

    pub fn member_names(&self) -> impl Iterator<Item = &str> {
        self.members.iter().map(|member| member.name.as_str())
    }

    pub fn health(&self, member: &str) -> Option<HealthState> {
        self.members
            .iter()
            .find(|candidate| candidate.name == member)
            .map(|member| member.tracker().state())
    }

    /// The health of every member, in priority order.
    pub fn member_health(&self) -> Vec<MemberHealth> {
        self.members
            .iter()
            .map(|member| {
                let tracker = member.tracker();
                MemberHealth {
                    name: member.name.clone(),
                    state: tracker.state(),
                    openings: tracker.openings(),
                }
            })
            .collect()
    }

    /// Reports a failure observed after a stream was opened, such as a session drop.
    pub fn report_failure(
        &self,
        member: &str,
        error: &TransportError,
        session_epoch: Option<u64>,
    ) -> bool {
        self.members
            .iter()
            .find(|candidate| candidate.name == member)
            .is_some_and(|member| {
                member.tracker().record_failure(
                    Admission::Normal,
                    error,
                    session_epoch,
                    &self.policy,
                    Instant::now(),
                )
            })
    }

    /// Available member indices in priority order.
    ///
    /// Suspect members keep their place so that they either recover or accumulate
    /// failures until the breaker opens; open members are skipped until their
    /// cooldown ends, and a recovered primary then takes traffic back from its backup.
    fn plan(&self, now: Instant) -> Vec<usize> {
        self.members
            .iter()
            .enumerate()
            .filter(|(_, member)| member.tracker().is_available(&self.policy, now))
            .map(|(index, _)| index)
            .collect()
    }
}

impl<C> Member<C> {
    fn tracker(&self) -> std::sync::MutexGuard<'_, HealthTracker> {
        self.health.lock().expect("relay health lock poisoned")
    }
}

/// An admitted attempt; releases its probe slot if dropped without a report.
struct Attempt<'a, C> {
    member: &'a Member<C>,
    policy: &'a SelectorPolicy,
    admission: Option<Admission>,
}

impl<C> Attempt<'_, C> {
    fn succeeded(mut self) {
        if let Some(admission) = self.admission.take() {
            self.member
                .tracker()
                .record_success(admission, self.policy, Instant::now());
        }
    }

    /// Records a failure; failures sharing a `session_epoch` count as one fault.
    fn failed(mut self, error: &TransportError, session_epoch: Option<u64>) {
        if let Some(admission) = self.admission.take() {
            self.member.tracker().record_failure(
                admission,
                error,
                session_epoch,
                self.policy,
                Instant::now(),
            );
        }
    }
}

impl<C> Drop for Attempt<'_, C> {
    fn drop(&mut self) {
        if let Some(admission) = self.admission.take() {
            self.member.tracker().release(admission);
        }
    }
}

impl<C> RelayGroup<C> {
    /// Runs one attempt on a member and records its outcome; `None` if the member's
    /// breaker does not admit it.
    async fn attempt(
        &self,
        index: usize,
        open: impl Future<Output = Result<BoxedStream, OpenError>> + Send,
    ) -> Option<Result<BoxedStream, TransportError>> {
        let member = &self.members[index];
        let admission = member.tracker().try_admit(&self.policy, Instant::now())?;
        let attempt = Attempt {
            member,
            policy: &self.policy,
            admission: Some(admission),
        };
        Some(match open.await {
            Ok(stream) => {
                attempt.succeeded();
                Ok(stream)
            }
            Err(OpenError {
                error,
                session_epoch,
            }) => {
                attempt.failed(&error, session_epoch);
                Err(error)
            }
        })
    }
}

/// The context for one of several `candidates`: while another member may have room, a
/// full pool is given up quickly. A lone candidate is worth waiting for.
fn spill_context(ctx: &OpenContext, candidates: usize) -> OpenContext {
    OpenContext {
        pool_wait: if candidates > 1 {
            Some(
                ctx.pool_wait
                    .map_or(SPILL_WAIT, |wait| wait.min(SPILL_WAIT)),
            )
        } else {
            ctx.pool_wait
        },
        ..ctx.clone()
    }
}

impl<C: StreamOpener> StreamOpener for RelayGroup<C> {
    async fn open_tcp(
        &self,
        target: Target,
        ctx: &OpenContext,
    ) -> Result<BoxedStream, TransportError> {
        let open = async |index: usize, ctx: &OpenContext| {
            let opener = &self.members[index].opener;
            self.attempt(index, opener.open_tcp_detailed(target.clone(), ctx))
                .await
        };
        let candidates = self.plan(Instant::now());
        let member_ctx = spill_context(ctx, candidates.len());
        let mut last_error = None;
        let mut saturated = None;
        for &index in &candidates {
            if Instant::now() >= ctx.deadline {
                last_error = Some(TransportError::DeadlineExceeded {
                    stage: "relay_selection",
                });
                break;
            }
            match open(index, &member_ctx).await {
                None => {}
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(error)) if !error.is_retryable_before_data() => return Err(error),
                Some(Err(error @ TransportError::LocalOverloaded(_))) => {
                    saturated.get_or_insert((index, error));
                }
                Some(Err(error)) => last_error = Some(error),
            }
        }
        // No other member took the stream, so wait for the preferred one that is full. It
        // is reachable: a full pool is never a reason to dial directly.
        if let Some((index, error)) = saturated {
            if candidates.len() == 1 || Instant::now() >= ctx.deadline {
                return Err(error);
            }
            return open(index, ctx).await.unwrap_or(Err(error));
        }

        let any_identity_failed = self
            .members
            .iter()
            .any(|member| member.tracker().is_identity_failed());
        match self.on_failure {
            GroupFailurePolicy::Direct if !any_identity_failed => {
                dial_direct(&target, ctx.deadline, self.outbound_mark).await
            }
            GroupFailurePolicy::Reject | GroupFailurePolicy::Direct => Err(last_error
                .unwrap_or_else(|| {
                    if any_identity_failed {
                        TransportError::TlsIdentityFailed(format!(
                            "group {} disabled after TLS identity failure; direct fallback refused",
                            self.name
                        ))
                    } else {
                        TransportError::RelayConnectFailed(format!(
                            "no relay in group {} is available",
                            self.name
                        ))
                    }
                })),
        }
    }
}

impl RelayGroup {
    /// Whether any member can carry `cmd = DNS` streams.
    pub fn supports_dns(&self) -> bool {
        self.members
            .iter()
            .any(|member| matches!(member.opener, Carrier::H2Stream(_)))
    }

    /// Opens a DNS stream through the first available `h2-stream` member.
    ///
    /// Each member gets an equal share of the time left, so an unresponsive primary does
    /// not keep its backup from being tried. [`GroupFailurePolicy::Direct`] never
    /// applies: a DNS query has no direct equivalent that would keep it private.
    pub async fn open_dns(&self, ctx: &OpenContext) -> Result<BoxedStream, TransportError> {
        let candidates: Vec<_> = self
            .plan(Instant::now())
            .into_iter()
            .filter_map(|index| match &self.members[index].opener {
                Carrier::H2Stream(transport) => Some((index, transport)),
                Carrier::H1Connect(_) => None,
            })
            .collect();
        let mut last_error = None;
        let mut saturated = None;
        for (tried, &(index, transport)) in candidates.iter().enumerate() {
            let share = ctx.remaining() / (candidates.len() - tried) as u32;
            let member_ctx = OpenContext {
                deadline: Instant::now() + share,
                ..spill_context(ctx, candidates.len())
            };
            match self
                .attempt(index, transport.open_dns_detailed(&member_ctx))
                .await
            {
                None => {}
                Some(Ok(stream)) => return Ok(stream),
                Some(Err(error @ TransportError::LocalOverloaded(_))) => {
                    saturated.get_or_insert((index, transport, error));
                }
                // An older relay without DNS support does not rule out the next one.
                Some(Err(error))
                    if !error.is_retryable_before_data()
                        && !matches!(error, TransportError::UnsupportedCapability(_)) =>
                {
                    return Err(error);
                }
                Some(Err(error)) => last_error = Some(error),
            }
        }
        if let Some((index, transport, error)) = saturated {
            if candidates.len() == 1 || ctx.remaining().is_zero() {
                return Err(error);
            }
            return self
                .attempt(index, transport.open_dns_detailed(ctx))
                .await
                .unwrap_or(Err(error));
        }
        Err(last_error.unwrap_or_else(|| self.unavailable()))
    }

    /// Checks end to end that at least one member that new streams may use right now
    /// (or a member whose breaker opened solely from authenticated saturation) answers.
    /// Never affects the circuit breakers.
    ///
    /// Members are probed in priority order with a staggered start, so an unresponsive
    /// primary leaves enough time for its backup. Authenticated overload evidence is
    /// preserved even if another member fails afterwards.
    pub async fn probe(&self, ctx: &OpenContext) -> Result<Duration, TransportError> {
        let now = Instant::now();
        let mut candidates = self.plan(now);
        for (index, member) in self.members.iter().enumerate() {
            if !candidates.contains(&index) && member.tracker().is_overload_open() {
                candidates.push(index);
            }
        }
        let stagger = ctx.remaining() / (candidates.len() as u32 + 1);
        let mut attempts = JoinSet::new();
        for (position, index) in candidates.into_iter().enumerate() {
            let carrier = self.members[index].opener.clone();
            let ctx = ctx.clone();
            attempts.spawn(async move {
                sleep(stagger * position as u32).await;
                carrier.probe(&ctx).await
            });
        }
        let mut last_error = None;
        let mut overloaded = None;
        while let Some(finished) = attempts.join_next().await {
            match finished {
                Ok(Ok(elapsed)) => return Ok(elapsed),
                Ok(Err(
                    error @ (TransportError::LocalOverloaded(_) | TransportError::RelayOverloaded),
                )) => {
                    overloaded.get_or_insert(error);
                }
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => last_error = Some(TransportError::Cancelled),
            }
        }
        Err(overloaded
            .or(last_error)
            .unwrap_or_else(|| self.unavailable()))
    }

    fn unavailable(&self) -> TransportError {
        TransportError::RelayConnectFailed(format!("no relay in group {} is available", self.name))
    }
}

async fn dial_direct(
    target: &Target,
    deadline: Instant,
    mark: Option<u32>,
) -> Result<BoxedStream, TransportError> {
    let host = target.host_str();
    let addrs = match timeout_at(
        deadline,
        tokio::net::lookup_host((host.as_ref(), target.port())),
    )
    .await
    {
        Err(_) => {
            return Err(TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE,
            });
        }
        Ok(Err(_)) => return Err(TransportError::TargetDnsFailed),
        Ok(Ok(addrs)) => addrs,
    };
    let candidates: Vec<_> = addrs
        .filter(|address| crate::policy::is_public_address(address.ip()))
        .collect();
    let stream = dial_direct_candidates(&candidates, deadline, |address| {
        socket::connect(address, mark)
    })
    .await?;
    let _ = stream.set_nodelay(true);
    Ok(Box::new(stream))
}

async fn dial_direct_candidates<T, F: Future<Output = io::Result<T>>>(
    candidates: &[SocketAddr],
    deadline: Instant,
    mut connect: impl FnMut(SocketAddr) -> F,
) -> Result<T, TransportError> {
    if candidates.is_empty() {
        return Err(TransportError::PolicyDenied);
    }
    for (index, &address) in candidates.iter().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let left = u32::try_from(candidates.len() - index).unwrap_or(u32::MAX);
        let attempt_deadline = now + (deadline - now) / left;
        if let Ok(Ok(stream)) = timeout_at(attempt_deadline, connect(address)).await {
            return Ok(stream);
        }
    }

    if Instant::now() >= deadline {
        Err(TransportError::DeadlineExceeded {
            stage: TARGET_DIAL_STAGE,
        })
    } else {
        Err(TransportError::TargetConnectFailed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    fn policy() -> SelectorPolicy {
        SelectorPolicy {
            min_state_hold: Duration::from_secs(1),
            jitter_percent: 0,
            ..SelectorPolicy::default()
        }
    }

    fn relay_error() -> TransportError {
        TransportError::RelayConnectFailed("refused".into())
    }

    fn fail(tracker: &mut HealthTracker, policy: &SelectorPolicy, now: Instant) -> bool {
        let admission = tracker.try_admit(policy, now).expect("member admits");
        tracker.record_failure(admission, &relay_error(), None, policy, now)
    }

    fn succeed(tracker: &mut HealthTracker, policy: &SelectorPolicy, now: Instant) {
        let admission = tracker.try_admit(policy, now).expect("member admits");
        tracker.record_success(admission, policy, now);
    }

    #[tokio::test(start_paused = true)]
    async fn u28_direct_dial_gives_a_stalled_first_candidate_only_its_share() {
        let addresses = [
            "[2606:4700::1111]:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        ];
        let started = Instant::now();
        let budget = Duration::from_secs(10);
        let connected =
            dial_direct_candidates(&addresses, started + budget, |address| async move {
                if address == addresses[0] {
                    std::future::pending().await
                } else {
                    Ok(address)
                }
            })
            .await;
        assert_eq!(connected, Ok(addresses[1]));
        assert!(started.elapsed() < budget);
    }

    #[test]
    fn walks_the_full_state_machine() {
        let policy = policy();
        let start = Instant::now();
        let mut tracker = HealthTracker::new(7, start);
        assert_eq!(tracker.state(), HealthState::Healthy);

        fail(&mut tracker, &policy, start);
        assert_eq!(tracker.state(), HealthState::Suspect);
        fail(&mut tracker, &policy, start);
        assert_eq!(tracker.state(), HealthState::Suspect);
        fail(&mut tracker, &policy, start);
        assert_eq!(tracker.state(), HealthState::Open);

        // Open members admit nothing until the cooldown elapses.
        let during = start + Duration::from_secs(9);
        assert_eq!(tracker.try_admit(&policy, during), None);

        let after = start + Duration::from_secs(10);
        assert_eq!(tracker.try_admit(&policy, after), Some(Admission::Probe));
        assert_eq!(tracker.state(), HealthState::HalfOpen);
        // Only one concurrent probe.
        assert_eq!(tracker.try_admit(&policy, after), None);
        tracker.record_success(Admission::Probe, &policy, after);
        assert_eq!(tracker.state(), HealthState::HalfOpen);

        let later = after + Duration::from_secs(1);
        succeed(&mut tracker, &policy, later);
        assert_eq!(tracker.state(), HealthState::Healthy);
    }

    #[test]
    fn failed_probe_reopens_with_a_longer_cooldown() {
        let policy = policy();
        let start = Instant::now();
        let mut tracker = HealthTracker::new(1, start);
        for _ in 0..3 {
            fail(&mut tracker, &policy, start);
        }
        assert_eq!(tracker.cooldown(&policy), Duration::from_secs(10));

        let probe_time = start + Duration::from_secs(10);
        fail(&mut tracker, &policy, probe_time);
        assert_eq!(tracker.state(), HealthState::Open);
        assert_eq!(tracker.cooldown(&policy), Duration::from_secs(20));
        assert_eq!(
            tracker.try_admit(&policy, probe_time + Duration::from_secs(19)),
            None
        );
        assert_eq!(
            tracker.try_admit(&policy, probe_time + Duration::from_secs(20)),
            Some(Admission::Probe)
        );

        // The cooldown never exceeds the configured maximum.
        tracker.openings = 30;
        assert_eq!(tracker.cooldown(&policy), policy.max_cooldown);
    }

    #[test]
    fn jitter_is_deterministic_and_bounded() {
        let policy = SelectorPolicy {
            jitter_percent: 20,
            ..SelectorPolicy::default()
        };
        let now = Instant::now();
        for seed in 0..64 {
            let mut tracker = HealthTracker::new(seed, now);
            tracker.openings = 1;
            let cooldown = tracker.cooldown(&policy);
            assert!(cooldown >= policy.base_cooldown, "{cooldown:?}");
            assert!(
                cooldown <= policy.base_cooldown.mul_f64(1.2),
                "{cooldown:?}"
            );
            assert_eq!(cooldown, tracker.cooldown(&policy));
        }
    }

    #[test]
    fn session_epochs_deduplicate_failures() {
        let policy = policy();
        let now = Instant::now();
        let mut tracker = HealthTracker::new(0, now);
        let error = TransportError::SessionClosed;
        assert!(tracker.record_failure(Admission::Normal, &error, Some(42), &policy, now));
        for _ in 0..100 {
            assert!(!tracker.record_failure(Admission::Normal, &error, Some(42), &policy, now));
        }
        assert_eq!(tracker.state(), HealthState::Suspect);
        assert_eq!(tracker.consecutive_failures, 1);

        assert!(tracker.record_failure(Admission::Normal, &error, Some(43), &policy, now));
        assert_eq!(tracker.consecutive_failures, 2);
    }

    #[test]
    fn target_and_policy_errors_never_trip_the_breaker() {
        let policy = policy();
        let now = Instant::now();
        let mut tracker = HealthTracker::new(0, now);
        for error in [
            TransportError::PolicyDenied,
            TransportError::TargetDnsFailed,
            TransportError::TargetConnectFailed,
            TransportError::DeadlineExceeded {
                stage: TARGET_DIAL_STAGE,
            },
            TransportError::AuthenticationRejected,
            TransportError::Cancelled,
        ] {
            for _ in 0..10 {
                assert!(!tracker.record_failure(Admission::Normal, &error, None, &policy, now));
            }
        }
        assert_eq!(tracker.state(), HealthState::Healthy);
    }

    #[test]
    fn holds_degraded_states_to_avoid_flapping() {
        let policy = policy();
        let start = Instant::now();
        let mut tracker = HealthTracker::new(0, start);
        fail(&mut tracker, &policy, start);
        assert_eq!(tracker.state(), HealthState::Suspect);
        // An immediate success does not restore the member yet.
        succeed(&mut tracker, &policy, start + Duration::from_millis(100));
        assert_eq!(tracker.state(), HealthState::Suspect);
        succeed(&mut tracker, &policy, start + Duration::from_secs(1));
        assert_eq!(tracker.state(), HealthState::Healthy);

        // Half-open recovery also respects the hold period.
        let policy = SelectorPolicy {
            min_state_hold: Duration::from_secs(5),
            ..policy
        };
        let mut tracker = HealthTracker::new(0, start);
        for _ in 0..3 {
            fail(&mut tracker, &policy, start);
        }
        let probe = start + Duration::from_secs(10);
        succeed(&mut tracker, &policy, probe);
        succeed(&mut tracker, &policy, probe + Duration::from_secs(1));
        assert_eq!(tracker.state(), HealthState::HalfOpen);
        succeed(&mut tracker, &policy, probe + Duration::from_secs(5));
        assert_eq!(tracker.state(), HealthState::Healthy);
    }

    #[test]
    fn released_probes_free_their_slot() {
        let policy = policy();
        let start = Instant::now();
        let mut tracker = HealthTracker::new(0, start);
        for _ in 0..3 {
            fail(&mut tracker, &policy, start);
        }
        let after = start + Duration::from_secs(10);
        let probe = tracker.try_admit(&policy, after).unwrap();
        tracker.release(probe);
        assert_eq!(tracker.try_admit(&policy, after), Some(Admission::Probe));
    }

    #[test]
    fn rejects_invalid_policies() {
        for policy in [
            SelectorPolicy {
                suspect_threshold: 0,
                ..SelectorPolicy::default()
            },
            SelectorPolicy {
                open_threshold: 0,
                ..SelectorPolicy::default()
            },
            SelectorPolicy {
                max_cooldown: Duration::from_secs(1),
                ..SelectorPolicy::default()
            },
            SelectorPolicy {
                half_open_probes: 0,
                ..SelectorPolicy::default()
            },
        ] {
            assert!(policy.validate().is_err(), "{policy:?}");
        }
        assert!(
            RelayGroup::<Fake>::new("empty", Vec::new(), policy(), GroupFailurePolicy::Reject)
                .is_err()
        );
    }

    /// A scripted opener that always fails with one error (or succeeds when `None`).
    struct Fake {
        error: Option<TransportError>,
        session_epoch: Option<u64>,
        calls: Arc<AtomicUsize>,
    }

    impl Fake {
        fn new(error: Option<TransportError>) -> (Self, Arc<AtomicUsize>) {
            let calls = Arc::new(AtomicUsize::new(0));
            (
                Self {
                    error,
                    session_epoch: None,
                    calls: calls.clone(),
                },
                calls,
            )
        }
    }

    impl StreamOpener for Fake {
        async fn open_tcp(
            &self,
            _target: Target,
            _ctx: &OpenContext,
        ) -> Result<BoxedStream, TransportError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.error {
                Some(error) => Err(error.clone()),
                None => Ok(Box::new(tokio::io::empty())),
            }
        }

        async fn open_tcp_detailed(
            &self,
            target: Target,
            ctx: &OpenContext,
        ) -> Result<BoxedStream, OpenError> {
            let session_epoch = self.session_epoch;
            // Let every concurrent open start before any of them reports.
            tokio::task::yield_now().await;
            self.open_tcp(target, ctx)
                .await
                .map_err(|error| OpenError::new(error, session_epoch))
        }
    }

    fn target() -> Target {
        Target::new("192.0.2.1", 443).unwrap()
    }

    fn ctx() -> OpenContext {
        OpenContext::with_timeout(Duration::from_secs(5))
    }

    #[tokio::test]
    async fn fails_over_to_the_backup_on_relay_errors() {
        let (primary, primary_calls) = Fake::new(Some(relay_error()));
        let (backup, backup_calls) = Fake::new(None);
        let group = RelayGroup::new(
            "default",
            vec![("primary".into(), primary), ("backup".into(), backup)],
            policy(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();

        for _ in 0..5 {
            assert!(group.open_tcp(target(), &ctx()).await.is_ok());
        }
        // The primary opened after three failures and is no longer attempted.
        assert_eq!(primary_calls.load(Ordering::SeqCst), 3);
        assert_eq!(backup_calls.load(Ordering::SeqCst), 5);
        assert_eq!(group.health("primary"), Some(HealthState::Open));
        assert_eq!(group.health("backup"), Some(HealthState::Healthy));
    }

    #[tokio::test]
    async fn target_errors_propagate_without_failover() {
        for error in [
            TransportError::PolicyDenied,
            TransportError::TargetDnsFailed,
            TransportError::TargetConnectFailed,
            TransportError::AuthenticationRejected,
            TransportError::TlsIdentityFailed("unknown issuer".into()),
        ] {
            let (primary, primary_calls) = Fake::new(Some(error.clone()));
            let (backup, backup_calls) = Fake::new(None);
            let group = RelayGroup::new(
                "default",
                vec![("primary".into(), primary), ("backup".into(), backup)],
                policy(),
                GroupFailurePolicy::Reject,
            )
            .unwrap();
            for _ in 0..3 {
                let result = group.open_tcp(target(), &ctx()).await;
                assert_eq!(result.err(), Some(error.clone()));
            }
            assert_eq!(primary_calls.load(Ordering::SeqCst), 3);
            assert_eq!(backup_calls.load(Ordering::SeqCst), 0, "{error:?}");
            if error.counts_against_relay() {
                // A relay-side identity failure opens the breaker; later requests then
                // skip the primary, but no single request ever silently failed over.
                assert_eq!(group.health("primary"), Some(HealthState::Open));
            } else {
                assert_eq!(group.health("primary"), Some(HealthState::Healthy));
                let result = group.open_tcp(target(), &ctx()).await;
                assert_eq!(result.err(), Some(error.clone()));
                assert_eq!(backup_calls.load(Ordering::SeqCst), 0, "{error:?}");
            }
        }
    }

    #[tokio::test]
    async fn exhausted_groups_reject_and_stay_isolated() {
        let (jp, jp_calls) = Fake::new(None);
        let (us, us_calls) = Fake::new(Some(relay_error()));
        let jp = RelayGroup::new(
            "jp",
            vec![("jp-1".into(), jp)],
            policy(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();
        let us = RelayGroup::new(
            "us",
            vec![("us-1".into(), us)],
            policy(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();

        for _ in 0..5 {
            let error = us.open_tcp(target(), &ctx()).await.err().unwrap();
            assert!(error.counts_against_relay(), "{error:?}");
        }
        assert_eq!(us_calls.load(Ordering::SeqCst), 3);
        assert_eq!(jp_calls.load(Ordering::SeqCst), 0);
        assert_eq!(us.health("us-1"), Some(HealthState::Open));

        assert!(jp.open_tcp(target(), &ctx()).await.is_ok());
        assert_eq!(jp_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn full_pools_spill_over_without_tripping_the_breaker() {
        let full = || TransportError::LocalOverloaded("h2 stream");
        let (primary, primary_calls) = Fake::new(Some(full()));
        let (backup, backup_calls) = Fake::new(None);
        let group = RelayGroup::new(
            "default",
            vec![("primary".into(), primary), ("backup".into(), backup)],
            policy(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();
        for _ in 0..10 {
            assert!(group.open_tcp(target(), &ctx()).await.is_ok());
        }
        // The primary stays healthy and keeps being preferred.
        assert_eq!(primary_calls.load(Ordering::SeqCst), 10);
        assert_eq!(backup_calls.load(Ordering::SeqCst), 10);
        assert_eq!(group.health("primary"), Some(HealthState::Healthy));

        // With every pool full, the error says so, even next to a broken member, and
        // nothing is dialed directly.
        for (backup_error, on_failure) in [
            (full(), GroupFailurePolicy::Reject),
            (full(), GroupFailurePolicy::Direct),
            (relay_error(), GroupFailurePolicy::Direct),
        ] {
            let (primary, primary_calls) = Fake::new(Some(full()));
            let (backup, backup_calls) = Fake::new(Some(backup_error));
            let group = RelayGroup::new(
                "default",
                vec![("primary".into(), primary), ("backup".into(), backup)],
                policy(),
                on_failure,
            )
            .unwrap();
            let error = group.open_tcp(target(), &ctx()).await.err();
            assert_eq!(error, Some(full()));
            // One quick attempt each, and then one that may wait.
            assert_eq!(primary_calls.load(Ordering::SeqCst), 2);
            assert_eq!(backup_calls.load(Ordering::SeqCst), 1);
            assert_eq!(group.health("primary"), Some(HealthState::Healthy));
        }
    }

    #[tokio::test]
    async fn stops_failing_over_once_the_deadline_passes() {
        let (primary, _) = Fake::new(Some(relay_error()));
        let (backup, backup_calls) = Fake::new(None);
        let group = RelayGroup::new(
            "default",
            vec![("primary".into(), primary), ("backup".into(), backup)],
            policy(),
            GroupFailurePolicy::Reject,
        )
        .unwrap();
        let expired = OpenContext {
            deadline: Instant::now(),
            ..ctx()
        };
        let error = group.open_tcp(target(), &expired).await.err().unwrap();
        assert!(
            matches!(error, TransportError::DeadlineExceeded { .. }),
            "{error:?}"
        );
        assert_eq!(backup_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn direct_policy_rejects_private_targets_and_identity_failures() {
        let (only, _) = Fake::new(Some(relay_error()));
        let group = RelayGroup::new(
            "fallback",
            vec![("only".into(), only)],
            policy(),
            GroupFailurePolicy::Direct,
        )
        .unwrap();
        let loopback = Target::new("127.0.0.1", 443).unwrap();
        assert_eq!(
            group.open_tcp(loopback, &ctx()).await.err(),
            Some(TransportError::PolicyDenied)
        );

        let (mitm, _) = Fake::new(Some(TransportError::TlsIdentityFailed("bad cert".into())));
        let identity_group = RelayGroup::new(
            "identity-protected",
            vec![("only".into(), mitm)],
            policy(),
            GroupFailurePolicy::Direct,
        )
        .unwrap();
        for _ in 0..3 {
            let err = identity_group.open_tcp(target(), &ctx()).await.err();
            assert!(matches!(err, Some(TransportError::TlsIdentityFailed(_))));
        }
        assert_eq!(identity_group.health("only"), Some(HealthState::Open));
        // Even once the breaker is open, Direct fallback must refuse to downgrade after
        // a TLS identity failure.
        let err = identity_group.open_tcp(target(), &ctx()).await.err();
        assert!(matches!(err, Some(TransportError::TlsIdentityFailed(_))));
    }

    #[tokio::test]
    async fn concurrent_failures_on_one_dead_session_count_as_one_fault() {
        let group_with = |session_epoch| {
            let (mut opener, calls) = Fake::new(Some(TransportError::SessionClosed));
            opener.session_epoch = session_epoch;
            let group = RelayGroup::new(
                "default",
                vec![("only".into(), opener)],
                policy(),
                GroupFailurePolicy::Reject,
            )
            .unwrap();
            (group, calls)
        };

        let ctx = ctx();
        let (group, calls) = group_with(Some(7));
        let (a, b, c) = tokio::join!(
            group.open_tcp(target(), &ctx),
            group.open_tcp(target(), &ctx),
            group.open_tcp(target(), &ctx),
        );
        for result in [a, b, c] {
            assert_eq!(result.err(), Some(TransportError::SessionClosed));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        // One dead session is one fault: the member is suspect, not open.
        assert_eq!(group.health("only"), Some(HealthState::Suspect));
        assert_eq!(
            group.members[0].tracker().consecutive_failures,
            1,
            "shared epoch must be deduplicated"
        );

        // The same three failures without a session epoch trip the breaker.
        let (group, _) = group_with(None);
        let _ = tokio::join!(
            group.open_tcp(target(), &ctx),
            group.open_tcp(target(), &ctx),
            group.open_tcp(target(), &ctx),
        );
        assert_eq!(group.health("only"), Some(HealthState::Open));
    }

    #[test]
    fn half_open_probe_treats_target_errors_as_relay_alive_and_ignores_late_normal_faults() {
        let p = SelectorPolicy {
            open_threshold: 1,
            recovery_successes: 1,
            min_state_hold: Duration::ZERO,
            base_cooldown: Duration::from_secs(5),
            jitter_percent: 0,
            ..policy()
        };
        let t0 = Instant::now();
        let mut tracker = HealthTracker::new(7, t0);
        let stale_normal = tracker.try_admit(&p, t0).unwrap();
        assert_eq!(stale_normal, Admission::Normal);

        // Open the breaker and advance past cooldown into HalfOpen.
        tracker.record_failure(Admission::Normal, &relay_error(), None, &p, t0);
        assert_eq!(tracker.state(), HealthState::Open);
        let t1 = t0 + Duration::from_secs(6);
        let probe = tracker.try_admit(&p, t1).unwrap();
        assert_eq!(probe, Admission::Probe);
        assert_eq!(tracker.state(), HealthState::HalfOpen);

        // A late failure from a Normal request admitted before opening must not re-open HalfOpen.
        assert!(!tracker.record_failure(stale_normal, &relay_error(), None, &p, t1));
        assert_eq!(tracker.state(), HealthState::HalfOpen);

        // A target-scoped error (e.g. HTTP 403/502/504) proves the relay is alive and recovers it.
        assert!(!tracker.record_failure(probe, &TransportError::PolicyDenied, None, &p, t1));
        assert_eq!(tracker.state(), HealthState::Healthy);
    }

    #[test]
    fn interleaved_two_session_failures_do_not_open_breaker() {
        let p = SelectorPolicy {
            suspect_threshold: 1,
            open_threshold: 3,
            min_state_hold: Duration::ZERO,
            ..policy()
        };
        let now = Instant::now();
        let mut tracker = HealthTracker::new(42, now);

        // Interleaved failures from only two distinct epochs (A, B, A, B) must count as 2 faults.
        assert!(tracker.record_failure(Admission::Normal, &relay_error(), Some(10), &p, now));
        assert!(tracker.record_failure(Admission::Normal, &relay_error(), Some(20), &p, now));
        assert!(!tracker.record_failure(Admission::Normal, &relay_error(), Some(10), &p, now));
        assert!(!tracker.record_failure(Admission::Normal, &relay_error(), Some(20), &p, now));
        assert_eq!(tracker.state(), HealthState::Suspect);
        assert_eq!(tracker.consecutive_failures, 2);

        // A third distinct failed session opens the breaker.
        assert!(tracker.record_failure(Admission::Normal, &relay_error(), Some(30), &p, now));
        assert_eq!(tracker.state(), HealthState::Open);

        // A subsequent recovery clears the tracked failed epochs.
        let later = now + Duration::from_secs(60);
        let probe = tracker.try_admit(&p, later).unwrap();
        tracker.record_success(probe, &p, later);
        assert!(tracker.failed_epochs.is_empty());
    }

    #[test]
    fn overload_only_open_is_distinguished_from_mixed_and_fault_open() {
        let p = SelectorPolicy {
            suspect_threshold: 1,
            open_threshold: 2,
            min_state_hold: Duration::ZERO,
            ..policy()
        };
        let now = Instant::now();

        // Pure RelayOverloaded opening sets is_overload_open().
        let mut pure = HealthTracker::new(1, now);
        let early_normal = pure.try_admit(&p, now).unwrap();
        assert_eq!(early_normal, Admission::Normal);
        assert!(pure.record_failure(
            Admission::Normal,
            &TransportError::RelayOverloaded,
            None,
            &p,
            now
        ));
        assert!(!pure.is_overload_open());
        assert!(pure.record_failure(
            Admission::Normal,
            &TransportError::RelayOverloaded,
            None,
            &p,
            now
        ));
        assert_eq!(pure.state(), HealthState::Open);
        assert!(pure.is_overload_open());
        // A late normal success from an earlier admitted open keeps the breaker Open
        // and MUST preserve is_overload_open() until cooldown recovery.
        pure.record_success(early_normal, &p, now);
        assert_eq!(pure.state(), HealthState::Open);
        assert!(pure.is_overload_open());
        // A HalfOpen probe success closes the breaker and clears overload-only status.
        let mut recovered = HealthTracker::new(3, now);
        assert!(recovered.record_failure(
            Admission::Normal,
            &TransportError::RelayOverloaded,
            None,
            &p,
            now
        ));
        assert!(recovered.record_failure(
            Admission::Normal,
            &TransportError::RelayOverloaded,
            None,
            &p,
            now
        ));
        assert!(recovered.is_overload_open());
        let after_cooldown = now + Duration::from_secs(60);
        for _ in 0..p.recovery_successes {
            let probe = recovered.try_admit(&p, after_cooldown).unwrap();
            assert_eq!(probe, Admission::Probe);
            recovered.record_success(probe, &p, after_cooldown);
        }
        assert_eq!(recovered.state(), HealthState::Healthy);
        assert!(!recovered.is_overload_open());
        // A late real connection fault revokes overload-only status.
        assert!(pure.record_failure(Admission::Normal, &relay_error(), None, &p, now));
        assert!(!pure.is_overload_open());

        // Mixed overload + real fault opening must NOT be treated as overload-only.
        let mut mixed = HealthTracker::new(2, now);
        assert!(mixed.record_failure(
            Admission::Normal,
            &TransportError::RelayOverloaded,
            None,
            &p,
            now
        ));
        assert!(mixed.record_failure(Admission::Normal, &relay_error(), None, &p, now));
        assert_eq!(mixed.state(), HealthState::Open);
        assert!(!mixed.is_overload_open());
    }
}

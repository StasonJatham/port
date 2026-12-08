use super::{Discovery, Outcome, REPORT_INTERVAL, classify_error};
use crate::metrics::{PortTiming, micros};
use crate::report::{PortState, Protocol};
use crate::request::ScanRequest;
use mio::{Events, Interest, Poll, Registry, Token, Waker, net::TcpStream};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const INLINE_LIMIT: usize = 64;
const WAKE: Token = Token(usize::MAX);

#[derive(Clone, Copy)]
struct Attempt {
    address: SocketAddr,
    retries_left: u8,
    started: Option<Instant>,
    attempts: u16,
}

struct Connection {
    stream: TcpStream,
    attempt: Attempt,
    deadline: Instant,
}

pub(super) async fn discover(
    request: Arc<ScanRequest>,
    mut discovery: Discovery,
    cancel: &CancellationToken,
    budget: usize,
) -> Result<Discovery, String> {
    let count = request.addresses.len() * request.options.tcp.len();
    let mut inventory = Inventory::new(request, count, budget).map_err(poll_error)?;
    if count <= INLINE_LIMIT {
        let result = inventory.step(&mut discovery, cancel, false);
        discovery.publish();
        if result? {
            return Ok(discovery);
        }
    }

    let waker = Waker::new(inventory.poll.registry(), WAKE).map_err(poll_error)?;
    let stop = cancel.child_token();
    let _stop_on_drop = stop.clone().drop_guard();
    let mut worker = tokio::task::spawn_blocking(move || {
        loop {
            match inventory.step(&mut discovery, &stop, true) {
                Ok(false) => {}
                result => {
                    discovery.publish();
                    return result.map(|_| discovery);
                }
            }
        }
    });
    tokio::select! {
        result = &mut worker => result,
        _ = cancel.cancelled() => {
            let _ = waker.wake();
            worker.await
        }
    }
    .map_err(|error| format!("TCP worker failed: {error}"))?
}

struct Inventory {
    request: Arc<ScanRequest>,
    endpoints: Range<usize>,
    poll: Poll,
    events: Events,
    slots: Vec<Option<Connection>>,
    free: Vec<usize>,
    retries: Vec<Attempt>,
    next_report: Instant,
}

impl Inventory {
    fn new(request: Arc<ScanRequest>, count: usize, budget: usize) -> io::Result<Self> {
        let capacity = count.min(budget);
        Ok(Self {
            request,
            endpoints: 0..count,
            poll: Poll::new()?,
            events: Events::with_capacity(capacity),
            slots: (0..capacity).map(|_| None).collect(),
            free: (0..capacity).collect(),
            retries: Vec::new(),
            next_report: Instant::now() + REPORT_INTERVAL,
        })
    }

    fn step(
        &mut self,
        progress: &mut Discovery,
        stop: &CancellationToken,
        wait: bool,
    ) -> Result<bool, String> {
        if stop.is_cancelled() {
            return Ok(true);
        }
        let ports = &self.request.options.tcp;
        for _ in 0..self.slots.len() {
            if stop.is_cancelled() {
                return Ok(true);
            }
            let Some(&slot) = self.free.last() else {
                break;
            };
            if !self.has_endpoints() {
                break;
            }
            if let Some(pacing) = &mut progress.pacing {
                let now = Instant::now();
                if now < pacing.next {
                    break;
                }
                pacing.next = now + pacing.spacing;
            }
            let attempt = if let Some(attempt) = self.retries.pop() {
                attempt
            } else {
                let Some(index) = self.endpoints.next() else {
                    break;
                };
                progress.attempted += 1;
                Attempt {
                    address: SocketAddr::new(
                        self.request.addresses[index / ports.len()],
                        ports[index % ports.len()],
                    ),
                    retries_left: self.request.options.max_retries,
                    started: progress
                        .metrics
                        .as_ref()
                        .is_some_and(|metrics| !metrics.summary_only)
                        .then(Instant::now),
                    attempts: 1,
                }
            };
            match connect(
                self.poll.registry(),
                slot,
                attempt,
                self.request.options.tcp_timeout,
            ) {
                Ok(connection) => {
                    self.slots[slot] = Some(connection);
                    self.free.pop();
                }
                Err(error) => record(progress, &mut self.retries, attempt, Err(error))?,
            }
        }
        let now = Instant::now();
        if now >= self.next_report {
            progress.publish();
            self.next_report = now + REPORT_INTERVAL;
        }
        if self.free.len() == self.slots.len() && !self.has_endpoints() {
            return Ok(true);
        }
        let timeout = if wait {
            let next_attempt = if self.has_endpoints() && !self.free.is_empty() {
                progress.pacing.as_ref().map_or(now, |pacing| pacing.next)
            } else {
                self.next_report
            };
            if next_attempt <= now {
                Duration::ZERO
            } else {
                self.slots
                    .iter()
                    .flatten()
                    .map(|connection| connection.deadline)
                    .min()
                    .unwrap_or(self.next_report)
                    .min(self.next_report)
                    .min(next_attempt)
                    .saturating_duration_since(now)
            }
        } else {
            Duration::ZERO
        };
        match self.poll.poll(&mut self.events, Some(timeout)) {
            Err(error) if error.kind() == ErrorKind::Interrupted => return Ok(false),
            result => result.map_err(poll_error)?,
        }
        if stop.is_cancelled() {
            return Ok(true);
        }
        for event in &self.events {
            if event.token() == WAKE {
                continue;
            }
            let index = event.token().0;
            let Some(connection) = &self.slots[index] else {
                continue;
            };
            let attempt = connection.attempt;
            match connection.outcome() {
                Ok(None) => continue,
                Ok(Some(outcome)) => {
                    if outcome.0 == PortState::Open {
                        progress.sample_tcp(&connection.stream, attempt.address);
                    }
                    record(progress, &mut self.retries, attempt, Ok(outcome))?;
                }
                Err(error) => record(progress, &mut self.retries, attempt, Err(error))?,
            }
            self.slots[index] = None;
            self.free.push(index);
        }
        if self.free.len() == self.slots.len() {
            return Ok(!self.has_endpoints());
        }
        let now = Instant::now();
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(connection) = slot
                && now >= connection.deadline
            {
                record(
                    progress,
                    &mut self.retries,
                    connection.attempt,
                    Ok((PortState::Inconclusive, "connection timed out")),
                )?;
                *slot = None;
                self.free.push(index);
            }
        }
        Ok(!self.has_endpoints() && self.free.len() == self.slots.len())
    }

    fn has_endpoints(&self) -> bool {
        !self.endpoints.is_empty() || !self.retries.is_empty()
    }
}

fn record(
    progress: &mut Discovery,
    retries: &mut Vec<Attempt>,
    mut attempt: Attempt,
    result: io::Result<Outcome>,
) -> Result<(), String> {
    let address = attempt.address;
    let result = match result {
        Err(error) if error.kind() == ErrorKind::TimedOut => {
            Ok((PortState::Inconclusive, "connection timed out"))
        }
        Err(error) => classify_error(error),
        outcome => outcome,
    };
    let outcome = result.map_err(|error| format!("tcp probe for {address} failed: {error}"))?;
    if attempt.retries_left > 0 && outcome == (PortState::Inconclusive, "connection timed out") {
        attempt.retries_left -= 1;
        attempt.attempts += 1;
        retries.push(attempt);
    } else {
        let timing = attempt.started.map(|started| PortTiming {
            endpoint: address,
            protocol: Protocol::Tcp,
            discovery_us: micros(started.elapsed()),
            attempts: attempt.attempts,
            service_us: None,
        });
        progress.record(address, Protocol::Tcp, outcome, None, timing);
    }
    Ok(())
}

fn connect(
    registry: &Registry,
    slot: usize,
    attempt: Attempt,
    timeout: Duration,
) -> io::Result<Connection> {
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
        io::Error::new(ErrorKind::InvalidInput, "TCP timeout overflows the clock")
    })?;
    let address = attempt.address;
    let mut stream = retry_connect(address, TcpStream::connect(address))?;
    registry.register(&mut stream, Token(slot), Interest::WRITABLE)?;
    Ok(Connection {
        stream,
        attempt,
        deadline,
    })
}

pub(super) fn retry_connect(
    address: SocketAddr,
    first: io::Result<TcpStream>,
) -> io::Result<TcpStream> {
    match first {
        Err(err) if cfg!(target_os = "macos") && err.kind() == ErrorKind::InvalidInput => {
            TcpStream::connect(address)
        }
        result => result,
    }
}

impl Connection {
    fn outcome(&self) -> io::Result<Option<Outcome>> {
        if let Some(error) = self.stream.take_error()? {
            return Err(error);
        }
        match self.stream.peer_addr() {
            Ok(_) if self.stream.local_addr()? == self.attempt.address => {
                Ok(Some((PortState::Inconclusive, "TCP self-connection")))
            }
            Ok(_) => Ok(Some((PortState::Open, "connected"))),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::NotConnected | ErrorKind::WouldBlock
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

fn poll_error(error: io::Error) -> String {
    format!("TCP readiness polling failed: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{options::Options, report::ScanReport};
    use std::sync::Mutex;

    #[test]
    fn tcp_deadline_retries_then_keeps_the_endpoint_inconclusive() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let request = Arc::new(ScanRequest {
            target: address.ip().to_string(),
            addresses: vec![address.ip()],
            options: Options::parse(&[
                format!("-p{}", address.port()),
                "--tcp-timeout=10ms".into(),
                "--max-retries=1".into(),
            ])
            .unwrap(),
        });
        let mut inventory = Inventory::new(Arc::clone(&request), 1, 1).unwrap();
        inventory.endpoints.next().unwrap();
        let mut progress = Discovery {
            state: Arc::new(Mutex::new(ScanReport::new(&request))),
            start: Instant::now(),
            keep_closed: true,
            open_only: false,
            pending: Vec::new(),
            pending_timings: Vec::new(),
            outcomes: Default::default(),
            metrics: None,
            attempted: 1,
            completed: 0,
            tcp_fingerprints: None,
            pacing: None,
        };
        let add_expired_connection = |inventory: &mut Inventory, attempt| {
            let stream = std::net::TcpStream::connect(address).unwrap();
            stream.set_nonblocking(true).unwrap();
            let slot = inventory.free.pop().unwrap();
            inventory.slots[slot] = Some(Connection {
                stream: TcpStream::from_std(stream),
                attempt,
                deadline: Instant::now() - request.options.tcp_timeout,
            });
        };
        let stop = CancellationToken::new();
        add_expired_connection(
            &mut inventory,
            Attempt {
                address,
                retries_left: request.options.max_retries,
                started: None,
                attempts: 1,
            },
        );
        assert!(!inventory.step(&mut progress, &stop, false).unwrap());
        assert_eq!(progress.completed, 0);
        let retry = inventory.retries.pop().unwrap();
        assert_eq!(retry.retries_left, 0);

        add_expired_connection(&mut inventory, retry);
        assert!(inventory.step(&mut progress, &stop, false).unwrap());
        progress.publish();
        let report = progress.state.lock().unwrap();
        assert_eq!(
            (report.coverage.attempted, report.coverage.completed),
            (1, 1)
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].state, PortState::Inconclusive);
        assert_eq!(report.findings[0].reason, "connection timed out");
    }
}

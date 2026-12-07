use super::{Discovery, Outcome, REPORT_INTERVAL, classify_error};
use crate::report::{PortState, Protocol};
use crate::request::ScanRequest;
use mio::{Events, Interest, Poll, Registry, Token, Waker, net::TcpStream};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const DEADLINE: Duration = Duration::from_millis(500);
const INLINE_LIMIT: usize = 64;
const WAKE: Token = Token(usize::MAX);

struct Connection {
    stream: TcpStream,
    address: SocketAddr,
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
            let Some(index) = self.endpoints.next() else {
                break;
            };
            let address = SocketAddr::new(
                self.request.addresses[index / ports.len()],
                ports[index % ports.len()],
            );
            progress.attempted += 1;
            match connect(self.poll.registry(), slot, address) {
                Ok(connection) => {
                    self.slots[slot] = Some(connection);
                    self.free.pop();
                }
                Err(error) => record(progress, address, classify_error(error))?,
            }
        }
        let now = Instant::now();
        if now >= self.next_report {
            progress.publish();
            self.next_report = now + REPORT_INTERVAL;
        }
        if self.free.len() == self.slots.len() {
            return Ok(self.endpoints.is_empty());
        }
        let timeout = if wait {
            self.slots
                .iter()
                .flatten()
                .map(|connection| connection.deadline)
                .min()
                .unwrap_or(self.next_report)
                .min(self.next_report)
                .saturating_duration_since(now)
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
            let address = connection.address;
            match connection.outcome() {
                Ok(None) => continue,
                Ok(Some(outcome)) => record(progress, address, Ok(outcome))?,
                Err(error) => record(progress, address, classify_error(error))?,
            }
            self.slots[index] = None;
            self.free.push(index);
        }
        let now = Instant::now();
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let Some(connection) = slot
                && now >= connection.deadline
            {
                progress.record(
                    connection.address,
                    Protocol::Tcp,
                    (PortState::Inconclusive, "connection timed out"),
                );
                *slot = None;
                self.free.push(index);
            }
        }
        Ok(self.endpoints.is_empty() && self.free.len() == self.slots.len())
    }
}

fn record(
    progress: &mut Discovery,
    address: SocketAddr,
    result: io::Result<Outcome>,
) -> Result<(), String> {
    let outcome = result.map_err(|error| format!("tcp probe for {address} failed: {error}"))?;
    progress.record(address, Protocol::Tcp, outcome);
    Ok(())
}

fn connect(registry: &Registry, slot: usize, address: SocketAddr) -> io::Result<Connection> {
    let deadline = Instant::now() + DEADLINE;
    let mut stream = retry_connect(address, TcpStream::connect(address))?;
    registry.register(&mut stream, Token(slot), Interest::WRITABLE)?;
    Ok(Connection {
        stream,
        address,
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
            Ok(_) if self.stream.local_addr()? == self.address => {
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

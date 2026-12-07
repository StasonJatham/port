use crate::report::{Finding, PortState, Protocol, ScanReport, hint};
use socket2::{Domain, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_millis(500);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(75);

#[derive(Default)]
pub(crate) struct Progress {
    pub attempted: usize,
    pub completed: usize,
    pub open: Vec<u16>,
}

struct Probe {
    socket: Socket,
    port: u16,
    deadline: Instant,
}

pub fn discover(
    ip: Ipv4Addr,
    ports: &[u16],
    budget: usize,
    cancelled: impl Fn() -> bool + Sync,
    report: &Mutex<ScanReport>,
) -> io::Result<()> {
    let budget = budget.min(512);
    if budget < 2 {
        return Err(io::Error::other(
            "descriptor limit is too low to open scan sockets",
        ));
    }
    let start = Instant::now();
    scan(ip, ports, budget, cancelled, |delta| {
        let mut report = report.lock().unwrap_or_else(|e| e.into_inner());
        report.coverage.attempted += delta.attempted;
        report.coverage.completed += delta.completed;
        report.elapsed_ms = start.elapsed().as_millis() as u64;
        report
            .findings
            .extend(delta.open.into_iter().map(|port| Finding {
                address: IpAddr::V4(ip),
                protocol: Protocol::Tcp,
                port,
                state: PortState::Open,
                reason: "connected",
                service: hint(Protocol::Tcp, port),
            }));
    })
}

fn scan(
    ip: Ipv4Addr,
    ports: &[u16],
    budget: usize,
    cancelled: impl Fn() -> bool + Sync,
    report: impl Fn(Progress) + Sync,
) -> io::Result<()> {
    let failed = AtomicBool::new(false);
    let stopped = || cancelled() || failed.load(Ordering::Relaxed);
    let worker = |ports| {
        let mut progress = Progress::default();
        let result = lane(ip, ports, budget / 2, &stopped, &report, &mut progress);
        if result.is_err() {
            failed.store(true, Ordering::Relaxed);
        }
        report(progress);
        result
    };
    thread::scope(|scope| {
        let (first, second) = ports.split_at(ports.len() / 2);
        let first = thread::Builder::new().spawn_scoped(scope, || worker(first))?;
        let second = worker(second);
        first
            .join()
            .map_err(|_| io::Error::other("TCP worker panicked"))?
            .and(second)
    })
}

fn lane(
    ip: Ipv4Addr,
    ports: &[u16],
    capacity: usize,
    stopped: &impl Fn() -> bool,
    report: &impl Fn(Progress),
    progress: &mut Progress,
) -> io::Result<()> {
    let raw = unsafe { libc::kqueue() };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: kqueue returned a fresh descriptor owned by this worker.
    let queue = unsafe { OwnedFd::from_raw_fd(raw) };
    close_on_exec(queue.as_fd())?;

    let mut ports = ports.iter().copied();
    let mut pending = Vec::with_capacity(capacity);
    pending.resize_with(capacity, || None);
    let mut changes = Vec::with_capacity(capacity);
    // SAFETY: kevent is a C struct of integers and a nullable pointer.
    let mut events = vec![unsafe { std::mem::zeroed::<libc::kevent>() }; capacity];
    let mut last_report = Instant::now();

    while !stopped() {
        for (index, slot) in pending.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            // An immediately rejected connection needs no queue slot.
            for port in ports.by_ref() {
                if stopped() {
                    return Ok(());
                }
                progress.attempted += 1;
                let address = SocketAddrV4::new(ip, port);
                let deadline = Instant::now() + DEADLINE;
                match begin(address, deadline)? {
                    None => progress.completed += 1,
                    Some((socket, true)) => {
                        record(socket, address, progress)?;
                    }
                    Some((socket, false)) => {
                        changes.push(libc::kevent {
                            ident: socket.as_raw_fd() as _,
                            filter: libc::EVFILT_WRITE,
                            flags: libc::EV_ADD | libc::EV_ONESHOT,
                            fflags: 0,
                            data: 0,
                            udata: index as *mut _,
                        });
                        *slot = Some(Probe {
                            socket,
                            port,
                            deadline,
                        });
                        break;
                    }
                }
            }
        }

        let Some(deadline) = pending.iter().flatten().map(|probe| probe.deadline).min() else {
            break;
        };
        let duration = deadline
            .saturating_duration_since(Instant::now())
            .min(PROGRESS_INTERVAL);
        let wait = libc::timespec {
            tv_sec: duration.as_secs() as _,
            tv_nsec: duration.subsec_nanos() as _,
        };
        // SAFETY: both arrays stay alive during the syscall, have the stated
        // lengths, and the worker retains ownership of every registered socket.
        let count = unsafe {
            libc::kevent(
                queue.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as _,
                events.as_mut_ptr(),
                events.len() as _,
                &wait,
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        changes.clear();

        for event in &events[..count as usize] {
            let index = event.udata as usize;
            let probe = pending[index]
                .take()
                .ok_or_else(|| io::Error::other("received an event for an inactive TCP probe"))?;
            if event.flags & libc::EV_ERROR != 0 {
                return Err(io::Error::from_raw_os_error(event.data as i32));
            }
            // Darwin supplies the socket error with EV_EOF. A refused
            // connection needs no separate SO_ERROR lookup.
            let error =
                if event.flags & libc::EV_EOF != 0 && event.fflags == libc::ECONNREFUSED as u32 {
                    Some(io::Error::from(io::ErrorKind::ConnectionRefused))
                } else {
                    probe.socket.take_error()?
                };
            match error {
                None => record(probe.socket, SocketAddrV4::new(ip, probe.port), progress)?,
                Some(error) if completed_error(&error) => progress.completed += 1,
                Some(error) => return Err(error),
            }
        }

        let now = Instant::now();
        for slot in &mut pending {
            if slot.as_ref().is_some_and(|probe| probe.deadline <= now) {
                slot.take();
                progress.completed += 1;
            }
        }
        if !progress.open.is_empty() || now.duration_since(last_report) >= PROGRESS_INTERVAL {
            report(std::mem::take(progress));
            last_report = now;
        }
    }
    Ok(())
}

fn begin(address: SocketAddrV4, deadline: Instant) -> io::Result<Option<(Socket, bool)>> {
    for attempt in 0..2 {
        // The socket never writes, so only the inheritance flag is needed.
        let socket = Socket::new_raw(Domain::IPV4, Type::STREAM, Some(socket2::Protocol::TCP))?;
        close_on_exec(socket.as_fd())?;
        // SAFETY: this is a fresh socket and F_SETFL takes integer flags.
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        match socket.connect(&address.into()) {
            Ok(()) => return Ok(Some((socket, true))),
            Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {
                return Ok(Some((socket, false)));
            }
            Err(error) if completed_error(&error) => return Ok(None),
            // Darwin can pick the destination port as the local port.
            Err(error)
                if error.kind() == io::ErrorKind::InvalidInput
                    && attempt == 0
                    && Instant::now() < deadline => {}
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

fn close_on_exec(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: The descriptor is borrowed from a live socket or queue.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn record(socket: Socket, address: SocketAddrV4, progress: &mut Progress) -> io::Result<()> {
    if socket.local_addr()?.as_socket_ipv4() != Some(address) {
        progress.open.push(address.port());
    }
    progress.completed += 1;
    Ok(())
}

fn completed_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::TimedOut
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Mutex;

    #[test]
    fn both_lanes_report_only_confirmed_listeners() {
        let owned = [
            TcpListener::bind("127.0.0.1:0").unwrap(),
            TcpListener::bind("127.0.0.1:0").unwrap(),
        ];
        let mut expected = owned
            .each_ref()
            .map(|listener| listener.local_addr().unwrap().port());
        expected.sort_unstable();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let result = Mutex::new(Progress::default());
        scan(
            Ipv4Addr::LOCALHOST,
            &[expected[0], closed_port, expected[1]],
            64,
            || false,
            |delta| {
                let mut result = result.lock().unwrap();
                result.attempted += delta.attempted;
                result.completed += delta.completed;
                result.open.extend(delta.open);
            },
        )
        .unwrap();
        let mut result = result.into_inner().unwrap();
        result.open.sort_unstable();
        assert_eq!(
            (result.attempted, result.completed, result.open.as_slice()),
            (3, 3, expected.as_slice())
        );
    }
}

use crate::report::{PortState, Protocol};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(crate) struct ScanMetrics {
    progress: Mutex<Progress>,
    pub traffic: Traffic,
    pub summary_only: bool,
}

impl ScanMetrics {
    pub fn summary_only() -> Self {
        Self {
            summary_only: true,
            ..Self::default()
        }
    }

    pub fn progress(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
pub(crate) struct Progress {
    pub started: Option<Instant>,
    pub timings: Vec<PortTiming>,
    pub outcomes: Outcomes,
    pub discovery_us: Option<u64>,
    pub service_us: Option<u64>,
    pub diagnostics_us: Option<u64>,
    pub elapsed_us: Option<u64>,
}

#[derive(Clone, Copy, Default, Serialize)]
pub(crate) struct Outcomes {
    pub open: usize,
    pub closed: usize,
    pub uncertain: usize,
}

impl Outcomes {
    pub fn record(&mut self, state: PortState) {
        match state {
            PortState::Open => self.open += 1,
            PortState::Closed => self.closed += 1,
            _ => self.uncertain += 1,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub(crate) struct PortTiming {
    pub endpoint: SocketAddr,
    pub protocol: Protocol,
    pub discovery_us: u64,
    pub attempts: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_us: Option<u64>,
}

pub(crate) struct UdpTiming {
    pub started: Instant,
    pub attempts: u16,
    pub matching: Option<Duration>,
}

impl UdpTiming {
    pub fn finish(self, endpoint: SocketAddr) -> PortTiming {
        PortTiming {
            endpoint,
            protocol: Protocol::Udp,
            discovery_us: micros(
                self.started
                    .elapsed()
                    .saturating_sub(self.matching.unwrap_or_default()),
            ),
            attempts: self.attempts,
            service_us: self.matching.map(micros),
        }
    }
}

pub(crate) fn micros(elapsed: Duration) -> u64 {
    elapsed.as_micros().try_into().unwrap_or(u64::MAX)
}

#[derive(Default)]
pub(crate) struct Traffic {
    sent: AtomicU64,
    received: AtomicU64,
}

impl Traffic {
    pub fn sent(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn received(&self, bytes: usize) {
        self.received.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.received.load(Ordering::Relaxed),
        )
    }
}

#[derive(Default)]
pub(crate) struct ProcessUsage {
    pub cpu_us: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
}

#[cfg(unix)]
pub(crate) fn process_usage() -> ProcessUsage {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return ProcessUsage::default();
    }
    let usage = unsafe { usage.assume_init() };
    let to_micros = |value: libc::timeval| (value.tv_sec as u64) * 1_000_000 + value.tv_usec as u64;
    ProcessUsage {
        cpu_us: Some(to_micros(usage.ru_utime) + to_micros(usage.ru_stime)),
        peak_rss_bytes: Some(
            (usage.ru_maxrss as u64) * if cfg!(target_os = "macos") { 1 } else { 1024 },
        ),
    }
}

#[cfg(windows)]
pub(crate) fn process_usage() -> ProcessUsage {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };

    let process = unsafe { GetCurrentProcess() };
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let ticks =
        |value: FILETIME| (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime);
    let cpu_us =
        (unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }
            != 0)
            .then(|| (ticks(kernel) + ticks(user)) / 10);
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    let size = memory.cb;
    let peak_rss_bytes = (unsafe { K32GetProcessMemoryInfo(process, &mut memory, size) } != 0)
        .then_some(memory.PeakWorkingSetSize as u64);
    ProcessUsage {
        cpu_us,
        peak_rss_bytes,
    }
}

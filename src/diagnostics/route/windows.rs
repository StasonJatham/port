use super::{MAX_HOPS, NOT_REACHED, WAIT_MS, trace_failure};
use crate::report::{TraceHop, TraceRoute};
use std::io;
use std::mem::size_of_val;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, IP_REQ_TIMED_OUT, IP_SUCCESS, Icmp6CreateFile,
    Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6};

struct EchoHandle(HANDLE);

impl Drop for EchoHandle {
    fn drop(&mut self) {
        unsafe { IcmpCloseHandle(self.0) };
    }
}

pub(super) fn trace_pinned(address: IpAddr, cancel: &CancellationToken) -> TraceRoute {
    let handle = unsafe {
        match address {
            IpAddr::V4(_) => IcmpCreateFile(),
            IpAddr::V6(_) => Icmp6CreateFile(),
        }
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return trace_failure(&format!(
            "Route trace failed: {}",
            io::Error::last_os_error()
        ));
    }
    let handle = EchoHandle(handle);
    let mut route = TraceRoute {
        hops: Vec::with_capacity(usize::from(MAX_HOPS)),
        notice: Some(NOT_REACHED.into()),
    };
    for number in 1..=MAX_HOPS {
        if cancel.is_cancelled() {
            break;
        }
        let (source, rtt_ms, reached) = match probe(handle.0, address, number) {
            Ok(Some((source, rtt, status))) => (
                Some(source),
                Some(f64::from(rtt)),
                source == address && status == IP_SUCCESS,
            ),
            Ok(None) => (None, None, false),
            Err(error) => {
                route.notice = Some(format!("Route trace failed: {error}"));
                break;
            }
        };
        route.hops.push(TraceHop {
            number,
            address: source,
            rtt_ms,
        });
        if reached {
            route.notice = None;
            break;
        }
    }
    route
}

fn probe(handle: HANDLE, address: IpAddr, ttl: u8) -> io::Result<Option<(IpAddr, u32, u32)>> {
    let options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        ..Default::default()
    };
    let mut reply = [0u64; 32];
    let payload = b"port";
    let count = unsafe {
        match address {
            IpAddr::V4(ip) => IcmpSendEcho(
                handle,
                u32::from_ne_bytes(ip.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                &options,
                reply.as_mut_ptr().cast(),
                size_of_val(&reply) as u32,
                WAIT_MS,
            ),
            IpAddr::V6(ip) => Icmp6SendEcho2(
                handle,
                null_mut(),
                None,
                std::ptr::null(),
                &sockaddr(Ipv6Addr::UNSPECIFIED),
                &sockaddr(ip),
                payload.as_ptr().cast(),
                payload.len() as u16,
                &options,
                reply.as_mut_ptr().cast(),
                size_of_val(&reply) as u32,
                WAIT_MS,
            ),
        }
    };
    if count == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(IP_REQ_TIMED_OUT as i32) {
            return Ok(None);
        }
        return Err(error);
    }
    let (source, rtt, status): (IpAddr, u32, u32) = unsafe {
        match address {
            IpAddr::V4(_) => {
                let [sender, status, rtt] = reply.as_ptr().cast::<[u32; 3]>().read();
                (Ipv4Addr::from(sender.to_ne_bytes()).into(), rtt, status)
            }
            IpAddr::V6(_) => {
                let echo = reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>().read();
                let segments = echo.Address.sin6_addr;
                let sender = Ipv6Addr::from(segments.map(u16::from_be));
                (sender.into(), echo.RoundTripTime, echo.Status)
            }
        }
    };
    Ok((!source.is_unspecified()).then_some((source, rtt, status)))
}

fn sockaddr(address: Ipv6Addr) -> SOCKADDR_IN6 {
    SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: address.octets(),
            },
        },
        ..Default::default()
    }
}

#[cfg(any(target_os = "linux", windows))]
use crate::report::TcpFingerprint;

#[cfg(target_os = "linux")]
pub(crate) fn sample(stream: &mio::net::TcpStream, port: u16) -> Option<TcpFingerprint> {
    use std::mem::{offset_of, size_of, zeroed};
    use std::os::fd::AsRawFd;
    use std::ptr;

    const TIMESTAMPS: u8 = 1;
    const SACK: u8 = 2;
    const WINDOW_SCALE: u8 = 4;
    const SENDER_SCALE_LAYOUT: bool = cfg!(all(
        target_endian = "little",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "x86",
            target_arch = "x86_64"
        )
    ));

    let mut information: libc::tcp_info = unsafe { zeroed() };
    let mut returned = size_of::<libc::tcp_info>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            ptr::from_mut(&mut information).cast(),
            &mut returned,
        )
    };
    let required = offset_of!(libc::tcp_info, tcpi_snd_mss) + size_of::<u32>();
    if result != 0 || (returned as usize) < required || information.tcpi_snd_mss == 0 {
        return None;
    }

    let options = information.tcpi_options;
    let scale = information.tcpi_snd_rcv_wscale & 0x0f;
    Some(TcpFingerprint {
        port,
        send_mss: information.tcpi_snd_mss,
        timestamps: options & TIMESTAMPS != 0,
        sack: Some(options & SACK != 0),
        window_scale: (SENDER_SCALE_LAYOUT && options & WINDOW_SCALE != 0 && scale <= 14)
            .then_some(scale),
    })
}

#[cfg(windows)]
pub(crate) fn sample(stream: &mio::net::TcpStream, port: u16) -> Option<TcpFingerprint> {
    use std::mem::{MaybeUninit, offset_of, size_of};
    use std::os::windows::io::AsRawSocket;
    use std::ptr;
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INFO, SOCKET, TCP_INFO_v0, WSAIoctl};

    let version = 0u32;
    let mut information = MaybeUninit::<TCP_INFO_v0>::zeroed();
    let mut returned = 0u32;
    let result = unsafe {
        WSAIoctl(
            stream.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            ptr::from_ref(&version).cast(),
            size_of::<u32>() as u32,
            information.as_mut_ptr().cast(),
            size_of::<TCP_INFO_v0>() as u32,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    let mss_offset = offset_of!(TCP_INFO_v0, Mss);
    let timestamps_offset = offset_of!(TCP_INFO_v0, TimestampsEnabled);
    let required = (mss_offset + size_of::<u32>()).max(timestamps_offset + size_of::<u8>());
    if result != 0 || (returned as usize) < required {
        return None;
    }

    let bytes = information.as_ptr().cast::<u8>();
    let send_mss = unsafe { bytes.add(mss_offset).cast::<u32>().read_unaligned() };
    let timestamps = unsafe { bytes.add(timestamps_offset).read() } != 0;
    (send_mss != 0).then_some(TcpFingerprint {
        port,
        send_mss,
        timestamps,
        sack: None,
        window_scale: None,
    })
}

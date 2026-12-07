#[cfg(not(any(target_os = "linux", windows)))]
use crate::report::TcpFingerprint;
#[cfg(not(any(target_os = "linux", windows)))]
use mio::net::TcpStream;

#[cfg(any(target_os = "linux", windows))]
mod platform;
#[cfg(any(target_os = "linux", windows))]
pub(crate) use platform::sample;

#[cfg(target_os = "macos")]
pub(crate) fn sample(stream: &TcpStream, port: u16) -> Option<TcpFingerprint> {
    use std::os::fd::AsRawFd;

    const TIMESTAMPS: u32 = 1;
    const SACK: u32 = 2;
    const WINDOW_SCALE: u32 = 4;
    const REQUIRED_BYTES: usize =
        std::mem::offset_of!(libc::tcp_connection_info, tcpi_maxseg) + size_of::<u32>();

    let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut length,
        )
    };
    if status != 0 || (length as usize) < REQUIRED_BYTES || info.tcpi_maxseg == 0 {
        return None;
    }
    let options = info.tcpi_options;
    Some(TcpFingerprint {
        port,
        send_mss: info.tcpi_maxseg,
        timestamps: options & TIMESTAMPS != 0,
        sack: Some(options & SACK != 0),
        window_scale: (options & WINDOW_SCALE != 0 && info.tcpi_snd_wscale <= 14)
            .then_some(info.tcpi_snd_wscale),
    })
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
pub(crate) fn sample(_stream: &TcpStream, _port: u16) -> Option<TcpFingerprint> {
    None
}

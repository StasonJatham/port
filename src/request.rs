use crate::options::Options;
use std::io;
use std::net::IpAddr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanRequest {
    pub target: String,
    pub addresses: Vec<IpAddr>,
    pub options: Options,
}

pub fn socket_budget() -> io::Result<usize> {
    let budget = 512;
    #[cfg(unix)]
    let budget = budget.min(rlimit::Resource::NOFILE.get()?.0.saturating_sub(32));
    Ok(budget as usize)
}

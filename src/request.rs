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
    let (soft_limit, _) = rlimit::Resource::NOFILE.get()?;
    Ok(soft_limit.saturating_sub(32).min(512) as usize)
}

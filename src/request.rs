use crate::options::Options;
use std::io;
use std::net::IpAddr;

pub(crate) const MAX_DNS_ADDRESSES: usize = 8;
const MAX_SCAN_ENDPOINTS: usize = MAX_DNS_ADDRESSES * 2 * u16::MAX as usize;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScanRequest {
    pub target: String,
    pub addresses: Vec<IpAddr>,
    pub options: Options,
}

impl ScanRequest {
    pub(crate) fn endpoint_count(&self) -> usize {
        let ports = self
            .options
            .tcp
            .len()
            .saturating_add(self.options.udp.len());
        self.addresses.len().saturating_mul(ports)
    }

    pub(crate) fn validate_scope(&self) -> Result<(), String> {
        if self.endpoint_count() > MAX_SCAN_ENDPOINTS {
            return Err(format!(
                "scan selects more than {MAX_SCAN_ENDPOINTS} endpoints. Select fewer addresses or ports."
            ));
        }
        Ok(())
    }
}

pub fn socket_budget() -> io::Result<usize> {
    let budget = 512;
    #[cfg(unix)]
    let budget = budget.min(rlimit::Resource::NOFILE.get()?.0.saturating_sub(32));
    Ok(budget as usize)
}

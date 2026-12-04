use local_ip_address::local_ip;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use std::env;

pub const SERVICE_TYPE: &str = "_howr._tcp.local.";

/// Starts the mDNS LAN beacon so client PCs can auto-discover HoWR srvr.
/// Returns the ServiceDaemon handle—keep it alive for the lifetime of the server.
pub fn start_mdns_beacon(port: u16) -> Option<ServiceDaemon> {
    let mdns = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Warning: mDNS daemon failed to start: {}", e);
            return None;
        }
    };

    let lan_ip = match local_ip() {
        Ok(ip) => ip,
        Err(e) => {
            eprintln!("Warning: Could not detect LAN IP for mDNS: {}", e);
            return None;
        }
    };

    let raw_host = env::var("COMPUTERNAME").unwrap_or_else(|_| "howr-server".to_string());
    let clean_host: String = raw_host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let instance_name = if clean_host.is_empty() {
        "howr-server".to_string()
    } else {
        clean_host
    };
    let host_fqdn = format!("{}.local.", instance_name);

    let service_info = match ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &host_fqdn,
        lan_ip,
        port,
        None,
    ) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("Warning: Failed to build mDNS ServiceInfo: {}", e);
            return None;
        }
    };

    if let Err(e) = mdns.register(service_info) {
        eprintln!("Warning: Failed to register mDNS beacon: {}", e);
        return None;
    }

    println!(
        "mDNS Beacon active -> broadcasting {} at {}:{}",
        SERVICE_TYPE, lan_ip, port
    );
    println!("Admin Console on LAN -> http://{}:{}/admin", lan_ip, port);

    Some(mdns)
}

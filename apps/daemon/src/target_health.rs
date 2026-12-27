//! Netlink listener feeding the shared [`core_types::TargetHealth`] map.
//!
//! The health map itself lives in `core-types` so `control-service` can resolve
//! targets from it. This module owns the kernel side: a `NETLINK_ROUTE` socket
//! subscribed to link and route multicast groups, converting each message into
//! a map update and an event for the daemon's repair callback.

use control_service::SharedTargetHealth;
use core_types::{TargetHealth, TargetState};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::link::{LinkAttribute, State as LinkState};
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol, RouteType};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::RouteNetlinkMessage;
use std::sync::Arc;

/// A change the listener observed, handed to the daemon callback after the map
/// is updated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthEvent {
    /// A Device/Tun target's state changed, the interface was recreated with
    /// a new ifindex, or it was deleted. On any event where the interface is
    /// `Up` the policy table is reinstalled with the same mark: re-creating an
    /// interface drops its routes from the table even though the name and
    /// state look the same.
    Link {
        name: String,
        ifindex: Option<u32>,
        state: TargetState,
    },
    /// The default route in table `main` changed (a device got or lost its
    /// gateway, or the gateway address changed). The policy tables copied the
    /// gateway at install time, so Device tables must be rebuilt.
    DefaultRoute {
        device: Option<String>,
        gateway: Option<String>,
    },
    /// The kernel dropped events (netlink overrun): the map was rebuilt from
    /// `/sys/class/net`, and every installed policy table must be reinstalled
    /// because a link may have been recreated while events were lost.
    Resync,
}

fn state_from_link_state(state: LinkState) -> TargetState {
    match state {
        LinkState::Up => TargetState::Up,
        // TUN devices commonly report `unknown`; `RouteTarget::interface_is_up`
        // accepts it, and the sysfs snapshot uses the same rule.
        LinkState::Unknown => TargetState::Up,
        _ => TargetState::Down,
    }
}

/// Convert one netlink message into a health event and update the map.
///
/// Split out of the socket loop so tests can feed captured link/route
/// messages without root or a netlink socket.
pub fn handle_netlink_message(
    health: &mut TargetHealth,
    msg: RouteNetlinkMessage,
) -> Option<HealthEvent> {
    match msg {
        RouteNetlinkMessage::NewLink(link) => {
            let name = link.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            })?;
            // The kernel's wext path (wireless_send_event ->
            // rtnetlink_ifinfo_prep) sends RTM_NEWLINK with only IFLA_IFNAME
            // and IFLA_WIRELESS. Those carry no state information; do not
            // read them as Down.
            let state = link.attributes.iter().find_map(|a| match a {
                LinkAttribute::OperState(s) => Some(state_from_link_state(*s)),
                _ => None,
            })?;
            let changed = health.apply_link(&name, link.header.index, state);
            if name == "lo" || !changed {
                return None;
            }
            Some(HealthEvent::Link {
                name: name.clone(),
                ifindex: Some(link.header.index),
                state,
            })
        }
        RouteNetlinkMessage::DelLink(link) => {
            let name = link.attributes.iter().find_map(|a| match a {
                LinkAttribute::IfName(n) => Some(n.clone()),
                _ => None,
            })?;
            if name == "lo" {
                return None;
            }
            health.apply_link_deleted(&name);
            Some(HealthEvent::Link {
                name: name.clone(),
                ifindex: None,
                state: TargetState::Absent,
            })
        }
        RouteNetlinkMessage::NewRoute(route) | RouteNetlinkMessage::DelRoute(route) => {
            // Only a default route in table main affects the policy tables:
            // the gateway and the connected prefixes for a Device were read
            // from `main` when the table was installed.
            // The stored default route is the IPv4 one `read_default_route`
            // reads (`ip route get 8.8.8.8`); an IPv6 RA default has a
            // link-local gateway and must not overwrite it.
            if route.header.address_family != AddressFamily::Inet {
                return None;
            }
            let is_default = route.header.destination_prefix_length == 0;
            // RTA_TABLE carries the full 32-bit table id and wins over the
            // 8-bit header field (which 254 = main overflows is never set).
            let in_main = route
                .attributes
                .iter()
                .find_map(|a| match a {
                    RouteAttribute::Table(t) => Some(*t),
                    _ => None,
                })
                .map_or(route.header.table == 254, |t| t == 254);
            let is_unicast = matches!(route.header.kind, RouteType::Unicast);
            let installed_by_proto = !matches!(
                route.header.protocol,
                RouteProtocol::Kernel | RouteProtocol::IcmpRedirect | RouteProtocol::Ra
            );
            if !is_default || !in_main || !is_unicast || !installed_by_proto {
                return None;
            }
            let device = route.attributes.iter().find_map(|a| match a {
                RouteAttribute::Oif(index) => health.device_for_ifindex(*index),
                _ => None,
            });
            let gateway = route.attributes.iter().find_map(|a| match a {
                RouteAttribute::Gateway(RouteAddress::Inet(ip)) => Some(ip.to_string()),
                RouteAttribute::Gateway(RouteAddress::Inet6(ip)) => Some(ip.to_string()),
                _ => None,
            });
            if !health.apply_default_route(device.clone(), gateway.clone()) {
                return None;
            }
            Some(HealthEvent::DefaultRoute { device, gateway })
        }
        _ => None,
    }
}

/// Build the shared health map with the current `/sys/class/net` snapshot
/// and the current default route. Called before `spawn_listener` so the
/// repair callback can read the map while the listener updates it.
pub fn new_health_map() -> Arc<SharedTargetHealth> {
    let mut health = TargetHealth::new();
    health.snapshot_links();
    Arc::new(SharedTargetHealth::new(health))
}

/// Start the netlink listener thread feeding `health`. `on_event` is called
/// only when the map actually changed. The thread runs for the life of the
/// daemon and logs errors to stderr.
pub fn spawn_listener(
    health: Arc<SharedTargetHealth>,
    on_event: Arc<dyn Fn(HealthEvent) + Send + Sync>,
) -> Result<(), String> {
    let mut socket = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_ROUTE)
        .map_err(|e| format!("open netlink socket: {e}"))?;
    socket
        .bind(&netlink_sys::SocketAddr::new(0, 0))
        .map_err(|e| format!("bind netlink socket: {e}"))?;
    // Multicast group numbers (netlink(7)): RTNLGRP_LINK=1,
    // RTNLGRP_IPV4_ROUTE=7, RTNLGRP_IPV6_ROUTE=11. libc exposes both the
    // RTMGRP_* bitmask and the RTNLGRP_* numbers; NETLINK_ADD_MEMBERSHIP
    // expects the group number.
    const RTNLGRP_LINK: u32 = libc::RTNLGRP_LINK;
    const RTNLGRP_IPV4_ROUTE: u32 = libc::RTNLGRP_IPV4_ROUTE;
    const RTNLGRP_IPV6_ROUTE: u32 = libc::RTNLGRP_IPV6_ROUTE;
    for group in [RTNLGRP_LINK, RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE] {
        socket
            .add_membership(group)
            .map_err(|e| format!("join netlink group {group}: {e}"))?;
    }

    let shared = Arc::clone(&health);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            // `recv` writes at the slice's start; passing `&mut Vec<u8>` would
            // append after its `len` (32 KiB of zeros) and the message would
            // never be at `buf[..n]`.
            let mut slice: &mut [u8] = &mut buf[..];
            let n = match socket.recv(&mut slice, 0) {
                Ok(n) => n,
                Err(e) => {
                    if e.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    // The kernel reports dropped events as ENOBUFS, not as an
                    // NLMSG_OVERRUN message. Rebuild and repair every table.
                    if is_overrun_error(&e) {
                        shared.write(|h| h.snapshot_links());
                        on_event(HealthEvent::Resync);
                        continue;
                    }
                    eprintln!("target-health: netlink recv failed: {e}");
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            };
            for chunk in split_netlink_messages(&buf[..n]) {
                if let Some(event) = apply_datagram_chunk(&shared, chunk) {
                    on_event(event);
                }
            }
        }
    });
    Ok(())
}

/// The kernel reports a full netlink receive buffer by failing `recv` with
/// `ENOBUFS`; `NLMSG_OVERRUN` is not sent in practice.
fn is_overrun_error(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOBUFS)
}

/// Decode one netlink message from a received datagram and apply it. Split
/// out of the socket loop so tests can feed serialized messages.
fn apply_datagram_chunk(shared: &SharedTargetHealth, chunk: &[u8]) -> Option<HealthEvent> {
    let Ok(parsed) = NetlinkMessage::<RouteNetlinkMessage>::deserialize(chunk) else {
        return None;
    };
    match parsed.payload {
        NetlinkPayload::Overrun(_) => {
            // Events were lost. Rebuild the snapshot and ask the daemon to
            // reinstall every table that looks up.
            shared.write(|h| h.snapshot_links());
            Some(HealthEvent::Resync)
        }
        NetlinkPayload::InnerMessage(inner) => shared.write(|h| handle_netlink_message(h, inner)),
        _ => None,
    }
}

/// Netlink datagrams may carry several messages back to back. Each message
/// starts with a 16-byte header whose first u32 is its total length
/// (including the header and padding).
fn split_netlink_messages(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset + 16 <= buf.len() {
        let len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ])
        .max(16) as usize;
        if offset + len > buf.len() {
            break;
        }
        out.push(&buf[offset..offset + len]);
        offset += len;
    }
    out.into_iter()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_link(name: &str, ifindex: u32, state: LinkState) -> RouteNetlinkMessage {
        let mut link = netlink_packet_route::link::LinkMessage::default();
        link.header.index = ifindex;
        link.attributes.push(LinkAttribute::IfName(name.into()));
        link.attributes.push(LinkAttribute::OperState(state));
        RouteNetlinkMessage::NewLink(link)
    }

    fn del_link(name: &str, ifindex: u32) -> RouteNetlinkMessage {
        let mut link = netlink_packet_route::link::LinkMessage::default();
        link.header.index = ifindex;
        link.attributes.push(LinkAttribute::IfName(name.into()));
        RouteNetlinkMessage::DelLink(link)
    }

    fn default_route(ifindex: u32) -> netlink_packet_route::route::RouteMessage {
        let mut route = netlink_packet_route::route::RouteMessage::default();
        route.header.address_family = AddressFamily::Inet;
        route.header.destination_prefix_length = 0;
        route.header.kind = RouteType::Unicast;
        route.header.protocol = RouteProtocol::Static;
        route.header.table = 254;
        route.attributes.push(RouteAttribute::Table(254));
        route.attributes.push(RouteAttribute::Oif(ifindex));
        route
    }

    #[test]
    fn new_link_reports_transition_and_ifindex_change() {
        let mut health = TargetHealth::new();
        let ev = handle_netlink_message(&mut health, new_link("wlan0", 55, LinkState::Up)).unwrap();
        assert_eq!(
            ev,
            HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: Some(55),
                state: TargetState::Up,
            }
        );
        assert_eq!(health.link_state("wlan0"), TargetState::Up);
        // Same event again: nothing changed, no event.
        assert!(
            handle_netlink_message(&mut health, new_link("wlan0", 55, LinkState::Up)).is_none()
        );
        // Recreated interface: same name and state, new ifindex -> still an
        // event, because the kernel dropped the old interface's routes.
        let ev = handle_netlink_message(&mut health, new_link("wlan0", 3, LinkState::Up)).unwrap();
        assert_eq!(
            ev,
            HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: Some(3),
                state: TargetState::Up,
            }
        );
    }

    #[test]
    fn deleting_an_interface_marks_it_absent() {
        let mut health = TargetHealth::new();
        handle_netlink_message(&mut health, new_link("wlan0", 55, LinkState::Up));
        let ev = handle_netlink_message(&mut health, del_link("wlan0", 55)).unwrap();
        assert_eq!(
            ev,
            HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: None,
                state: TargetState::Absent,
            }
        );
        assert_eq!(health.link_state("wlan0"), TargetState::Absent);
        // A target whose interface never appeared is Absent too.
        assert_eq!(health.link_state("utun420"), TargetState::Absent);
    }

    #[test]
    fn new_link_without_operstate_is_not_a_state_change() {
        // The kernel's wext path (wireless_send_event ->
        // rtnetlink_ifinfo_prep) sends RTM_NEWLINK with only IFLA_IFNAME and
        // IFLA_WIRELESS. It must neither mark a connected interface Down nor
        // make an unknown one Up.
        let mut health = TargetHealth::new();
        health.apply_link("wlp0s20f3", 3, TargetState::Up);
        let mut link = netlink_packet_route::link::LinkMessage::default();
        link.header.index = 3;
        link.attributes
            .push(LinkAttribute::IfName("wlp0s20f3".into()));
        link.attributes
            .push(LinkAttribute::Wireless(Default::default()));
        assert!(handle_netlink_message(&mut health, RouteNetlinkMessage::NewLink(link)).is_none());
        assert_eq!(health.link_state("wlp0s20f3"), TargetState::Up);
        let mut unknown = netlink_packet_route::link::LinkMessage::default();
        unknown.header.index = 9;
        unknown.attributes.push(LinkAttribute::IfName("wg1".into()));
        assert!(
            handle_netlink_message(&mut health, RouteNetlinkMessage::NewLink(unknown)).is_none()
        );
        assert_eq!(health.link_state("wg1"), TargetState::Absent);
    }

    #[test]
    fn operstate_down_maps_to_down_and_unknown_maps_to_up() {
        let mut health = TargetHealth::new();
        handle_netlink_message(&mut health, new_link("tun0", 7, LinkState::Unknown));
        assert_eq!(health.link_state("tun0"), TargetState::Up);
        handle_netlink_message(&mut health, new_link("tun0", 7, LinkState::Down));
        assert_eq!(health.link_state("tun0"), TargetState::Down);
    }

    #[test]
    fn default_route_change_in_main_is_reported_once_per_device() {
        let mut health = TargetHealth::new();
        health.apply_link("wlan0", 55, TargetState::Up);
        health.apply_link("enp3s0", 2, TargetState::Up);
        // Start on enp3s0; the first NewRoute moves the default route to
        // wlan0 and is reported.
        health.apply_default_route(Some("enp3s0".into()), None);
        let ev = handle_netlink_message(
            &mut health,
            RouteNetlinkMessage::NewRoute(default_route(55)),
        )
        .unwrap();
        assert_eq!(
            ev,
            HealthEvent::DefaultRoute {
                device: Some("wlan0".into()),
                gateway: None,
            }
        );
        // Same device again: not a change.
        assert!(handle_netlink_message(
            &mut health,
            RouteNetlinkMessage::NewRoute(default_route(55))
        )
        .is_none());
    }

    #[test]
    fn ipv6_default_route_does_not_overwrite_the_ipv4_one() {
        let mut health = TargetHealth::new();
        health.apply_link("wlan0", 55, TargetState::Up);
        let mut v6 = default_route(55);
        v6.header.address_family = AddressFamily::Inet6;
        v6.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet6(
                "fe80::1".parse().unwrap(),
            )));
        assert!(
            handle_netlink_message(&mut health, RouteNetlinkMessage::NewRoute(v6)).is_none(),
            "an IPv6 RA default must not fire an IPv4 DefaultRoute repair"
        );
    }

    #[test]
    fn non_default_or_non_main_routes_are_ignored() {
        let mut health = TargetHealth::new();
        health.apply_link("wlan0", 55, TargetState::Up);
        let mut subnet = default_route(55);
        subnet.header.destination_prefix_length = 24;
        assert!(
            handle_netlink_message(&mut health, RouteNetlinkMessage::NewRoute(subnet)).is_none()
        );
        let mut other_table = default_route(55);
        other_table.attributes = vec![RouteAttribute::Table(30000), RouteAttribute::Oif(55)];
        assert!(
            handle_netlink_message(&mut health, RouteNetlinkMessage::NewRoute(other_table))
                .is_none()
        );
    }

    fn serialize(msg: RouteNetlinkMessage) -> Vec<u8> {
        let mut packet = NetlinkMessage::from(msg);
        packet.finalize();
        let mut buf = vec![0u8; packet.buffer_len()];
        packet.serialize(&mut buf);
        buf
    }

    #[test]
    fn received_datagram_is_decoded_from_the_start_of_the_buffer() {
        // The listener passes a fixed buffer to `recv`. Passing a `Vec` would
        // append after its `len` and leave the message unreadable; this test
        // sends a serialized NewLink over a real netlink socket and decodes
        // exactly what `recv` wrote.
        let mut tx = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_USERSOCK).unwrap();
        tx.bind_auto().unwrap();
        let mut rx = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_USERSOCK).unwrap();
        let rx_addr = rx.bind_auto().unwrap();
        let bytes = serialize(new_link("wlan0", 55, LinkState::Up));
        tx.send_to(&bytes, &rx_addr, 0).unwrap();

        let mut buf = vec![0u8; 32 * 1024];
        let mut slice: &mut [u8] = &mut buf[..];
        let n = rx.recv(&mut slice, 0).unwrap();
        assert_eq!(n, bytes.len());
        let shared = SharedTargetHealth::new(TargetHealth::new());
        let chunks: Vec<_> = split_netlink_messages(&buf[..n]).collect();
        assert_eq!(chunks.len(), 1, "the datagram must parse from offset 0");
        let event = apply_datagram_chunk(&shared, chunks[0]).unwrap();
        assert_eq!(
            event,
            HealthEvent::Link {
                name: "wlan0".into(),
                ifindex: Some(55),
                state: TargetState::Up,
            }
        );
        assert_eq!(shared.read(|h| h.link_state("wlan0")), TargetState::Up);
    }

    #[test]
    fn enobufs_is_treated_as_overrun() {
        let e = std::io::Error::from_raw_os_error(libc::ENOBUFS);
        assert!(is_overrun_error(&e));
        assert!(!is_overrun_error(&std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "interrupted"
        )));
    }

    #[test]
    fn split_netlink_messages_handles_two_messages_in_one_datagram() {
        // Two fake messages: header length 16 each, no payload.
        let mut buf = vec![0u8; 32];
        buf[0..4].copy_from_slice(&16u32.to_ne_bytes());
        buf[16..20].copy_from_slice(&16u32.to_ne_bytes());
        let chunks: Vec<_> = split_netlink_messages(&buf).collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 16);
        assert_eq!(chunks[1].len(), 16);
    }
}

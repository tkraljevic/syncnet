//! A packet of discovery in the local network (`transport::discovery`): the probe as the
//! announcer reads it (`announce_on`: UTF-8, trimmed, equal to `probe_text`) and the answer
//! as `discover_on` reads it (`serde_json::from_slice::<Beacon>`, then the protocol and a
//! device id that is not blank). Both readers stand inside their loops; the target reads
//! the same bytes with the same calls.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr};
use syncnet::transport::discovery::{Beacon, FoundPeer, probe_text};
use syncnet_fuzz::protocol;

fuzz_target!(|data: &[u8]| {
    // The announcer.
    let expected = probe_text(protocol());
    if let Ok(text) = std::str::from_utf8(data)
        && text.trim() == expected
    {
        assert!(data.len() >= expected.len());
    }

    // The one who asks.
    if let Ok(beacon) = serde_json::from_slice::<Beacon>(data) {
        let taken = beacon.protocol == protocol() && !beacon.device_id.trim().is_empty();
        let w = serde_json::to_vec(&beacon).expect("beacon se piše");
        let again: Beacon = serde_json::from_slice(&w).expect("napisani beacon se čita");
        assert_eq!(again, beacon);
        if taken {
            let peer = FoundPeer {
                beacon,
                addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            };
            assert_eq!(peer.exchange_addr().port(), peer.beacon.exchange_port);
            let _ = peer.pair_addr();
        }
    }
    if let Ok(peer) = serde_json::from_slice::<FoundPeer>(data) {
        let w = serde_json::to_vec(&peer).expect("nađeni čvor se piše");
        let again: FoundPeer = serde_json::from_slice(&w).expect("napisani čvor se čita");
        assert_eq!(again, peer);
    }
});

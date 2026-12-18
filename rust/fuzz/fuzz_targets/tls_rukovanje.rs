//! The TLS handshake as each side reads the other's bytes (`tls`): the server of the
//! exchange (`accept_exchange_on`, choice 0) and of pairing (`handshake_pairing_server`,
//! choice 1), the client of the exchange (`dial_exchange_on`, choice 2) and of pairing
//! (`handshake_pairing_client`, choice 3), and the server given a real ClientHello of this
//! library with a few bytes changed (choice 4), so that the reading gets past the first
//! record. The key check (`verify_peer_cert_der`) has its own target, `certifikat`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use syncnet::tls::{
    accept_exchange_on, dial_exchange_on, handshake_pairing_client, handshake_pairing_server,
};
use syncnet_fuzz::{Stream, block_on, choice, key, protocol};

/// What the client of the exchange sends first, captured once.
fn client_hello() -> &'static [u8] {
    static H: OnceLock<Vec<u8>> = OnceLock::new();
    H.get_or_init(|| {
        let stream = Stream::new(&[]);
        let peer = key("sjemeB").verifying_key().to_bytes();
        let _ = block_on(dial_exchange_on(
            stream.clone(),
            &key("sjemeA"),
            protocol(),
            None,
            "uredaj-b",
            &peer,
        ));
        let hello = stream.written();
        assert!(!hello.is_empty(), "klijent nije ništa poslao");
        hello
    })
}

fn server(bytes: &[u8]) {
    let _ = block_on(accept_exchange_on(
        Stream::new(bytes),
        &key("sjemeB"),
        protocol(),
        None,
        |_, _| true,
    ));
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    let peer = key("sjemeB").verifying_key().to_bytes();
    match c % 5 {
        0 => server(rest),
        1 => drop(block_on(handshake_pairing_server(
            Stream::new(rest),
            &key("sjemeB"),
            protocol(),
        ))),
        2 => drop(block_on(dial_exchange_on(
            Stream::new(rest),
            &key("sjemeA"),
            protocol(),
            None,
            "uredaj-b",
            &peer,
        ))),
        3 => drop(block_on(handshake_pairing_client(
            Stream::new(rest),
            &key("sjemeA"),
            protocol(),
        ))),
        _ => {
            let mut hello = client_hello().to_vec();
            for &[hi, lo, byte] in rest.as_chunks::<3>().0 {
                let at = usize::from(u16::from_be_bytes([hi, lo])) % hello.len();
                hello[at] = byte;
            }
            server(&hello);
        }
    }
});

//! The sealed bundle `bundle_v2` (`wire::bundle_v2`): read from JSON and opened
//! (`ProtectedBundleV2::open`) with a key of the vectors (choice 0); or sealed here, then
//! one field changed, which must not open (choice 1).
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::bundle_v2::{BundleV2Error, ProtectedBundleV2};
use syncnet_fuzz::{choice, key, protocol};

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    let sender = key("sjemeA");
    let recipient = key("sjemeB");
    if c % 2 == 0 {
        let Ok(bundle) = serde_json::from_slice::<ProtectedBundleV2>(rest) else {
            return;
        };
        let w = serde_json::to_vec(&bundle).expect("paket se piše");
        let again: ProtectedBundleV2 = serde_json::from_slice(&w).expect("napisani paket se čita");
        assert_eq!(serde_json::to_vec(&again).unwrap(), w);
        if let Ok((plain, from)) = bundle.open(protocol(), &recipient) {
            assert!(plain.len() + 16 == bundle.ciphertext.len());
            assert_eq!(
                syncnet::identity::public_key_to_base64(&from),
                syncnet::identity::public_key_to_base64(
                    &syncnet::identity::parse_public_key_bytes(&bundle.sender_pub_key).unwrap()
                )
            );
        }
        return;
    }

    let Some((&field, rest)) = rest.split_first() else {
        return;
    };
    let Some((&at, plain)) = rest.split_first() else {
        return;
    };
    let sealed = ProtectedBundleV2::seal(
        protocol(),
        &sender,
        recipient.verifying_key().as_bytes(),
        plain,
    )
    .expect("pečaćenje");
    let opened = sealed.open(protocol(), &recipient).expect("otvaranje");
    assert_eq!(opened, (plain.to_vec(), sender.verifying_key().to_bytes()));
    assert_eq!(
        sealed.open(protocol(), &sender).err(),
        Some(BundleV2Error::WrongRecipient)
    );

    // Through JSON it still opens.
    let w = serde_json::to_vec(&sealed).unwrap();
    let read: ProtectedBundleV2 = serde_json::from_slice(&w).unwrap();
    assert_eq!(read.open(protocol(), &recipient).unwrap(), opened);

    // One field changed.
    let mut b = sealed.clone();
    let flip = |v: &mut Vec<u8>| {
        if v.is_empty() {
            v.push(at);
        } else {
            let i = usize::from(at) % v.len();
            v[i] ^= 1 | at;
        }
    };
    let text = |s: &mut String| s.insert(0, char::from(b'a' + at % 26));
    match field % 9 {
        0 => b.format_version = b.format_version.wrapping_add(1 + u32::from(at)),
        1 => text(&mut b.protocol),
        2 => text(&mut b.sender_pub_key),
        3 => text(&mut b.recipient_pub_key),
        4 => flip(&mut b.ephemeral_x25519_pub),
        5 => flip(&mut b.salt),
        6 => flip(&mut b.nonce),
        7 => flip(&mut b.ciphertext),
        _ => flip(&mut b.signature),
    }
    assert!(
        b.open(protocol(), &recipient).is_err(),
        "promijenjeni paket se otvorio"
    );
});

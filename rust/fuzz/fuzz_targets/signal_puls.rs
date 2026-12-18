//! The outer message of the signal and the pulse (`wire::signal`): `read_signal_frame` and
//! `read_signal_frame_async` (choice 0), `SignalEnvelope::from_bytes` (choice 1), and the
//! body of a pulse put into a message here (choice 2).
//!
//! A message read is written as Go writes it (as the rendezvous forwards it), read again
//! and written again the same, and goes into a frame that reads back. A pulse asks for an
//! answer exactly when its body reads with `odgovori`, and the answer asks for none. A
//! signed message in a body, put into a message again, is the same signed message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::frame::FrameError;
use syncnet::wire::go_raw::RawJson;
use syncnet::wire::go_text;
use syncnet::wire::signal::{
    SIGNAL_KIND_PULS, SIGNAL_MAX_FRAME_LEN, SignalEnvelope, SignalFrameError, SignalPulse,
    read_signal_frame, read_signal_frame_async,
};
use syncnet_fuzz::{block_on, choice, read_and_check, written_reads_the_same};

fn check_envelope(env: &SignalEnvelope) {
    assert!(!env.vrsta.is_empty());
    let w1 = env
        .to_bytes()
        .expect("pročitana poruka signala se mora moći napisati");
    let again = SignalEnvelope::from_bytes(&w1).unwrap_or_else(|e| {
        panic!(
            "napisana poruka se ne čita: {e}\n{}",
            String::from_utf8_lossy(&w1)
        )
    });
    assert_eq!(
        String::from_utf8_lossy(&again.to_bytes().unwrap()),
        String::from_utf8_lossy(&w1),
        "poruka napisana, pročitana pa napisana nije ista"
    );
    assert_eq!(again.vrsta, env.vrsta);
    assert_eq!(again.is_signed(), env.is_signed());
    assert_eq!(again.pulse_wants_answer(), env.pulse_wants_answer());
    assert_eq!(again.tijelo.is_some(), env.tijelo.is_some());

    match env.to_frame() {
        Ok(frame) => {
            assert_eq!(frame[4..], w1[..]);
            let mut r = &frame[..];
            let back = read_signal_frame(&mut r).expect("napisani okvir se mora pročitati");
            assert!(r.is_empty());
            assert_eq!(back.to_bytes().unwrap(), w1);
        }
        Err(SignalFrameError::Frame(FrameError::TooLarge { .. })) => {
            assert!(w1.len() > SIGNAL_MAX_FRAME_LEN)
        }
        Err(e) => panic!("poruka se ne piše u okvir: {e}"),
    }

    let pulse = env.body::<SignalPulse>();
    if env.vrsta == SIGNAL_KIND_PULS {
        let wants = pulse.as_ref().is_ok_and(|p| p.odgovori);
        assert_eq!(env.pulse_wants_answer(), wants);
        if let Ok(p) = &pulse {
            written_reads_the_same(p);
        }
        if wants {
            assert!(!SignalEnvelope::pulse(false).pulse_wants_answer());
        }
    } else {
        assert!(!env.pulse_wants_answer());
    }

    if let Ok(msg) = env.signed_message() {
        assert_eq!(msg.kind, env.vrsta);
        let back = SignalEnvelope::signed(&msg);
        assert_eq!(back.vrsta, env.vrsta);
        assert_eq!(
            back.signed_message()
                .expect("napisana potpisana poruka se čita"),
            msg
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((c, rest)) = choice(data) else {
        return;
    };
    match c % 3 {
        0 => {
            let mut reader = rest;
            let sync = read_signal_frame(&mut reader);
            let mut areader = rest;
            let asy = block_on(read_signal_frame_async(&mut areader));
            // The I/O errors are worded by different libraries.
            match (&sync, &asy) {
                (
                    Err(SignalFrameError::Frame(FrameError::Io(_))),
                    Err(SignalFrameError::Frame(FrameError::Io(_))),
                ) => {}
                _ => assert_eq!(sync, asy, "čitači okvira signala se ne slažu"),
            }
            if let Ok(env) = sync {
                assert_eq!(reader, areader);
                let used = rest.len() - reader.len();
                assert!(used - 4 <= SIGNAL_MAX_FRAME_LEN);
                check_envelope(&env);
            }
        }
        1 => {
            if let Ok(env) = SignalEnvelope::from_bytes(rest) {
                check_envelope(&env);
            }
        }
        _ => {
            // A body as it came; the rendezvous answers every pulse, a computer only one
            // whose body reads with `odgovori`.
            read_and_check::<SignalPulse>(rest);
            let env = SignalEnvelope {
                vrsta: SIGNAL_KIND_PULS.to_owned(),
                tijelo: Some(RawJson::from_bytes(rest)),
            };
            let body = go_text::from_slice::<SignalPulse>(rest);
            assert_eq!(
                env.pulse_wants_answer(),
                body.as_ref().is_ok_and(|p| p.odgovori)
            );
            if body.is_ok() {
                check_envelope(&env);
            }
        }
    }
});

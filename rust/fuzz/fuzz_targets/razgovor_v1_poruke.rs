//! Each message of a conversation of version 1 (`wire::conversation_v1`) read from bytes as
//! the wire reads it (`go_text::from_slice`), and written, read and written again the same.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::conversation_v1::{
    ContentItemV1, DeltaPayload, DonePayload, EnvelopeV1, FrontierPayload, GranicaOdbijenihPayload,
    HoleRange, RupePayload, SadrzajPayload, VersionV1, WantsSpec, ZeljePayload,
};
use syncnet_fuzz::{choice, read_and_check};

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    match c % 12 {
        0 => {
            if let Some(env) = read_and_check::<EnvelopeV1>(bytes) {
                // The payload as the empty message of each kind reads too.
                let _ = env.parse_payload::<DonePayload>();
            }
        }
        1 => drop(read_and_check::<FrontierPayload>(bytes)),
        2 => drop(read_and_check::<GranicaOdbijenihPayload>(bytes)),
        3 => drop(read_and_check::<RupePayload>(bytes)),
        4 => drop(read_and_check::<DeltaPayload>(bytes)),
        5 => drop(read_and_check::<ZeljePayload>(bytes)),
        6 => drop(read_and_check::<SadrzajPayload>(bytes)),
        7 => drop(read_and_check::<DonePayload>(bytes)),
        8 => drop(read_and_check::<VersionV1>(bytes)),
        9 => drop(read_and_check::<WantsSpec>(bytes)),
        10 => drop(read_and_check::<HoleRange>(bytes)),
        _ => drop(read_and_check::<ContentItemV1>(bytes)),
    }
});

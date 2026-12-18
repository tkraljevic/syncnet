//! A conversation of version 1 line by line (`wire::conversation_v1`): `read_line_bytes`,
//! `read_line_message` and the payload of each envelope by its kind.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::conversation_v1::{
    ConversationV1Error, DeltaPayload, DonePayload, EnvelopeV1, FrontierPayload,
    GranicaOdbijenihPayload, KIND_V1_DELTA, KIND_V1_DONE, KIND_V1_FRONTIER,
    KIND_V1_GRANICA_ODBIJENIH, KIND_V1_ODBIJENO, KIND_V1_RUPE, KIND_V1_SADRZAJ, KIND_V1_ZELJE,
    RupePayload, SadrzajPayload, ZeljePayload, max_line_bytes_for_kind, read_line_bytes,
    read_line_message,
};
use syncnet::wire::go_text::{self, GoRead};
use syncnet_fuzz::{Stream, block_on, choice, read_and_check, written_reads_the_same};

const KINDS: [&str; 8] = [
    KIND_V1_FRONTIER,
    KIND_V1_GRANICA_ODBIJENIH,
    KIND_V1_RUPE,
    KIND_V1_DELTA,
    KIND_V1_ZELJE,
    KIND_V1_SADRZAJ,
    KIND_V1_DONE,
    KIND_V1_ODBIJENO,
];

fn payload<T: GoRead + serde::Serialize>(env: &EnvelopeV1) {
    if let Ok(p) = env.parse_payload::<T>() {
        written_reads_the_same(&p);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    // The limit of a kind, or a small one so that the limit itself is reached.
    let max = if c & 0x80 == 0 {
        max_line_bytes_for_kind(KINDS[usize::from(c) % KINDS.len()])
    } else {
        usize::from(c & 0x7F)
    };

    // The first message as the conversation reads it.
    let first = block_on(read_line_message::<_, EnvelopeV1>(
        &mut Stream::new(bytes),
        max,
    ));

    let mut stream = Stream::new(bytes);
    let mut n = 0;
    loop {
        let line = match block_on(read_line_bytes(&mut stream, max)) {
            Ok(line) => line,
            Err(e) => {
                if n == 0 {
                    assert!(first.is_err());
                    if !matches!(e, ConversationV1Error::Json(_)) {
                        assert_eq!(first.as_ref().unwrap_err(), &e);
                    }
                }
                break;
            }
        };
        assert!(line.len() <= max);
        assert!(!line.contains(&b'\n'));
        let env = read_and_check::<EnvelopeV1>(&line);
        if n == 0 {
            assert_eq!(
                first.is_ok(),
                go_text::from_slice::<EnvelopeV1>(&line).is_ok()
            );
        }
        n += 1;
        let Some(env) = env else {
            continue;
        };
        match env.kind.as_str() {
            KIND_V1_FRONTIER => payload::<FrontierPayload>(&env),
            KIND_V1_GRANICA_ODBIJENIH => payload::<GranicaOdbijenihPayload>(&env),
            KIND_V1_RUPE => payload::<RupePayload>(&env),
            KIND_V1_DELTA => payload::<DeltaPayload>(&env),
            KIND_V1_ZELJE => payload::<ZeljePayload>(&env),
            KIND_V1_SADRZAJ => payload::<SadrzajPayload>(&env),
            KIND_V1_DONE => payload::<DonePayload>(&env),
            _ => {}
        }
    }
});

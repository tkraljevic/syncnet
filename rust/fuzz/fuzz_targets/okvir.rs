//! The frame of a message (`wire::frame`): four bytes of length, then the bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use syncnet::wire::frame::{
    DEFAULT_MAX_FRAME_LEN, FrameError, MAX_DATA_FRAME_LEN, read_frame, read_frame_async,
    write_frame,
};
use syncnet_fuzz::{block_on, choice};

fuzz_target!(|data: &[u8]| {
    let Some((c, bytes)) = choice(data) else {
        return;
    };
    let max = match c {
        0 => DEFAULT_MAX_FRAME_LEN,
        1 => MAX_DATA_FRAME_LEN,
        n => usize::from(n) * 16,
    };

    let mut reader = bytes;
    let sync = read_frame(&mut reader, max);
    let mut areader = bytes;
    let asy = block_on(read_frame_async(&mut areader, max));

    // Both readers take the same frame; their I/O errors are worded by different libraries.
    match (&sync, &asy) {
        (Ok(a), Ok(b)) => assert_eq!(a, b),
        (Err(FrameError::TooLarge { .. }), Err(FrameError::TooLarge { .. })) => {
            assert_eq!(sync, asy)
        }
        (Err(FrameError::Io(_)), Err(FrameError::Io(_))) => {}
        _ => panic!("čitači okvira se ne slažu: {sync:?} / {asy:?}"),
    }

    if let Ok(payload) = sync {
        assert!(payload.len() <= max);
        // The frame read is the start of the bytes, and the rest stays unread.
        let mut out = Vec::new();
        write_frame(&mut out, &payload, max).expect("pročitani okvir se mora moći napisati");
        assert_eq!(out, bytes[..4 + payload.len()]);
        assert_eq!(reader, &bytes[4 + payload.len()..]);
        assert_eq!(areader, reader);
    }
});

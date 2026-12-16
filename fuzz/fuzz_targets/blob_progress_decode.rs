#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|payload: &[u8]| {
    aster_agent::fuzz_decode_blob_progress(payload);
});

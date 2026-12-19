#![no_main]

use aster_ble_l2cap::{BTLE_BLOB_FRAGMENT_BYTES_DEFAULT, fuzz_inspect_record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    // Exercise the same staged header check with an Event-only bound, the
    // default framed bound, and the larger legacy fuzz bound.
    for maximum in [
        1024,
        usize::try_from(BTLE_BLOB_FRAGMENT_BYTES_DEFAULT).unwrap() + 17,
        2 * 1024 * 1024,
    ] {
        let _ = fuzz_inspect_record(input, maximum);
    }
});

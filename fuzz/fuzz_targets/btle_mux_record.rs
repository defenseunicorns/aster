#![no_main]

use aster_node::fuzz_btle_mux_record;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    fuzz_btle_mux_record(input);
});

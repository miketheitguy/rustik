//! Separate release test executable. Never linked into the IRC client.
use std::hint::black_box;

type ByteCall = extern "C" fn(*const u8) -> bool;
type WordCall = extern "C" fn(*const u32) -> bool;

extern "C" fn is_null(value: *const u8) -> bool {
    value.is_null()
}

#[inline(never)]
fn main() {
    let call = black_box(is_null as ByteCall);
    assert!(call(std::ptr::null()));
    eprintln!("matching call passed");

    // SAFETY: Both C signatures use a thin raw pointer with identical ABI and
    // a bool result. Neither call dereferences the pointer. LLVM CFI checks
    // the pointee type more strictly than Rust's function ABI requires.
    #[allow(unsafe_code)]
    let mismatched = unsafe { std::mem::transmute::<ByteCall, WordCall>(call) };
    assert!(black_box(mismatched)(std::ptr::null()));
    eprintln!("mismatched call returned");
}

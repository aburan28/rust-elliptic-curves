//! Minimal Valgrind client requests (amd64), no C headers needed.
//! Encoding per valgrind.h: VG_USERREQ_TOOL_BASE('M','C') = 0x4D430000.
const MAKE_MEM_UNDEFINED: u64 = 0x4D43_0001;
const MAKE_MEM_DEFINED: u64 = 0x4D43_0002;
const RUNNING_ON_VALGRIND: u64 = 0x1001;

#[inline(never)]
unsafe fn request(default: u64, req: u64, a1: u64, a2: u64) -> u64 {
    let args: [u64; 6] = [req, a1, a2, 0, 0, 0];
    let mut result: u64 = default;
    core::arch::asm!(
        "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51",
        "xchg rbx, rbx",
        in("rax") args.as_ptr(),
        inout("rdx") result,
        out("rdi") _,
        options(nostack)
    );
    result
}

pub fn running_on_valgrind() -> bool {
    unsafe { request(0, RUNNING_ON_VALGRIND, 0, 0) != 0 }
}

/// Mark `len` bytes at `ptr` as *secret*: memcheck will report any branch or
/// address computation that depends on them.
pub fn secret(ptr: *const u8, len: usize) {
    unsafe { request(0, MAKE_MEM_UNDEFINED, ptr as u64, len as u64); }
}
/// Mark `len` bytes at `ptr` as public again (e.g. the final output).
pub fn public(ptr: *const u8, len: usize) {
    unsafe { request(0, MAKE_MEM_DEFINED, ptr as u64, len as u64); }
}
pub fn secret_val<T>(v: &T) { secret(v as *const T as *const u8, core::mem::size_of::<T>()); }
pub fn public_val<T>(v: &T) { public(v as *const T as *const u8, core::mem::size_of::<T>()); }
pub fn public_slice(v: &[u8]) { public(v.as_ptr(), v.len()); }

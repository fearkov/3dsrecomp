//! a memfd mapped page by page over 4 GiB of nothing, faults come as signals

use std::ffi::{c_int, c_void};
use std::ptr::null_mut;
use std::sync::OnceLock;

use super::{faulted, stepped, Next, MARGIN, PAGE, SIZE};

/// where huge pages can start, the system uses them for memory that's laid out for it
const HUGE: usize = 2 << 20;

const NOTHING: c_int = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE;

pub struct Object {
    at: *mut u8,
    len: usize,
    /// the memory to map again elsewhere, or -1 when it's plain
    file: c_int,
}

/// len bytes of addrs starting where a huge page can, w/ nothing there
fn reserve(len: usize) -> Option<*mut u8> {
    // safe bc it's new addrs, and what goes back to the system is its own
    unsafe {
        let at = libc::mmap(null_mut(), len + HUGE, libc::PROT_NONE, NOTHING, -1, 0);
        if at == libc::MAP_FAILED {
            return None;
        }
        let start = (at as usize).next_multiple_of(HUGE);
        let before = start - at as usize;
        if before > 0 {
            libc::munmap(at, before);
        }
        if before < HUGE {
            libc::munmap((start + len) as *mut c_void, HUGE - before);
        }
        Some(start as *mut u8)
    }
}

impl Object {
    pub fn new(len: usize) -> Object {
        Object::shared(len).unwrap_or_else(|| {
            // safe bc it's new memory
            let at = unsafe { libc::mmap(null_mut(), len.max(1), libc::PROT_READ | libc::PROT_WRITE, NOTHING, -1, 0) };
            assert!(at != libc::MAP_FAILED, "no memory for {len} bytes");
            Object { at: at as *mut u8, len, file: -1 }
        })
    }

    fn shared(len: usize) -> Option<Object> {
        // safe bc the file and the addrs are new, each given back when the next step fails
        unsafe {
            let file = libc::memfd_create(c"guest memory".as_ptr(), libc::MFD_CLOEXEC);
            if file < 0 {
                return None;
            }
            let mapped = (libc::ftruncate(file, len as libc::off_t) == 0).then(|| reserve(len)).flatten().filter(|&at| {
                let at = at as *mut c_void;
                let done = libc::mmap(at, len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED | libc::MAP_FIXED, file, 0);
                if done == libc::MAP_FAILED {
                    libc::munmap(at, len);
                }
                done != libc::MAP_FAILED
            });
            let Some(at) = mapped else {
                libc::close(file);
                return None;
            };
            // faster to find in the TLB, if the system does that for shared memory
            libc::madvise(at as *mut c_void, len, libc::MADV_HUGEPAGE);
            Some(Object { at, len, file })
        }
    }

    pub fn at(&self) -> *mut u8 {
        self.at
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        // safe bc nothing else has them
        unsafe {
            libc::munmap(self.at as *mut c_void, self.len.max(1));
            if self.file >= 0 {
                libc::close(self.file);
            }
        }
    }
}

pub struct View {
    base: *mut u8,
}

impl View {
    pub fn new() -> Option<View> {
        // safe, just a question
        if unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != PAGE as libc::c_long {
            return None;
        }
        // a whole huge page on each side, so the view starts at one too
        let start = reserve(HUGE + SIZE + HUGE)?;
        // safe bc it's in there
        let base = unsafe { start.add(HUGE) };
        let view = View { base };
        // safe, same
        let zeros = unsafe { [base.sub(MARGIN), base.add(SIZE)] };
        zeros.into_iter().all(|at| view.map(at, MARGIN, libc::PROT_READ, NOTHING, -1, 0)).then_some(view)
    }

    pub fn base(&self) -> *mut u8 {
        self.base
    }

    fn at(&self, address: u32) -> *mut u8 {
        // safe bc every guest addr is in the view
        unsafe { self.base.add(address as usize) }
    }

    /// puts smth over len bytes of the view's addrs
    fn map(&self, at: *mut u8, len: usize, access: c_int, kind: c_int, file: c_int, offset: usize) -> bool {
        // safe bc the addrs are the view's own
        let done = unsafe { libc::mmap(at as *mut c_void, len, access, kind | libc::MAP_FIXED, file, offset as libc::off_t) };
        done != libc::MAP_FAILED
    }

    pub fn show(&mut self, address: u32, object: &Object, offset: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let at = self.at(address);
        if object.file < 0 || !self.map(at, len, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, object.file, offset) {
            self.hide(address, len);
            return false;
        }
        if len >= HUGE {
            // safe, just a hint
            unsafe { libc::madvise(at as *mut c_void, len, libc::MADV_HUGEPAGE) };
        }
        true
    }

    pub fn hide(&mut self, address: u32, len: usize) {
        if len > 0 {
            self.map(self.at(address), len, libc::PROT_NONE, NOTHING, -1, 0);
        }
    }

    pub fn protect(&mut self, address: u32, len: usize, open: bool) {
        protect(self.at(address) as usize, len, open);
    }

    pub fn fill(&mut self, address: u32) {
        self.map(self.at(address), PAGE, libc::PROT_READ | libc::PROT_WRITE, NOTHING, -1, 0);
    }
}

impl Drop for View {
    fn drop(&mut self) {
        // safe bc it's what reserve gave
        unsafe { libc::munmap(self.base.sub(HUGE) as *mut c_void, HUGE + SIZE + HUGE) };
    }
}

fn protect(at: usize, len: usize, open: bool) {
    let access = if open { libc::PROT_READ | libc::PROT_WRITE } else { libc::PROT_NONE };
    // safe bc only a view's pages get here
    unsafe { libc::mprotect(at as *mut c_void, len, access) };
}

pub fn protect_page(at: usize, open: bool) {
    protect(at, PAGE, open);
}

/// has gs point at a view on this thread, x86-64 code goes thru it (see recomp.h's GUEST) and nothing else on Linux uses it
#[cfg(target_arch = "x86_64")]
pub fn point(base: usize) -> bool {
    const ARCH_SET_GS: libc::c_int = 0x1001;
    // safe bc nobody else looks at gs
    unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, base) == 0 }
}

/// a byte of the view gs points at
#[cfg(target_arch = "x86_64")]
pub fn pointed(address: u32) -> u8 {
    let byte: u8;
    // safe bc the caller knows smth shows there
    unsafe { std::arch::asm!("mov {}, gs:[{}]", out(reg_byte) byte, in(reg) address as usize, options(nostack, readonly, preserves_flags)) };
    byte
}

/// other code gets the view in a reg
#[cfg(not(target_arch = "x86_64"))]
pub fn point(_base: usize) -> bool {
    true
}

#[cfg(not(target_arch = "x86_64"))]
pub fn pointed(_address: u32) -> u8 {
    93
}

/// who had the signals b4
static BEFORE: OnceLock<Vec<(c_int, libc::sigaction)>> = OnceLock::new();

/// takes the signals a fault gives from now on, passing on the ones that aren't a view's
/// they run on the code's own stack, there's room there and the host may need plenty
pub fn watch_faults() -> bool {
    let before = BEFORE.get_or_init(|| {
        let handlers: [(c_int, unsafe extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void)); 3] =
            [(libc::SIGSEGV, on_fault), (libc::SIGBUS, on_fault), (libc::SIGTRAP, on_step)];
        handlers
            .into_iter()
            .filter_map(|(signal, handler)| {
                // safe bc the handlers do what a signal's may, and pass on what isn't theirs
                unsafe {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = handler as usize;
                    // more can come while one's being sorted out
                    action.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
                    libc::sigemptyset(&mut action.sa_mask);
                    let mut old: libc::sigaction = std::mem::zeroed();
                    (libc::sigaction(signal, &action, &mut old) == 0).then_some((signal, old))
                }
            })
            .collect()
    });
    before.len() == 3
}

/// a signal that isn't a view's, for whoever had it b4
unsafe fn pass_on(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    let old = BEFORE.get().and_then(|before| before.iter().find(|(s, _)| *s == signal)).map(|(_, old)| old);
    // safe bc it's what the system would've done
    unsafe {
        match old {
            Some(old) if old.sa_sigaction == libc::SIG_IGN => {}
            Some(old) if old.sa_sigaction != libc::SIG_DFL && old.sa_flags & libc::SA_SIGINFO != 0 => {
                let handler: extern "C" fn(c_int, *mut libc::siginfo_t, *mut c_void) = std::mem::transmute(old.sa_sigaction);
                handler(signal, info, context);
            }
            Some(old) if old.sa_sigaction != libc::SIG_DFL => {
                let handler: extern "C" fn(c_int) = std::mem::transmute(old.sa_sigaction);
                handler(signal);
            }
            _ => {
                // the program dies of it as it would have
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = libc::SIG_DFL;
                libc::sigaction(signal, &action, null_mut());
                libc::raise(signal);
            }
        }
    }
}

/// the flag that stops x86 after one instr
#[cfg(target_arch = "x86_64")]
fn trap(context: *mut c_void, on: bool) {
    const TRAP: i64 = 0x100;
    // safe bc the system hands signal handlers the context, and goes on from it
    let flags = unsafe { &mut (*(context as *mut libc::ucontext_t)).uc_mcontext.gregs[libc::REG_EFL as usize] };
    if on { *flags |= TRAP } else { *flags &= !TRAP }
}

#[cfg(not(target_arch = "x86_64"))]
fn trap(_context: *mut c_void, _on: bool) {}

unsafe extern "C" fn on_fault(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    // safe bc the system hands signal handlers these
    unsafe {
        let errno = *errno();
        // only the kernel's own say where
        let ours = (*info).si_code > 0;
        let next = if ours { faulted((*info).si_addr() as usize, cfg!(target_arch = "x86_64")) } else { Next::NotOurs };
        match next {
            Next::NotOurs => pass_on(signal, info, context),
            Next::Retry => {}
            Next::Step => trap(context, true),
        }
        *self::errno() = errno;
    }
}

unsafe extern "C" fn on_step(signal: c_int, info: *mut libc::siginfo_t, context: *mut c_void) {
    if stepped() {
        trap(context, false);
    } else {
        // safe, same as in on_fault
        unsafe { pass_on(signal, info, context) };
    }
}

fn errno() -> *mut c_int {
    // safe, each thread has one
    unsafe {
        #[cfg(target_os = "android")]
        return libc::__errno();
        #[cfg(not(target_os = "android"))]
        return libc::__errno_location();
    }
}

//! the guest's whole addr space in one piece of the host's, what code built w/ RECOMP_VIEW reads and writes (see recomp.h)
//! the byte at guest addr a sits at base + a, w/ the guest's pages showing wherever it mapped them
//! a page the host has to know about stays shut, touching it faults and the host gets asked b4 the access goes on
//!
//! works on Linux and Windows w/ 4 KiB pages, everyone else sticks to page tables

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::OnceLock;

use crate::{Code, Context};

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "view/linux.rs"]
mod system;
#[cfg(windows)]
#[path = "view/windows.rs"]
mod system;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
#[path = "view/none.rs"]
mod system;

/// a guest page, hosts w/ bigger ones can't shut just one
pub const PAGE: usize = 4096;

/// the guest's addr space
const SIZE: usize = 1 << 32;

/// zeros past either end, where an addr plus a const lands when it wraps (the code adds in 64 bits)
/// way more than any instr can add
const MARGIN: usize = 1 << 16;

/// can code built w/ RECOMP_VIEW run on this computer, tried for real once
pub fn works() -> bool {
    static WORKS: OnceLock<bool> = OnceLock::new();
    *WORKS.get_or_init(|| {
        let object = Object::new(2 * PAGE);
        let Some(mut view) = View::new() else { return false };
        // the last page of the object at some addr, a write thru the view has to come out at the object's own
        let address = 0x0010_0000;
        if !view.show(address, &object, PAGE, PAGE) {
            return false;
        }
        // safe bc both are mapped, readable and writable
        let shows = unsafe {
            view.base().add(address as usize + 5).write_volatile(93);
            object.as_ptr().add(PAGE + 5).read_volatile() == 93
        };
        let points = system::point(view.base() as usize) && system::pointed(address + 5) == 93;
        // this view's going away
        system::point(0);
        shows && points
    })
}

/// zeroed memory a view can show pages of, the host has it all in one piece at as_ptr
pub struct Object {
    system: system::Object,
    len: usize,
}

// safe bc it's just memory, like a boxed slice
unsafe impl Send for Object {}
unsafe impl Sync for Object {}

impl Object {
    /// len bytes, whole pages, plain memory no view can show when the system won't share it
    pub fn new(len: usize) -> Object {
        assert!(len.is_multiple_of(PAGE), "an object of {len} bytes isn't whole pages");
        Object { system: system::Object::new(len), len }
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.system.at()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// a guest's addr space, nothing in it at first
pub struct View {
    system: system::View,
}

// safe bc only whoever holds it changes it, and what it shows is memory
unsafe impl Send for View {}

impl View {
    /// none when this computer can't
    pub fn new() -> Option<View> {
        let system = system::View::new()?;
        system::watch_faults().then_some(View { system })
    }

    /// where guest addr 0 is
    pub fn base(&self) -> *mut u8 {
        self.system.base()
    }

    /// shows len bytes of object from offset at address, to read and write, in place of what was there
    /// false (and nothing there) when the system refuses
    pub fn show(&mut self, address: u32, object: &Object, offset: usize, len: usize) -> bool {
        assert!(offset + len <= object.len, "{len} bytes at {offset} aren't in the object");
        self.check(address, len);
        self.system.show(address, &object.system, offset, len)
    }

    /// nothing at address anymore, touching it faults
    pub fn hide(&mut self, address: u32, len: usize) {
        self.check(address, len);
        self.system.hide(address, len);
    }

    /// shuts pages, touching them faults, only for ones showing smth
    pub fn close(&mut self, address: u32, len: usize) {
        self.check(address, len);
        self.system.protect(address, len, false);
    }

    /// opens pages close shut
    pub fn open(&mut self, address: u32, len: usize) {
        self.check(address, len);
        self.system.protect(address, len, true);
    }

    /// a page of zeros of its own at address, for one the guest touched but has nothing at
    pub fn fill(&mut self, address: u32) {
        self.system.fill(address & !(PAGE as u32 - 1));
    }

    fn check(&self, address: u32, len: usize) {
        assert!((address as usize).is_multiple_of(PAGE) && len.is_multiple_of(PAGE) && address as usize + len <= SIZE, "{len} bytes at {address:08X} aren't whole pages");
    }
}

/// asked when code touches a page that's shut or has nothing at the guest addr it gets, w/ the user ptr run got
/// once says if the access can go on alone, the page shutting again right after
/// after it the page must be open (or filled), or it says to open it just for this access, only when once allows
pub type Fault = unsafe fn(user: *mut c_void, address: u32, once: bool) -> bool;

/// who gets the faults of the code this thread runs
#[derive(Clone, Copy)]
struct Running {
    /// the view's base, 0 when no code runs
    base: usize,
    fault: Option<Fault>,
    user: *mut c_void,
}

const NOTHING: Running = Running { base: 0, fault: None, user: std::ptr::null_mut() };

/// pages one access opens at most, it can only cross into one more
const STEPPED: usize = 4;

thread_local! {
    static RUNNING: Cell<Running> = const { Cell::new(NOTHING) };
    /// the view this thread points at where the code looks for it w/o a reg, see recomp.h's GUEST
    static POINTED: Cell<usize> = const { Cell::new(0) };
    /// pages open for a single access, how many and their addrs in the host
    static STEPPING: Cell<(usize, [usize; STEPPED])> = const { Cell::new((0, [0; STEPPED])) };
}

/// runs code on ctx, its faults in view going to fault w/ user
///
/// # Safety
///
/// code must be fine to call on ctx, and ctx's view this one
/// fault runs right in the middle of it, w/ whatever user points at to itself
pub unsafe fn run(code: Code, ctx: *mut Context, base: *mut u8, fault: Fault, user: *mut c_void) -> u32 {
    let before = RUNNING.replace(Running { base: base as usize, fault: Some(fault), user });
    // nothing else uses what it points, so it stays pointed for the next time
    if POINTED.replace(base as usize) != base as usize {
        system::point(base as usize);
    }
    // safe as the caller says
    let returned = unsafe { code(ctx) };
    RUNNING.set(before);
    returned
}

/// what the system's handler does w/ an access that faulted at at
#[cfg_attr(not(any(target_os = "linux", target_os = "android", windows)), allow(dead_code))]
enum Next {
    /// not in a view code runs on, someone else's
    NotOurs,
    /// the access can go on
    Retry,
    /// it can go on alone, then stepped has to know
    Step,
}

/// an access of the code this thread runs faulted at at, can_step when the system can stop right after one instr
#[cfg_attr(not(any(target_os = "linux", target_os = "android", windows)), allow(dead_code))]
fn faulted(at: usize, can_step: bool) -> Next {
    let running = RUNNING.get();
    let Some(fault) = running.fault.filter(|_| at.wrapping_sub(running.base) < SIZE) else { return Next::NotOurs };
    let (stepping, mut pages) = STEPPING.get();
    let address = (at - running.base) as u32;
    // the host's own turn, code of its own in there has nothing to do w/ the view
    RUNNING.set(NOTHING);
    // safe as run's caller says
    let once = crate::fpu::normally(|| unsafe { fault(running.user, address, can_step && stepping < STEPPED) });
    RUNNING.set(running);
    if !once {
        return if stepping > 0 { Next::Step } else { Next::Retry };
    }
    let page = at & !(PAGE - 1);
    system::protect_page(page, true);
    pages[stepping] = page;
    STEPPING.set((stepping + 1, pages));
    Next::Step
}

/// the one access went thru, shuts what it needed again, false when there wasn't any
#[cfg_attr(not(any(target_os = "linux", target_os = "android", windows)), allow(dead_code))]
fn stepped() -> bool {
    let (stepping, pages) = STEPPING.replace((0, [0; STEPPED]));
    for &page in &pages[..stepping] {
        system::protect_page(page, false);
    }
    stepping > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// what the test's code does, reads the word at r0 into r1 and the one at r2 into r3
    unsafe extern "C" fn reads(ctx: *mut Context) -> u32 {
        // safe bc the test hands it a view
        unsafe {
            let ctx = &mut *ctx;
            let read = |address: u32| (ctx.view.add(address as usize) as *const u32).read_unaligned();
            ctx.r[1] = std::hint::black_box(read(ctx.r[0]));
            ctx.r[3] = std::hint::black_box(read(ctx.r[2]));
        }
        0
    }

    struct Asked {
        view: View,
        asked: Vec<u32>,
        /// opens the page for good, or just for the access
        for_good: bool,
        /// what the page holds once asked
        write: (*mut u8, u8),
    }

    unsafe fn answer(user: *mut c_void, address: u32, once: bool) -> bool {
        // safe bc the test passes its Asked
        let asked = unsafe { &mut *(user as *mut Asked) };
        asked.asked.push(address);
        // safe, in the object
        unsafe { asked.write.0.write_volatile(asked.write.1) };
        let page = address & !(PAGE as u32 - 1);
        if asked.for_good || !once {
            asked.view.open(page, PAGE);
            return false;
        }
        true
    }

    fn context(view: &View, r0: u32, r2: u32) -> Context {
        // safe bc null ptrs and zeros are fine, the test's code only touches r and view
        let mut ctx: Context = unsafe { std::mem::zeroed() };
        (ctx.r[0], ctx.r[2]) = (r0, r2);
        ctx.view = view.base();
        ctx
    }

    #[test]
    fn a_shut_page_asks_before_the_code_reads_it() {
        if !works() {
            return;
        }
        let object = Object::new(4 * PAGE);
        let mut view = View::new().unwrap();
        assert!(view.show(0x0800_0000, &object, 0, 4 * PAGE));
        view.close(0x0800_1000, PAGE);
        // safe, in the object
        let write = unsafe { (object.as_ptr().add(PAGE + 0x10), 7) };
        let mut asked = Asked { view, asked: Vec::new(), for_good: true, write };
        let mut ctx = context(&asked.view, 0x0800_1010, 0x0800_1010);
        // safe bc reads is fine on this ctx
        unsafe { run(reads, &mut ctx, ctx.view, answer, &raw mut asked as *mut c_void) };
        // what the host put there while asked is what the code read, and it only asked once
        assert_eq!((ctx.r[1], ctx.r[3]), (7, 7));
        assert_eq!(asked.asked, [0x0800_1010]);
    }

    /// a page open for one access is shut again for the next one, even when that access crosses into another shut page
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn a_page_opened_for_one_access_shuts_after_it() {
        if !works() {
            return;
        }
        let object = Object::new(4 * PAGE);
        let mut view = View::new().unwrap();
        assert!(view.show(0x0800_0000, &object, 0, 4 * PAGE));
        view.close(0x0800_1000, 2 * PAGE);
        let write = unsafe { (object.as_ptr().add(PAGE + 0x10), 7) };
        let mut asked = Asked { view, asked: Vec::new(), for_good: false, write };
        let mut ctx = context(&asked.view, 0x0800_1010, 0x0800_1FFE);
        unsafe { run(reads, &mut ctx, ctx.view, answer, &raw mut asked as *mut c_void) };
        assert_eq!((ctx.r[1], ctx.r[3]), (7, 0));
        assert_eq!(asked.asked, [0x0800_1010, 0x0800_1FFE, 0x0800_2000]);
    }

    /// pages move around, hide and get filled, and addrs that wrap read zeros
    #[test]
    fn pages_show_where_they_are_put() {
        if !works() {
            return;
        }
        let object = Object::new(16 * PAGE);
        for page in 0..16 {
            // safe, in the object
            unsafe { object.as_ptr().add(page * PAGE).write_volatile(page as u8 + 1) };
        }
        let mut view = View::new().unwrap();
        let base = view.base();
        // safe bc the test only looks where smth shows
        let at = |address: u32| unsafe { base.add(address as usize).read_volatile() };
        assert!(view.show(0x1000_0000, &object, 0, 8 * PAGE));
        assert_eq!((at(0x1000_0000), at(0x1000_7000)), (1, 8));
        // over the middle of it
        assert!(view.show(0x1000_2000, &object, 10 * PAGE, 2 * PAGE));
        assert_eq!((at(0x1000_1000), at(0x1000_2000), at(0x1000_3000), at(0x1000_4000)), (2, 11, 12, 5));
        view.hide(0x1000_3000, 2 * PAGE);
        view.fill(0x1000_4123);
        assert_eq!((at(0x1000_2000), at(0x1000_4000), at(0x1000_5000)), (11, 0, 6));
        assert!(view.show(0x1000_3000, &object, 0, 4 * PAGE));
        assert_eq!((at(0x1000_3000), at(0x1000_4000), at(0x1000_6000), at(0x1000_7000)), (1, 2, 4, 8));
        // the same page twice is the same memory
        unsafe { base.add(0x1000_3005).write_volatile(55) };
        assert_eq!(unsafe { object.as_ptr().add(5).read_volatile() }, 55);
        // right outside
        unsafe {
            assert_eq!(base.sub(4).read_volatile(), 0);
            assert_eq!(base.add(SIZE + 4).read_volatile(), 0);
        }
    }
}

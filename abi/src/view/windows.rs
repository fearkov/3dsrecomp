//! a file mapping shown page by page over 4 GiB of placeholders (Windows 10 1803 and up), faults come as exceptions

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_char, c_void};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use super::{faulted, stepped, Next, MARGIN, PAGE, SIZE};

type Handle = *mut c_void;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const MEM_COALESCE_PLACEHOLDERS: u32 = 0x01;
const MEM_PRESERVE_PLACEHOLDER: u32 = 0x02;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_REPLACE_PLACEHOLDER: u32 = 0x4000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_RESERVE_PLACEHOLDER: u32 = 0x4_0000;
const FILE_MAP_ALL_ACCESS: u32 = 0xF_001F;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const c_char) -> *mut c_void;
    fn CreateFileMappingW(file: Handle, security: *const c_void, access: u32, high: u32, low: u32, name: *const u16) -> Handle;
    fn MapViewOfFile(mapping: Handle, access: u32, high: u32, low: u32, len: usize) -> *mut c_void;
    fn UnmapViewOfFile(at: *const c_void) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
    fn VirtualFree(at: *mut c_void, len: usize, kind: u32) -> i32;
    fn VirtualProtect(at: *mut c_void, len: usize, access: u32, before: *mut u32) -> i32;
    fn AddVectoredExceptionHandler(first: u32, handler: unsafe extern "system" fn(*mut Exception) -> i32) -> *mut c_void;
}

type VirtualAlloc2 = unsafe extern "system" fn(Handle, *mut c_void, usize, u32, u32, *mut c_void, u32) -> *mut c_void;
type MapViewOfFile3 = unsafe extern "system" fn(Handle, Handle, *mut c_void, u64, usize, u32, u32, *mut c_void, u32) -> *mut c_void;
type UnmapViewOfFile2 = unsafe extern "system" fn(Handle, *mut c_void, u32) -> i32;

/// what older Windows doesn't have, so nobody links to them
#[derive(Clone, Copy)]
struct Placeholders {
    alloc: VirtualAlloc2,
    map: MapViewOfFile3,
    unmap: UnmapViewOfFile2,
}

fn placeholders() -> Option<Placeholders> {
    static FOUND: OnceLock<Option<Placeholders>> = OnceLock::new();
    *FOUND.get_or_init(|| {
        let name: Vec<u16> = "kernelbase.dll\0".encode_utf16().collect();
        // safe bc the names end in 0 and the types are what Windows has for them
        unsafe {
            let module = GetModuleHandleW(name.as_ptr());
            if module.is_null() {
                return None;
            }
            let find = |name: &std::ffi::CStr| Some(GetProcAddress(module, name.as_ptr())).filter(|at| !at.is_null());
            Some(Placeholders {
                alloc: std::mem::transmute::<*mut c_void, VirtualAlloc2>(find(c"VirtualAlloc2")?),
                map: std::mem::transmute::<*mut c_void, MapViewOfFile3>(find(c"MapViewOfFile3")?),
                unmap: std::mem::transmute::<*mut c_void, UnmapViewOfFile2>(find(c"UnmapViewOfFile2")?),
            })
        }
    })
}

pub struct Object {
    at: *mut u8,
    /// the memory to map again elsewhere, or null when it's plain
    mapping: Handle,
    plain: Option<Box<[u8]>>,
}

impl Object {
    pub fn new(len: usize) -> Object {
        Object::shared(len).unwrap_or_else(|| {
            let mut plain = vec![0u8; len].into_boxed_slice();
            Object { at: plain.as_mut_ptr(), mapping: null_mut(), plain: Some(plain) }
        })
    }

    fn shared(len: usize) -> Option<Object> {
        // safe bc it's a new mapping, given back when it won't show
        unsafe {
            let nowhere = usize::MAX as Handle;
            let mapping = CreateFileMappingW(nowhere, null(), PAGE_READWRITE, (len as u64 >> 32) as u32, len as u32, null());
            if mapping.is_null() {
                return None;
            }
            let at = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, len);
            if at.is_null() {
                CloseHandle(mapping);
                return None;
            }
            Some(Object { at: at as *mut u8, mapping, plain: None })
        }
    }

    pub fn at(&self) -> *mut u8 {
        self.at
    }
}

impl Drop for Object {
    fn drop(&mut self) {
        if self.plain.is_none() {
            // safe bc nothing else has them, a view of it still has its own hold on the memory
            unsafe {
                UnmapViewOfFile(self.at as *const c_void);
                CloseHandle(self.mapping);
            }
        }
    }
}

/// what a piece of the view has
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// nothing, it's a placeholder
    Free,
    /// a mapping's bytes from an offset on
    Shown { mapping: Handle, offset: u64 },
    /// memory of its own
    Own,
}

#[derive(Clone, Copy)]
struct Piece {
    len: usize,
    kind: Kind,
}

pub struct View {
    base: *mut u8,
    windows: Placeholders,
    /// all of it end to end by where they start, margins too
    /// Windows only maps, frees and protects whole ones, or parts of one
    pieces: BTreeMap<usize, Piece>,
    /// shut pages of what's shown
    shut: BTreeSet<usize>,
}

impl View {
    pub fn new() -> Option<View> {
        let windows = placeholders()?;
        const LEN: usize = MARGIN + SIZE + MARGIN;
        // safe bc it's new addrs
        let start = unsafe {
            (windows.alloc)(GetCurrentProcess(), null_mut(), LEN, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, null_mut(), 0)
        };
        if start.is_null() {
            return None;
        }
        let start = start as usize;
        let mut view = View {
            base: (start + MARGIN) as *mut u8,
            windows,
            pieces: BTreeMap::from([(start, Piece { len: LEN, kind: Kind::Free })]),
            shut: BTreeSet::new(),
        };
        let margins = [start, start + MARGIN + SIZE];
        margins.into_iter().all(|at| view.own(at, MARGIN, PAGE_READONLY)).then_some(view)
    }

    pub fn base(&self) -> *mut u8 {
        self.base
    }

    fn at(&self, address: u32) -> usize {
        self.base as usize + address as usize
    }

    /// makes a piece a placeholder again
    fn release(&mut self, at: usize, piece: Piece) {
        // safe bc it's a whole piece of the view's
        let done = unsafe {
            match piece.kind {
                Kind::Free => return,
                Kind::Shown { .. } => (self.windows.unmap)(GetCurrentProcess(), at as *mut c_void, MEM_PRESERVE_PLACEHOLDER),
                Kind::Own => VirtualFree(at as *mut c_void, piece.len, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER),
            }
        };
        assert!(done != 0, "Windows won't free {} bytes of the view", piece.len);
    }

    /// puts a mapping's bytes over a whole placeholder, w/ the pages in there that are shut shut
    fn map(&mut self, at: usize, len: usize, mapping: Handle, offset: u64) -> bool {
        // safe, same
        let done = unsafe {
            (self.windows.map)(mapping, GetCurrentProcess(), at as *mut c_void, offset, len, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, null_mut(), 0)
        };
        if done.is_null() {
            return false;
        }
        for &page in self.shut.range(at..at + len) {
            protect(page, PAGE, false);
        }
        self.pieces.insert(at, Piece { len, kind: Kind::Shown { mapping, offset } });
        true
    }

    /// has a piece start at at, cutting the one across it
    fn cut(&mut self, at: usize) {
        let Some((&from, &piece)) = self.pieces.range(..at).next_back() else { return };
        if from + piece.len <= at {
            return;
        }
        // what's mapped can't be cut, it goes and comes back in two
        self.release(from, piece);
        let len = at - from;
        // safe, a placeholder of the view's bigger than len
        let done = unsafe { VirtualFree(from as *mut c_void, len, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) };
        assert!(done != 0, "Windows won't split {} bytes of the view", piece.len);
        let rest = piece.len - len;
        self.pieces.insert(from, Piece { len, kind: Kind::Free });
        self.pieces.insert(at, Piece { len: rest, kind: Kind::Free });
        if let Kind::Shown { mapping, offset } = piece.kind {
            let back = self.map(from, len, mapping, offset) && self.map(at, rest, mapping, offset + len as u64);
            assert!(back, "Windows won't show {} bytes of the view again", piece.len);
        }
    }

    /// has len bytes at at be just one placeholder
    fn clear(&mut self, at: usize, len: usize) {
        self.cut(at);
        self.cut(at + len);
        let there: Vec<(usize, Piece)> = self.pieces.range(at..at + len).map(|(&at, &piece)| (at, piece)).collect();
        for &(at, piece) in &there {
            self.release(at, piece);
            self.pieces.remove(&at);
        }
        if there.len() > 1 {
            // safe bc they're all placeholders, end to end
            let done = unsafe { VirtualFree(at as *mut c_void, len, MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS) };
            assert!(done != 0, "Windows won't join {len} bytes of the view");
        }
        self.pieces.insert(at, Piece { len, kind: Kind::Free });
        let shut: Vec<usize> = self.shut.range(at..at + len).copied().collect();
        for page in shut {
            self.shut.remove(&page);
        }
    }

    /// memory of its own over len bytes at at
    fn own(&mut self, at: usize, len: usize, access: u32) -> bool {
        self.clear(at, len);
        const KIND: u32 = MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER;
        // safe bc it's a whole placeholder now
        let done = unsafe { (self.windows.alloc)(GetCurrentProcess(), at as *mut c_void, len, KIND, access, null_mut(), 0) };
        if done.is_null() {
            return false;
        }
        self.pieces.insert(at, Piece { len, kind: Kind::Own });
        true
    }

    pub fn show(&mut self, address: u32, object: &Object, offset: usize, len: usize) -> bool {
        if len == 0 {
            return true;
        }
        let at = self.at(address);
        self.clear(at, len);
        object.plain.is_none() && self.map(at, len, object.mapping, offset as u64)
    }

    pub fn hide(&mut self, address: u32, len: usize) {
        if len > 0 {
            self.clear(self.at(address), len);
        }
    }

    pub fn protect(&mut self, address: u32, len: usize, open: bool) {
        let at = self.at(address);
        for page in (at..at + len).step_by(PAGE) {
            if open {
                self.shut.remove(&page);
            } else {
                self.shut.insert(page);
            }
        }
        // each piece on its own, Windows won't do more at once
        let first = self.pieces.range(..=at).next_back().map_or(at, |(&from, _)| from);
        for (&from, piece) in self.pieces.range(first..at + len) {
            let (from, to) = (from.max(at), (from + piece.len).min(at + len));
            if piece.kind != Kind::Free && from < to {
                protect(from, to - from, open);
            }
        }
    }

    pub fn fill(&mut self, address: u32) {
        let filled = self.own(self.at(address), PAGE, PAGE_READWRITE);
        assert!(filled, "Windows has no page of zeros for the view");
    }
}

impl Drop for View {
    fn drop(&mut self) {
        for (&at, piece) in &self.pieces {
            // safe bc nothing runs on the view anymore
            unsafe {
                match piece.kind {
                    Kind::Shown { .. } => (self.windows.unmap)(GetCurrentProcess(), at as *mut c_void, 0),
                    _ => VirtualFree(at as *mut c_void, 0, MEM_RELEASE),
                };
            }
        }
    }
}

fn protect(at: usize, len: usize, open: bool) {
    let mut before = 0;
    // safe bc only a view's pages get here
    unsafe { VirtualProtect(at as *mut c_void, len, if open { PAGE_READWRITE } else { PAGE_NOACCESS }, &mut before) };
}

pub fn protect_page(at: usize, open: bool) {
    protect(at, PAGE, open);
}

/// Windows has gs for itself, code gets the view in a reg
pub fn point(_base: usize) -> bool {
    true
}

pub fn pointed(_address: u32) -> u8 {
    93
}

#[repr(C)]
struct Exception {
    record: *mut Record,
    context: *mut c_void,
}

#[repr(C)]
struct Record {
    code: u32,
    flags: u32,
    next: *mut Record,
    address: *mut c_void,
    count: u32,
    information: [usize; 15],
}

/// takes the exceptions a fault gives from now on, passing on the ones that aren't a view's
pub fn watch_faults() -> bool {
    static WATCHING: OnceLock<bool> = OnceLock::new();
    // safe bc the handler does what one may, and passes on what isn't its
    *WATCHING.get_or_init(|| unsafe { !AddVectoredExceptionHandler(1, on_exception).is_null() })
}

/// the flag that stops x86 after one instr, in the EFlags of a CONTEXT
#[cfg(target_arch = "x86_64")]
fn trap(context: *mut c_void, on: bool) {
    const TRAP: u32 = 0x100;
    const EFLAGS: usize = 0x44;
    // safe bc Windows hands handlers the context, and goes on from it
    let flags = unsafe { &mut *(context.byte_add(EFLAGS) as *mut u32) };
    if on { *flags |= TRAP } else { *flags &= !TRAP }
}

#[cfg(not(target_arch = "x86_64"))]
fn trap(_context: *mut c_void, _on: bool) {}

unsafe extern "system" fn on_exception(exception: *mut Exception) -> i32 {
    const ACCESS_VIOLATION: u32 = 0xC000_0005;
    const SINGLE_STEP: u32 = 0x8000_0004;
    const GO_ON: i32 = -1;
    const NOT_MINE: i32 = 0;
    // safe bc Windows hands handlers these
    unsafe {
        let Exception { record, context } = *exception;
        match (*record).code {
            ACCESS_VIOLATION if (*record).count >= 2 => match faulted((*record).information[1], cfg!(target_arch = "x86_64")) {
                Next::NotOurs => return NOT_MINE,
                Next::Retry => {}
                Next::Step => trap(context, true),
            },
            SINGLE_STEP if stepped() => trap(context, false),
            _ => return NOT_MINE,
        }
    }
    GO_ON
}

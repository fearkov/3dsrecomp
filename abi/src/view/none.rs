//! no views here, objects are plain memory

pub struct Object {
    at: Box<[u8]>,
}

impl Object {
    pub fn new(len: usize) -> Object {
        Object { at: vec![0; len].into_boxed_slice() }
    }

    pub fn at(&self) -> *mut u8 {
        self.at.as_ptr() as *mut u8
    }
}

/// there's never one
pub enum View {}

impl View {
    pub fn new() -> Option<View> {
        None
    }

    pub fn base(&self) -> *mut u8 {
        match *self {}
    }

    pub fn show(&mut self, _address: u32, _object: &Object, _offset: usize, _len: usize) -> bool {
        match *self {}
    }

    pub fn hide(&mut self, _address: u32, _len: usize) {
        match *self {}
    }

    pub fn protect(&mut self, _address: u32, _len: usize, _open: bool) {
        match *self {}
    }

    pub fn fill(&mut self, _address: u32) {
        match *self {}
    }
}

pub fn watch_faults() -> bool {
    false
}

pub fn protect_page(_at: usize, _open: bool) {}

pub fn point(_base: usize) -> bool {
    false
}

pub fn pointed(_address: u32) -> u8 {
    0
}

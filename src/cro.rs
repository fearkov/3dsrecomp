//! reads CRO modules and the CRS describing the main exe, straight from their files

use std::collections::BTreeSet;

use crate::discover::{Program, Source};
use crate::image;

pub struct Segment {
    pub offset: u32,
    pub size: u32,
    pub kind: u32,
}

pub struct Module {
    pub name: String,
    pub segments: Vec<Segment>,
    /// exported symbols by name, as segment tags
    pub exports: Vec<(String, u32)>,
    /// exported symbols by index, as segment tags
    pub indexed_exports: Vec<u32>,
    /// addrs the module writes into itself when loaded
    pub relocations: Vec<Relocation>,
    /// spots that get the addrs of what it imports, their segment field means nothing
    pub imports: Vec<Relocation>,
    /// what it takes from other modules w/o a name, the module and the segment tag there
    pub anonymous_imports: Vec<(String, u32)>,
    /// addrs it writes into the main exe when loaded, as segment tags of the crs
    pub static_relocations: Vec<Relocation>,
}

pub struct Relocation {
    /// where the addr goes, as a segment tag
    pub target: u32,
    pub kind: u8,
    /// segment the addr points into
    pub segment: u32,
    pub addend: u32,
}

impl Relocation {
    /// does the reloc store the addr itself instead of an offset or a branch
    fn is_absolute(&self) -> bool {
        matches!(self.kind, 2 | 38)
    }
}

fn field(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?))
}

fn cstring(bytes: &[u8], offset: usize) -> String {
    let tail = bytes.get(offset..).unwrap_or_default();
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

/// a table of fixed size entries, from the header fields holding its offset and count
fn table(bytes: &[u8], offset_field: usize, count_field: usize, entry_size: usize) -> Option<Vec<&[u8]>> {
    let offset = field(bytes, offset_field)? as usize;
    let count = field(bytes, count_field)? as usize;
    (0..count)
        .map(|i| bytes.get(offset + i * entry_size..offset + (i + 1) * entry_size))
        .collect()
}

pub fn parse(bytes: &[u8]) -> Option<Module> {
    if bytes.get(0x80..0x84)? != b"CRO0" {
        return None;
    }
    let word = |entry: &[u8], at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
    let segments = table(bytes, 0xC8, 0xCC, 12)?
        .into_iter()
        .map(|entry| Segment { offset: word(entry, 0), size: word(entry, 4), kind: word(entry, 8) })
        .collect();
    let exports = table(bytes, 0xD0, 0xD4, 8)?
        .into_iter()
        .map(|entry| (cstring(bytes, word(entry, 0) as usize), word(entry, 4)))
        .collect();
    let indexed_exports = table(bytes, 0xD8, 0xDC, 4)?.into_iter().map(|entry| word(entry, 0)).collect();
    let relocation = |entry: &[u8]| Relocation {
        target: word(entry, 0),
        kind: entry[4],
        segment: entry[5] as u32,
        addend: word(entry, 8),
    };
    let relocations = table(bytes, 0x128, 0x12C, 12)?.into_iter().map(relocation).collect();
    let imports = table(bytes, 0xF8, 0xFC, 12)?.into_iter().map(relocation).collect();
    let static_relocations = table(bytes, 0x130, 0x134, 12).unwrap_or_default().into_iter().map(relocation).collect();
    // each module imported from names its anonymous symbols, a table of segment tag plus first spot it goes
    let mut anonymous_imports = Vec::new();
    for entry in table(bytes, 0xF0, 0xF4, 20)? {
        let module = cstring(bytes, word(entry, 0) as usize);
        let (offset, count) = (word(entry, 12) as usize, word(entry, 16) as usize);
        for i in 0..count {
            anonymous_imports.push((module.clone(), field(bytes, offset + i * 8)?));
        }
    }
    Some(Module {
        name: cstring(bytes, field(bytes, 0xC0)? as usize),
        segments,
        exports,
        indexed_exports,
        relocations,
        imports,
        anonymous_imports,
        static_relocations,
    })
}

/// segment types holding code and holding zeros
const CODE: u32 = 0;
#[cfg(feature = "verify")]
const BSS: u32 = 3;

impl Module {
    /// addrs of the exported symbols that live in code
    pub fn code_exports(&self) -> Vec<u32> {
        let named = self.exports.iter().map(|(_, tag)| *tag);
        named
            .chain(self.indexed_exports.iter().copied())
            .filter(|tag| self.segments.get((tag & 0xF) as usize).is_some_and(|s| s.kind == CODE))
            .filter_map(|tag| self.resolve(tag))
            .collect()
    }

    /// addr a segment tag points at when it's in code
    pub fn code_address(&self, tag: u32) -> Option<u32> {
        self.is_code(tag & 0xF).then(|| self.resolve(tag)).flatten()
    }

    /// addr a segment tag points at, given where each segment lives
    pub fn resolve(&self, tag: u32) -> Option<u32> {
        let segment = self.segments.get((tag & 0xF) as usize)?;
        let offset = tag >> 4;
        (offset < segment.size).then(|| segment.offset + offset)
    }

    /// words of this module that loading it writes into, plus those the others write when they load (they do that to the exe's)
    pub fn patched<'a>(&'a self, others: impl IntoIterator<Item = &'a Module>) -> BTreeSet<u32> {
        let theirs = others.into_iter().flat_map(|other| &other.static_relocations);
        self.relocations.iter().chain(&self.imports).chain(theirs).filter_map(|r| self.resolve(r.target)).collect()
    }

    /// the module as it looks loaded at base, bss after the file and relocs applied, for running it w/o a loader
    /// everything it imports points at stub
    #[cfg(feature = "verify")]
    pub fn image(&self, bytes: &[u8], base: u32, stub: u32) -> Vec<u8> {
        let bss = (bytes.len() as u32).next_multiple_of(0x1000);
        let bss_size: u32 = self.segments.iter().filter(|s| s.kind == BSS).map(|s| s.size).sum();
        let mut image = bytes.to_vec();
        image.resize((bss + bss_size) as usize, 0);
        let offset = |segment: &Segment| if segment.kind == BSS { bss } else { segment.offset };
        for relocation in self.relocations.iter().filter(|r| r.is_absolute()) {
            let Some(target) = self.segments.get((relocation.target & 0xF) as usize) else { continue };
            let Some(symbol) = self.segments.get(relocation.segment as usize) else { continue };
            let at = (offset(target) + (relocation.target >> 4)) as usize;
            let value = base + offset(symbol) + relocation.addend;
            if let Some(slot) = image.get_mut(at..at + 4) {
                slot.copy_from_slice(&value.to_le_bytes());
            }
        }
        for import in self.imports.iter().filter(|r| r.is_absolute()) {
            let Some(target) = self.segments.get((import.target & 0xF) as usize) else { continue };
            let at = (offset(target) + (import.target >> 4)) as usize;
            if let Some(slot) = image.get_mut(at..at + 4) {
                slot.copy_from_slice(&stub.wrapping_add(import.addend).to_le_bytes());
            }
        }
        image
    }

    fn is_code(&self, segment: u32) -> bool {
        self.segments.get(segment as usize).is_some_and(|s| s.kind == CODE)
    }

    /// the module's code as discovery sees it, at its file offsets w/ the code addrs its relocs store filled in
    /// bytes is the whole file (stored addrs still zero), imported are the code addrs other modules take from it
    pub fn program(&self, bytes: &[u8], imported: &[u32]) -> Option<Program> {
        let segment = self.segments.iter().find(|s| s.kind == CODE && s.size > 0)?;
        let range = segment.offset as usize..(segment.offset + segment.size) as usize;
        let mut text = image::Segment { base: segment.offset, bytes: bytes.get(range)?.to_vec() };

        let mut seeds: Vec<_> = self.code_exports().into_iter().map(|address| (address, Source::Export)).collect();
        seeds.extend(imported.iter().map(|&address| (address, Source::Import)));
        // every code word a reloc or import fills in is data, whatever it points at
        let (start, end) = (text.base, text.end());
        let slot = |relocation: &Relocation| {
            self.resolve(relocation.target).filter(|&t| relocation.is_absolute() && t >= start && t + 4 <= end)
        };
        let mut slots: BTreeSet<u32> = self.relocations.iter().chain(&self.imports).filter_map(slot).collect();
        for relocation in self.relocations.iter().filter(|r| self.is_code(r.segment)) {
            let address = self.segments[relocation.segment as usize].offset + relocation.addend;
            seeds.push((address, Source::Relocation));
            if let Some(target) = slot(relocation) {
                text.write32(target, address);
                slots.insert(target);
            }
        }
        Some(Program { text, seeds, slots: Some(slots), patched: self.patched([]) })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::discover;

    /// a module called name, code is the words at 0x200, exporting where that starts
    pub(crate) fn named(name: &str, code: &[u32]) -> Vec<u8> {
        let mut bytes = vec![0; 0x200 + code.len() * 4];
        let mut put = |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(0x80, u32::from_le_bytes(*b"CRO0"));
        put(0xC0, 0x180);
        // one segment (the code) and one export by index, its start
        put(0xC8, 0x138);
        put(0xCC, 1);
        put(0x138, 0x200);
        put(0x13C, code.len() as u32 * 4);
        put(0xD8, 0x150);
        put(0xDC, 1);
        for (i, &word) in code.iter().enumerate() {
            put(0x200 + i * 4, word);
        }
        bytes[0x180..0x180 + name.len()].copy_from_slice(name.as_bytes());
        bytes
    }

    /// a module w/ a header, code at 0x200 and data at 0x300, holding the code words and one reloc per pointer
    /// each as (segment tag of the slot, offset in code)
    fn module(code: &[u32], pointers: &[(u32, u32)]) -> Vec<u8> {
        let mut bytes = vec![0; 0x400];
        let mut put = |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        put(0x80, u32::from_le_bytes(*b"CRO0"));
        put(0xC8, 0x138);
        put(0xCC, 2);
        put(0x138, 0x200);
        put(0x13C, code.len() as u32 * 4);
        put(0x140, 0);
        put(0x144, 0x300);
        put(0x148, 0x100);
        put(0x14C, 2);
        put(0x128, 0x150);
        put(0x12C, pointers.len() as u32);
        for (i, &(slot, offset)) in pointers.iter().enumerate() {
            let entry = 0x150 + i * 12;
            put(entry, slot);
            put(entry + 4, 2);
            put(entry + 8, offset);
        }
        for (i, &word) in code.iter().enumerate() {
            put(0x200 + i * 4, word);
        }
        bytes
    }

    /// a module names what it takes from another w/o a name as that module's segment tags, leading into its code
    #[test]
    fn anonymous_imports_lead_into_the_other_module() {
        let mut bytes = module(&[0xE12F_FF1E; 8], &[]);
        let mut put = |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        // one module imported from, w/ one anonymous symbol, segment 0 at offset 0x10
        put(0xF0, 0x380);
        put(0xF4, 1);
        put(0x380, 0x3A0);
        put(0x38C, 0x3B0);
        put(0x390, 1);
        put(0x3B0, 0x10 << 4);
        bytes[0x3A0..0x3A9].copy_from_slice(b"|static|\0");
        let module = parse(&bytes).unwrap();
        assert_eq!(module.anonymous_imports, vec![("|static|".to_owned(), 0x100)]);
        assert_eq!(module.code_address(0x100), Some(0x210));
        assert_eq!(module.code_address(0x101), None, "segment 1 holds data");
    }

    #[test]
    fn relocations_fill_in_code_pointers() {
        let bytes = module(
            &[
                0xE59F_0000, // ldr r0, [pc] (literal at 0x208)
                0xE12F_FF1E, // bx lr
                0,           // the literal, relocated to 0x210
                0xE12F_FF1E, // bx lr, only reached through the data
                0xE12F_FF1E, // bx lr, only reached through the literal
            ],
            // the literal (segment 0, offset 8) and a data word (segment 1)
            &[(8 << 4, 0x10), (1, 0xC)],
        );
        let program = parse(&bytes).unwrap().program(&bytes, &[]).unwrap();
        assert_eq!(program.text.read32(0x208), Some(0x210));
        assert_eq!(program.slots, Some(BTreeSet::from([0x208])));
        let analysis = discover::analyze(&program);
        assert!(analysis.functions.contains_key(&0x20C));
        assert!(analysis.functions.contains_key(&0x210));
    }
}

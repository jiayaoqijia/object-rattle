// SPDX-License-Identifier: GPL-3.0-only
//! Tested adapter for the verified object record decoders. No loader or execution.
use obj_bytes::{nul, read, window};
pub use obj_kind as kind;

#[derive(Debug, PartialEq, Eq)]
pub struct Section<'a> {
    pub name: &'a [u8],
    pub address: u64,
    pub size: u64,
    pub file_range: Option<(u64, u64)>,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub index: usize,
    pub address: u64,
    pub size: u64,
    pub undefined: bool,
    pub global: bool,
}

/// The raw format tag remains available as File::format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind { Unknown, Relocatable, Executable, Dynamic, Core }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolSection {
    Unknown, None, Undefined, Absolute, Common, Section(usize),
}

#[derive(Debug, Clone, Copy)]
pub struct SymbolInfo {
    pub index: usize,
    pub section: SymbolSection,
    pub raw_section: u16,
    pub raw_value: u64,
    pub weak: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionInfo<'a> {
    pub index: usize,
    pub segment_name: Option<&'a [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationTarget { Absolute, Symbol(usize), Section(usize) }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    pub target: RelocationTarget,
    pub raw_type: u32,
    pub addend: i64,
    pub implicit_addend: bool,
    pub subtractor: Option<usize>,
    /// PC-relative flag and encoded width exponent, only for Mach-O.
    pub macho: Option<(bool, u8)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocationError { NoSection, InvalidTable, Unsupported, TooMany }

fn classify(tag: u8, index: u16) -> SymbolSection {
    match tag {
        obj_identity::NONE => SymbolSection::None,
        obj_identity::UNDEFINED => SymbolSection::Undefined,
        obj_identity::ABSOLUTE => SymbolSection::Absolute,
        obj_identity::COMMON => SymbolSection::Common,
        obj_identity::INDEXED => SymbolSection::Section(index as usize),
        _ => SymbolSection::Unknown,
    }
}

// The public summary fields remain writable for existing clients. Table
// decoding always uses the immutable layout captured at parse time.
#[derive(Debug)]
struct Layout {
    format: u8,
    machine: u32,
    big_endian: bool,
}

#[derive(Debug)]
pub struct File<'a> {
    pub format: u8,
    pub big_endian: bool,
    pub machine: u32,
    layout: Layout,
    kind: ObjectKind,
    headers: Vec<&'a [u8]>,
    data: &'a [u8],
    elf_sources: Vec<Vec<usize>>,
    symbol_info: Vec<SymbolInfo>,
    sections: Vec<Section<'a>>,
    symbols: Vec<Symbol<'a>>,
}

const MAX_ROWS: usize = 65535;
const MAX_NAME: usize = 4096;

fn fixed(field: &[u8]) -> &[u8] {
    &field[..nul(field)]
}

fn string(table: &[u8], index: usize) -> Option<&[u8]> {
    let tail = table.get(index..)?;
    let bytes = &tail[..tail.len().min(MAX_NAME + 1)];
    let n = nul(bytes);
    if n == bytes.len() { return None; }
    Some(&bytes[..n])
}

impl<'a> File<'a> {
    /// Parse section contents eagerly. Borrow names and data from the input.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() > u32::MAX as usize { return None; }
        let format = kind::parse(data);
        let mut file = Self {
            format, data, machine: 0, big_endian: false, kind: ObjectKind::Unknown,
            layout: Layout { format, machine: 0, big_endian: false },
            sections: Vec::new(), symbols: Vec::new(), headers: Vec::new(),
            elf_sources: Vec::new(), symbol_info: Vec::new(),
        };
        match format {
            kind::ELF32 | kind::ELF64 => file.elf(data, format == kind::ELF64)?,
            kind::MACH32 | kind::MACH64 => file.macho(data, format == kind::MACH64)?,
            kind::COFF | kind::PE32 | kind::PE64 => file.coff(data, format != kind::COFF)?,
            _ => return None,
        }
        file.layout.machine = file.machine;
        file.layout.big_endian = file.big_endian;
        Some(file)
    }

    pub fn kind(&self) -> ObjectKind { self.kind }

    /// Index zero is reserved. The first ordinary section has index one.
    pub fn section_by_index(&self, index: usize) -> Option<&Section<'a>> {
        self.sections.get(index.checked_sub(1)?)
    }

    pub fn section_info(&self, index: usize) -> Option<SectionInfo<'a>> {
        let header = self.headers.get(index.checked_sub(1)?)?;
        let segment_name = match self.layout.format {
            kind::MACH32 | kind::MACH64 => Some(fixed(header.get(16..32)?)),
            _ => None,
        };
        Some(SectionInfo { index, segment_name })
    }

    pub fn section_in_segment(&self, segment: &[u8], name: &[u8]) -> Option<&Section<'a>> {
        self.sections.iter().enumerate().find_map(|(i, section)| {
            (section.name == name && self.section_info(i + 1)?.segment_name == Some(segment))
                .then_some(section)
        })
    }

    /// Input is the native symbol index, including gaps for skipped records.
    pub fn symbol_by_index(&self, index: usize) -> Option<&Symbol<'a>> {
        let i = self.symbols.binary_search_by_key(&index, |sym| sym.index).ok()?;
        self.symbols.get(i)
    }

    pub fn symbol_info(&self, index: usize) -> Option<&SymbolInfo> {
        let i = self.symbol_info.binary_search_by_key(&index, |sym| sym.index).ok()?;
        self.symbol_info.get(i)
    }

    pub fn sections(&self) -> &[Section<'a>] { &self.sections }

    /// Ordinary symbols in file order. Does not include dynamic symbol tables.
    pub fn symbols(&self) -> &[Symbol<'a>] { &self.symbols }

    /// Exact byte comparison. No prefix normalization.
    pub fn section_by_name(&self, name: &[u8]) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.name == name)
    }

    fn push(&mut self, header: &'a [u8], name: &'a [u8], row: obj_section::Row, base: u64) -> Option<()> {
        let (_, relative, size, offset, len, present) = row;
        let address = base.checked_add(relative)?;
        let file_range = present.then_some((offset as u64, len as u64));
        let data = if present { window(self.data, offset, len)? } else { &[] };
        self.headers.push(header);
        self.sections.push(Section { name, address, size, file_range, data });
        Some(())
    }

    fn elf(&mut self, xs: &'a [u8], wide: bool) -> Option<()> {
        let big = match *xs.get(5)? { 1 => false, 2 => true, _ => return None };
        if xs.get(6) != Some(&1) { return None; }
        self.big_endian = big;
        let (typ, machine, start, stride, count, index) = obj_header::elf(xs, big, wide)?;
        self.machine = machine as u32;
        self.kind = match typ {
            1 => ObjectKind::Relocatable,
            2 => ObjectKind::Executable,
            3 => ObjectKind::Dynamic,
            4 => ObjectKind::Core,
            _ => ObjectKind::Unknown,
        };
        if !obj_header::programs(xs, big, wide) { return None; }
        if start == 0 { return (count == 0 && index == 0).then_some(()); }
        if index >= count || stride != if wide { 64 } else { 40 } { return None; }
        let table = window(xs, start, count * stride)?;
        let strings = if index == 0 {
            &[][..]
        } else {
            let header = window(table, index * stride, stride)?;
            if read(header, 4, 4, big)? != 3 { return None; }
            let row = obj_section::elf(header, big, wide)?;
            window(xs, row.3, row.4)?
        };
        for header in table.chunks_exact(stride).skip(1) {
            let row = obj_section::elf(header, big, wide)?;
            let name = if index == 0 && row.0 == 0 { &[][..] } else { string(strings, row.0 as usize)? };
            self.push(header, name, row, 0)?;
        }
        let mut symtab = None;
        for (id, header) in table.chunks_exact(stride).enumerate().skip(1) {
            if read(header, 4, 4, big)? != 2 { continue; }
            symtab = Some(id);
            let link = read(header, if wide { 40 } else { 24 }, 4, big)? as usize;
            let entry = if wide { 24 } else { 16 };
            if link == 0 || link >= count ||
                read(header, if wide { 56 } else { 36 }, if wide { 8 } else { 4 }, big)? != entry as u64 {
                return None;
            }
            if read(table, link * stride + 4, 4, big)? != 3 { return None; }
            let strings = self.sections.get(link - 1)?.data;
            let row = obj_section::elf(header, big, wide)?;
            let list = window(xs, row.3, row.4)?;
            if list.len() % entry != 0 || list.len() / entry > MAX_ROWS { return None; }
            for (index, bytes) in list.chunks_exact(entry).enumerate().skip(1) {
                let (name, address, size, section, undefined, global) = obj_symbol::elf(bytes, big, wide)?;
                if section == 0xffff { return None; }
                let info = bytes[if wide { 4 } else { 12 }];
                let raw_value = if wide { read(bytes, 8, 8, big)? } else { read(bytes, 4, 4, big)? };
                self.symbol_info.push(SymbolInfo {
                    index, raw_section: section, raw_value, weak: info >> 4 == 2,
                    section: classify(obj_identity::elf(section, info), section),
                });
                let name = string(strings, name as usize)?;
                self.symbols.push(Symbol { name, index, address, size, undefined, global });
            }
            break;
        }
        // Associate only ordinary symbol-table relocations. Never combine
        // a dynamic table's symbol indices with a static symbol table.
        self.elf_sources = vec![Vec::new(); count];
        for (i, header) in self.headers.iter().enumerate() {
            if !matches!(read(header, 4, 4, big)?, 4 | 9 | 0x40000014) { continue; }
            let link = read(header, if wide { 40 } else { 24 }, 4, big)? as usize;
            if Some(link) != symtab { continue; }
            let target = read(header, if wide { 44 } else { 28 }, 4, big)? as usize;
            if target == 0 { continue; }
            if target >= count || matches!(read(self.headers.get(target - 1)?, 4, 4, big)?, 4 | 9 | 0x40000014) {
                return None;
            }
            self.elf_sources.get_mut(target)?.push(i);
        }
        Some(())
    }

    fn macho(&mut self, xs: &'a [u8], wide: bool) -> Option<()> {
        let big = *xs.first()? == 0xfe;
        self.big_endian = big;
        let (typ, cpu, count, len) = obj_header::macho(xs, big, wide)?;
        self.machine = cpu;
        self.kind = match typ {
            1 => ObjectKind::Relocatable,
            2 => ObjectKind::Executable,
            4 => ObjectKind::Core,
            6 => ObjectKind::Dynamic,
            _ => ObjectKind::Unknown,
        };
        if count > MAX_ROWS { return None; }
        let mut commands = window(xs, if wide { 32 } else { 28 }, len)?;
        let (segment, base, stride) = if wide { (25, 72, 80) } else { (1, 56, 68) };
        let mut seen_symtab = false;
        for _ in 0..count {
            let tag = read(commands, 0, 4, big)?;
            let size = read(commands, 4, 4, big)? as usize;
            if size < 8 { return None; }
            let command = window(commands, 0, size)?;
            commands = commands.get(size..)?;
            if tag == 2 {
                if seen_symtab { return None; }
                seen_symtab = true;
                let start = read(command, 8, 4, big)? as usize;
                let n = read(command, 12, 4, big)? as usize;
                let str_start = read(command, 16, 4, big)? as usize;
                let str_len = read(command, 20, 4, big)? as usize;
                if n > MAX_ROWS { return None; }
                let strings = window(xs, str_start, str_len)?;
                let stride = if wide { 16 } else { 12 };
                let list = window(xs, start, n * stride)?;
                for (index, bytes) in list.chunks_exact(stride).enumerate() {
                    if let Some((name, address, size, section, undefined, global)) = obj_symbol::macho(bytes, big, wide) {
                        let raw_value = read(bytes, 8, if wide { 8 } else { 4 }, big)?;
                        let weak = read(bytes, 6, 2, big)? & 0xc0 != 0;
                        self.symbol_info.push(SymbolInfo {
                            index, raw_section: section, raw_value, weak,
                            section: classify(obj_identity::macho(bytes[5], bytes[4], raw_value), section),
                        });
                        let name = string(strings, name as usize)?;
                        self.symbols.push(Symbol { name, index, address, size, undefined, global });
                    }
                }
            }
            if tag != segment { continue; }
            let n = read(command, base - 8, 4, big)? as usize;
            if n > MAX_ROWS - self.sections.len() { return None; }
            let table = window(command, base, n * stride)?;
            for header in table.chunks_exact(stride) {
                let row = obj_section::macho(header, big, wide)?;
                self.push(header, fixed(&header[..16]), row, 0)?;
            }
        }
        commands.is_empty().then_some(())
    }

    fn coff(&mut self, xs: &'a [u8], image: bool) -> Option<()> {
        let pos = if image { kind::nt(xs)? + 4 } else { 0 };
        let (cpu, count, symbols, nsyms, opt) = obj_header::coff(xs.get(pos..)?)?;
        self.machine = cpu as u32;
        let flags = read(xs, pos + 18, 2, false)?;
        self.kind = if !image { ObjectKind::Relocatable }
            else if flags & 0x2000 != 0 { ObjectKind::Dynamic }
            else if flags & 0x1000 != 0 { ObjectKind::Unknown }
            else { ObjectKind::Executable };
        let optional = window(xs, pos + 20, opt)?;
        if image && !obj_header::directories(optional, self.format == kind::PE64) { return None; }
        let base = match self.format {
            kind::PE32 if opt >= 96 => read(optional, 28, 4, false)?,
            kind::PE64 if opt >= 112 => read(optional, 24, 8, false)?,
            kind::COFF => 0,
            _ => return None,
        };
        let table = window(xs, pos + 20 + opt, count * 40)?;
        for header in table.chunks_exact(40) {
            let short = fixed(&header[..8]);
            let name = if let Some(digits) = short.strip_prefix(b"/") {
                if symbols == 0 || digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) { return None; }
                let index = std::str::from_utf8(digits).ok()?.parse::<usize>().ok()?;
                if index < 4 { return None; }
                let start = symbols + 18 * nsyms;
                let len = read(xs, start, 4, false)? as usize;
                string(window(xs, start, len)?, index)?
            } else { short };
            self.push(header, name, obj_section::coff(header, image)?, base)?;
        }
        if nsyms == 0 { return Some(()); }
        if symbols == 0 || nsyms > MAX_ROWS { return None; }
        let list = window(xs, symbols, nsyms * 18)?;
        let start = symbols + nsyms * 18;
        let strings = window(xs, start, read(xs, start, 4, false)? as usize)?;
        let mut index = 0;
        while index < nsyms {
            let bytes = window(list, index * 18, 18)?;
            let (value, section, ty, class, naux) = obj_symbol::coff(bytes)?;
            let aux = window(list, (index + 1) * 18, naux as usize * 18)?;
            let name = if class == 103 && naux != 0 {
                fixed(aux)
            } else if bytes[0] == 0 {
                if bytes[..4] != [0;4] { return None; }
                let i = read(bytes, 4, 4, false)? as usize;
                if i < 4 { return None; }
                string(strings, i)?
            } else { fixed(&bytes[..8]) };
            let address = if obj_symbol::ordinary(section) && matches!(class, 2 | 3 | 6 | 105) {
                self.sections.get(section as usize - 1)?.address.checked_add(value as u64)?
            } else { 0 };
            let size = if class == 2 && section == 0 {
                value as u64
            } else if class == 3 && naux > 0 && ty == 0 {
                read(aux, 0, 4, false)?
            } else if class == 2 && naux > 0 && (ty >> 4) & 3 == 2 {
                read(aux, 4, 4, false)?
            } else { 0 };
            let undefined = class == 2 && section == 0 && value == 0;
            let global = matches!(class, 2 | 105);
            self.symbol_info.push(SymbolInfo {
                index, raw_section: section, raw_value: value as u64, weak: class == 105,
                section: classify(obj_identity::coff(section, class, value), section),
            });
            self.symbols.push(Symbol { name, index, address, size, undefined, global });
            index += 1 + naux as usize;
        }
        Some(())
    }
}

impl File<'_> {
    /// Read raw relocation metadata without applying any relocation. The input
    /// is the native one-based section index. Target numbers retain all gaps.
    pub fn relocations(&self, index: usize) -> Result<Vec<Relocation>, RelocationError> {
        let header = index.checked_sub(1).and_then(|i| self.headers.get(i))
            .ok_or(RelocationError::NoSection)?;
        match self.layout.format {
            kind::ELF32 | kind::ELF64 => self.elf_relocations(index),
            kind::COFF => self.coff_relocations(header),
            kind::MACH32 | kind::MACH64 => self.mach_relocations(header),
            _ => Err(RelocationError::Unsupported),
        }
    }

    fn elf_relocations(&self, index: usize) -> Result<Vec<Relocation>, RelocationError> {
        use RelocationError::*;
        let big = self.layout.big_endian;
        let wide = self.layout.format == kind::ELF64;
        let mut out = Vec::new();
        for &i in self.elf_sources.get(index).ok_or(InvalidTable)? {
            let header = self.headers.get(i).ok_or(InvalidTable)?;
            let explicit = match read(header, 4, 4, big) {
                Some(4) => true,
                Some(9) => false,
                _ => return Err(Unsupported), // compressed relocation records
            };
            if self.layout.machine == 8 && wide && !big { return Err(Unsupported); }
            let stride = match (wide, explicit) {
                (false, false) => 8, (false, true) => 12,
                (true, false) => 16, (true, true) => 24,
            };
            let bytes = self.sections.get(i).ok_or(InvalidTable)?.data;
            if bytes.len() % stride != 0 ||
                read(header, if wide { 56 } else { 36 }, if wide { 8 } else { 4 }, big) != Some(stride as u64) {
                return Err(InvalidTable);
            }
            if bytes.len() / stride > MAX_ROWS - out.len() { return Err(TooMany); }
            for record in bytes.chunks_exact(stride) {
                let (offset, symbol, raw_type, bits) = obj_reloc::elf(record, big, wide, explicit).ok_or(InvalidTable)?;
                let target = if symbol == 0 { RelocationTarget::Absolute }
                    else { RelocationTarget::Symbol(symbol as usize) };
                let addend = if wide { bits as i64 } else { bits as i32 as i64 };
                let implicit_addend = !explicit || (self.layout.machine == 94 && raw_type == 1);
                out.push(Relocation { offset, target, raw_type, addend, implicit_addend,
                                      subtractor: None, macho: None });
            }
        }
        Ok(out)
    }

    fn coff_relocations(&self, header: &[u8]) -> Result<Vec<Relocation>, RelocationError> {
        use RelocationError::*;
        let offset = read(header, 24, 4, false).ok_or(InvalidTable)? as usize;
        let n = read(header, 32, 2, false).ok_or(InvalidTable)? as usize;
        if n == 0 { return Ok(Vec::new()); }
        if n == 65535 && read(header, 36, 4, false).ok_or(InvalidTable)? & 0x01000000 != 0 {
            return Err(Unsupported);
        }
        let table = window(self.data, offset, n * 10).ok_or(InvalidTable)?;
        let mut out = Vec::new();
        for record in table.chunks_exact(10) {
            let (pos, symbol, typ) = obj_reloc::coff(record).ok_or(InvalidTable)?;
            let addend = match (self.layout.machine, typ) {
                (0x8664, 4..=9) => -(typ as i64),
                (0x14c, 20) | (0x1c4, 10) | (0xaa64 | 0xa641, 17) => -4,
                _ => 0,
            };
            out.push(Relocation { offset: pos as u64, target: RelocationTarget::Symbol(symbol as usize),
                raw_type: typ as u32, addend, implicit_addend: true, subtractor: None, macho: None });
        }
        Ok(out)
    }

    fn mach_relocations(&self, header: &[u8]) -> Result<Vec<Relocation>, RelocationError> {
        use RelocationError::*;
        let big = self.layout.big_endian;
        let pos = if self.layout.format == kind::MACH64 { 56 } else { 48 };
        let offset = read(header, pos, 4, big).ok_or(InvalidTable)? as usize;
        let n = read(header, pos + 4, 4, big).ok_or(InvalidTable)? as usize;
        if n == 0 { return Ok(Vec::new()); }
        if n > MAX_ROWS { return Err(TooMany); }
        let table = window(self.data, offset, n * 8).ok_or(InvalidTable)?;
        let mut out = Vec::new();
        let arm64 = matches!(self.layout.machine, 0x100000c | 0x200000c);
        let x64 = self.layout.machine == 0x1000007;
        let mut paired = None;
        let mut subtractor = None;
        let mut pair_site = None;
        for record in table.chunks_exact(8) {
            let (pos, id, typ, external, pc, length) = obj_reloc::macho(record, big).ok_or(InvalidTable)?;
            if !x64 && pos >= 0x80000000 { return Err(Unsupported); } // scattered
            if let Some((expected_pos, expected_len)) = pair_site.take() {
                if pos != expected_pos || length != expected_len { return Err(InvalidTable); }
                if subtractor.is_some() && (typ != 0 || pc) { return Err(InvalidTable); }
                if paired.is_some() && !matches!(typ, 2 | 3 | 4) { return Err(InvalidTable); }
            }
            if arm64 && typ == 10 {
                pair_site = Some((pos, length));
                paired = Some(((id << 8) as i32 >> 8) as i64);
                continue;
            }
            if (arm64 && typ == 1) || (x64 && typ == 5) {
                pair_site = Some((pos, length));
                subtractor = Some(id as usize);
                continue;
            }
            let target = if external { RelocationTarget::Symbol(id as usize) }
                else if id == 0 { RelocationTarget::Absolute }
                else { RelocationTarget::Section(id as usize) };
            let mut addend = paired.take().unwrap_or(0);
            let implicit_addend = addend == 0;
            if pc && (self.layout.machine == 7 || x64) {
                addend -= 1 << length;
                if x64 { addend -= match typ { 6 => 1, 7 => 2, 8 => 4, _ => 0 }; }
            }
            out.push(Relocation { offset: pos as u64, target, raw_type: typ as u32,
                addend, implicit_addend, subtractor: subtractor.take(), macho: Some((pc, length)) });
        }
        if paired.is_some() || subtractor.is_some() { return Err(InvalidTable); }
        Ok(out)
    }
}

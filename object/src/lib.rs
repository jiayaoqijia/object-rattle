// SPDX-License-Identifier: GPL-3.0-only
//! Tested adapter for the verified object record decoders. No loader or execution.
use obj_bytes::{nul, read, window};
pub use obj_kind as kind;

#[derive(Debug)]
pub struct Section<'a> {
    pub name: &'a [u8],
    pub address: u64,
    pub size: u64,
    pub file_range: Option<(u64, u64)>,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct Symbol<'a> {
    pub name: &'a [u8],
    pub index: usize,
    pub address: u64,
    pub size: u64,
    pub undefined: bool,
    pub global: bool,
}

#[derive(Debug)]
pub struct File<'a> {
    pub format: u8,
    pub big_endian: bool,
    pub machine: u32,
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
        let mut file = Self { format, machine: 0, big_endian: false, sections: Vec::new(), symbols: Vec::new() };
        match format {
            kind::ELF32 | kind::ELF64 => file.elf(data, format == kind::ELF64)?,
            kind::MACH32 | kind::MACH64 => file.macho(data, format == kind::MACH64)?,
            kind::COFF | kind::PE32 | kind::PE64 => file.coff(data, format != kind::COFF)?,
            _ => return None,
        }
        Some(file)
    }

    pub fn sections(&self) -> &[Section<'a>] { &self.sections }

    /// Ordinary symbols in file order. Does not include dynamic symbol tables.
    pub fn symbols(&self) -> &[Symbol<'a>] { &self.symbols }

    /// Exact byte comparison. No prefix normalization.
    pub fn section_by_name(&self, name: &[u8]) -> Option<&Section<'a>> {
        self.sections.iter().find(|s| s.name == name)
    }

    fn push(&mut self, xs: &'a [u8], name: &'a [u8], row: obj_section::Row, base: u64) -> Option<()> {
        let (_, relative, size, offset, len, present) = row;
        let address = base.checked_add(relative)?;
        let file_range = present.then_some((offset as u64, len as u64));
        let data = if present { window(xs, offset, len)? } else { &[] };
        self.sections.push(Section { name, address, size, file_range, data });
        Some(())
    }

    fn elf(&mut self, xs: &'a [u8], wide: bool) -> Option<()> {
        let big = match *xs.get(5)? { 1 => false, 2 => true, _ => return None };
        if xs.get(6) != Some(&1) { return None; }
        self.big_endian = big;
        let (_, machine, start, stride, count, index) = obj_header::elf(xs, big, wide)?;
        self.machine = machine as u32;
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
            self.push(xs, name, row, 0)?;
        }
        for header in table.chunks_exact(stride).skip(1) {
            if read(header, 4, 4, big)? != 2 { continue; }
            let link = read(header, if wide { 40 } else { 24 }, 4, big)? as usize;
            let entry = if wide { 24 } else { 16 };
            if link == 0 || link >= count ||
                read(header, if wide { 56 } else { 36 }, if wide { 8 } else { 4 }, big)? != entry as u64 {
                return None;
            }
            if read(table, link * stride + 4, 4, big)? != 3 { return None; }
            let strings = self.sections[link - 1].data;
            let row = obj_section::elf(header, big, wide)?;
            let list = window(xs, row.3, row.4)?;
            if list.len() % entry != 0 || list.len() / entry > MAX_ROWS { return None; }
            for (index, bytes) in list.chunks_exact(entry).enumerate().skip(1) {
                let (name, address, size, section, undefined, global) = obj_symbol::elf(bytes, big, wide)?;
                if section == 0xffff { return None; }
                let name = string(strings, name as usize)?;
                self.symbols.push(Symbol { name, index, address, size, undefined, global });
            }
            break;
        }
        Some(())
    }

    fn macho(&mut self, xs: &'a [u8], wide: bool) -> Option<()> {
        let big = *xs.first()? == 0xfe;
        self.big_endian = big;
        let (_, cpu, count, len) = obj_header::macho(xs, big, wide)?;
        self.machine = cpu;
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
                    if let Some((name, address, size, _, undefined, global)) = obj_symbol::macho(bytes, big, wide) {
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
                self.push(xs, fixed(&header[..16]), row, 0)?;
            }
        }
        commands.is_empty().then_some(())
    }

    fn coff(&mut self, xs: &'a [u8], image: bool) -> Option<()> {
        let pos = if image { kind::nt(xs)? + 4 } else { 0 };
        let (cpu, count, symbols, nsyms, opt) = obj_header::coff(xs.get(pos..)?)?;
        self.machine = cpu as u32;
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
            self.push(xs, name, obj_section::coff(header, image)?, base)?;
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
            self.symbols.push(Symbol { name, index, address, size, undefined, global });
            index += 1 + naux as usize;
        }
        Some(())
    }
}

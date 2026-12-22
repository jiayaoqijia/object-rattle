// SPDX-License-Identifier: GPL-3.0-only
//! Tested x86 relocatable object planner. obj_emit supplies verified records.
//! Uses only data and BSS sections, external data symbols and absolute fixups.

const LIMIT: usize = 32 * 1024 * 1024;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Format { Coff32, Coff64, Elf32, Elf64 }

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SectionId(usize);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SymbolId(usize);

struct Data<'a> {
    name: &'a [u8],
    bytes: Option<&'a [u8]>,
    size: u32,
    align: u32,
    references: Vec<(u32, SymbolId)>,
}

struct Entry<'a> {
    name: &'a [u8],
    section: u16,
    value: u32,
    size: u32,
}

pub struct Object<'a> {
    format: Format,
    sections: Vec<Data<'a>>,
    symbols: Vec<Entry<'a>>,
    references: usize,
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= 4096 && !name.contains(&0)
}

fn append(out: &mut Vec<u8>, bytes: &[u8]) -> Option<u32> {
    let pos = out.len();
    if bytes.len() > LIMIT - pos { return None; }
    out.extend_from_slice(bytes);
    Some(pos as u32)
}

fn string(out: &mut Vec<u8>, bytes: &[u8]) -> Option<u32> {
    let pos = append(out, bytes)?;
    append(out, &[0])?;
    Some(pos)
}

fn pad(out: &mut Vec<u8>, align: u32) -> Option<u32> {
    let align = align as usize;
    let end = (out.len() + align - 1) & !(align - 1);
    if end > LIMIT { return None; }
    out.resize(end, 0);
    Some(end as u32)
}

fn coff_name(name: &[u8], strings: &mut Vec<u8>, section: bool) -> Option<(u32, u32)> {
    let mut field = [0u8; 8];
    if name.len() <= 8 {
        field[..name.len()].copy_from_slice(name);
    } else {
        let index = string(strings, name)?;
        if !section { return Some((0, index)); }
        let text = format!("/{index}");
        field.get_mut(..text.len())?.copy_from_slice(text.as_bytes());
    }
    Some((u32::from_le_bytes(field[..4].try_into().ok()?), u32::from_le_bytes(field[4..].try_into().ok()?)))
}

impl<'a> Object<'a> {
    pub fn new(format: Format) -> Self {
        Self { format, sections: Vec::new(), symbols: Vec::new(), references: 0 }
    }

    fn wide(&self) -> bool { matches!(self.format, Format::Coff64 | Format::Elf64) }

    fn section(&mut self, name: &'a [u8], bytes: Option<&'a [u8]>, size: u32, align: u32) -> Option<SectionId> {
        if !valid_name(name) || name[0] == b'/' || self.sections.len() >= 4096 ||
            !align.is_power_of_two() || align > 8192 { return None; }
        let id = SectionId(self.sections.len());
        self.sections.push(Data { name, bytes, size, align, references: Vec::new() });
        Some(id)
    }

    pub fn add_data(&mut self, name: &'a [u8], bytes: &'a [u8], align: u32) -> Option<SectionId> {
        if bytes.len() > LIMIT { return None; }
        self.section(name, Some(bytes), bytes.len() as u32, align)
    }

    pub fn add_bss(&mut self, name: &'a [u8], size: u32, align: u32) -> Option<SectionId> {
        self.section(name, None, size, align)
    }

    fn symbol(&mut self, name: &'a [u8], section: u16, value: u32, size: u32) -> Option<SymbolId> {
        if !valid_name(name) || self.symbols.len() >= 65534 { return None; }
        let id = SymbolId(self.symbols.len());
        self.symbols.push(Entry { name, section, value, size });
        Some(id)
    }

    pub fn define(&mut self, name: &'a [u8], section: SectionId, value: u32, size: u32) -> Option<SymbolId> {
        if value.checked_add(size)? > self.sections.get(section.0)?.size { return None; }
        self.symbol(name, (section.0 + 1) as u16, value, size)
    }

    pub fn declare(&mut self, name: &'a [u8]) -> Option<SymbolId> {
        self.symbol(name, 0, 0, 0)
    }

    /// Emit a pointer-sized absolute reference with zero addend. Require
    /// ascending disjoint offsets within each section and a zero-filled slot.
    pub fn reference(&mut self, section: SectionId, offset: u32, symbol: SymbolId) -> Option<()> {
        self.symbols.get(symbol.0)?;
        if self.references >= 65534 { return None; }
        let width = if self.wide() { 8 } else { 4 };
        let row = self.sections.get_mut(section.0)?;
        if let Some(&(last, _)) = row.references.last() {
            if offset < last + width { return None; }
        }
        let end = offset.checked_add(width)?;
        let slot = row.bytes?.get(offset as usize..end as usize)?;
        if slot.iter().any(|&b| b != 0) { return None; }
        row.references.push((offset, symbol));
        self.references += 1;
        Some(())
    }

    pub fn write(&self) -> Option<Vec<u8>> {
        if self.sections.is_empty() { return None; }
        match self.format {
            Format::Coff32 | Format::Coff64 => self.coff(),
            Format::Elf32 | Format::Elf64 => self.elf(),
        }
    }

    fn coff(&self) -> Option<Vec<u8>> {
        let wide = self.wide();
        let mut strings = vec![0;4];
        let mut out = vec![0;20 + 40 * self.sections.len()];
        for (i, s) in self.sections.iter().enumerate() {
            let (lo, hi) = coff_name(s.name, &mut strings, true)?;
            let offset = if let Some(data) = s.bytes {
                pad(&mut out, s.align)?;
                append(&mut out, data)?
            } else { 0 };
            let start = if s.references.is_empty() { 0 } else { out.len() as u32 };
            for &(off, symbol) in &s.references {
                append(&mut out, &obj_emit::coff_reloc(wide, off, symbol.0 as u32))?;
            }
            let flags = if s.bytes.is_some() { 0xc0000040 } else { 0xc0000080 };
            let flags = flags | ((s.align.trailing_zeros() + 1) << 20);
            let header = obj_emit::coff_section(lo, hi, s.size, offset, start, s.references.len() as u16, flags);
            let pos = 20 + i * 40;
            out[pos..pos + 40].copy_from_slice(&header);
        }
        let symbols = out.len() as u32;
        for sym in &self.symbols {
            let (lo, hi) = coff_name(sym.name, &mut strings, false)?;
            append(&mut out, &obj_emit::coff_symbol(lo, hi, sym.value, sym.section))?;
        }
        let n = strings.len() as u32;
        strings[..4].copy_from_slice(&n.to_le_bytes());
        append(&mut out, &strings)?;
        let header = obj_emit::coff_file(wide, self.sections.len() as u16, symbols, self.symbols.len() as u32);
        out[..20].copy_from_slice(&header);
        Some(out)
    }

    fn elf(&self) -> Option<Vec<u8>> {
        let wide = self.wide();
        let (ehsize, shsize, symsize, relsize, word) =
            if wide { (64usize, 64usize, 24usize, 24u32, 8u32) } else { (52, 40, 16, 8, 4) };
        let mut out = vec![0;ehsize];
        let mut headers = vec![0;shsize]; // SHT_NULL
        let mut names = vec![0u8];
        let mut strings = vec![0u8];
        let nrel = self.sections.iter().filter(|s| !s.references.is_empty()).count();
        let symtab = (self.sections.len() + nrel + 1) as u32;
        for s in &self.sections {
            let start = pad(&mut out, s.align)?;
            let typ = if let Some(bytes) = s.bytes {
                append(&mut out, bytes)?;
                1 // SHT_PROGBITS
            } else { 8 }; // SHT_NOBITS
            let name = string(&mut names, s.name)?;
            headers.extend(obj_emit::elf_section(wide, name, typ, 3, start, s.size, 0, 0, s.align, 0));
        }
        for (i, s) in self.sections.iter().enumerate() {
            if s.references.is_empty() { continue; }
            let start = pad(&mut out, word)?;
            let prefix: &[u8] = if wide { b".rela" } else { b".rel" };
            let name = append(&mut names, prefix)?;
            if s.name.len() + prefix.len() > 4096 { return None; }
            string(&mut names, s.name)?;
            for &(off, symbol) in &s.references {
                append(&mut out, &obj_emit::elf_reloc(wide, off, (symbol.0 + 1) as u16))?;
            }
            headers.extend(obj_emit::elf_section(wide, name, if wide { 4 } else { 9 }, 0x40,
                start, out.len() as u32 - start, symtab, i as u32 + 1, word, relsize));
        }
        let start = pad(&mut out, word)?;
        append(&mut out, &vec![0;symsize])?; // STN_UNDEF
        for sym in &self.symbols {
            let name = string(&mut strings, sym.name)?;
            append(&mut out, &obj_emit::elf_symbol(wide, name, sym.value, sym.size, sym.section))?;
        }
        headers.extend(obj_emit::elf_section(wide, string(&mut names, b".symtab")?, 2, 0,
            start, out.len() as u32 - start, symtab + 1, 1, word, symsize as u32));
        let start = append(&mut out, &strings)?;
        headers.extend(obj_emit::elf_section(wide, string(&mut names, b".strtab")?, 3, 0,
            start, strings.len() as u32, 0, 0, 1, 0));
        let name = string(&mut names, b".shstrtab")?;
        let start = append(&mut out, &names)?;
        headers.extend(obj_emit::elf_section(wide, name, 3, 0, start, names.len() as u32, 0, 0, 1, 0));
        let table = pad(&mut out, word)?;
        append(&mut out, &headers)?;
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = if wide { 2 } else { 1 };
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1;
        out[16] = 1; // ET_REL
        out[18] = if wide { 62 } else { 3 };
        out[20] = 1;
        let shoff = if wide { 40 } else { 32 };
        out[shoff..shoff + 4].copy_from_slice(&table.to_le_bytes());
        out[ehsize - 12] = ehsize as u8;
        out[ehsize - 6] = shsize as u8;
        out[ehsize - 4..ehsize - 2].copy_from_slice(&((headers.len() / shsize) as u16).to_le_bytes());
        out[ehsize - 2..ehsize].copy_from_slice(&((symtab + 2) as u16).to_le_bytes());
        Some(out)
    }
}

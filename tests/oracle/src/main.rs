// SPDX-License-Identifier: GPL-3.0-only
//! Independent writers/readers from the pinned Rust crate. Synthetic data only.
use object::{Architecture::*, BinaryFormat::*, Endianness::*, FileKind, Object, ObjectSection, ObjectSymbol, SectionKind};
use std::{env, fs};

fn tag(bytes: &[u8]) -> u8 {
    match FileKind::parse(bytes) {
        Ok(FileKind::Elf32) => 1,
        Ok(FileKind::Elf64) => 2,
        Ok(FileKind::MachO32) => 3,
        Ok(FileKind::MachO64) => 4,
        Ok(FileKind::Coff) => 5,
        Ok(FileKind::Pe32) => 6,
        Ok(FileKind::Pe64) => 7,
        _ => 0,
    }
}

fn put(out: &mut Vec<u8>, n: u64) { out.extend(n.to_le_bytes()); }

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    put(out, bytes.len() as u64);
    out.extend(bytes);
}

fn relocation(out: &mut Vec<u8>, offset: u64, r: object::Relocation) {
    use object::{RelocationFlags as Flags, RelocationTarget as Target};
    put(out, offset);
    let (which, number) = match r.target() {
        Target::Absolute => (0, 0),
        Target::Symbol(sym) => (1, sym.0),
        Target::Section(sec) => (2, sec.0),
        _ => panic!("unsupported relocation target"),
    };
    out.push(which);
    put(out, number as u64);
    put(out, r.addend() as u64);
    out.push(r.has_implicit_addend() as u8);
    put(out, r.subtractor().map(|s| s.0 as u64).unwrap_or(u64::MAX));
    let (typ, flags) = match r.flags() {
        Flags::Elf { r_type } => (r_type.0, 0),
        Flags::Coff { typ } => (typ.0 as u32, 0),
        Flags::MachO { r_type, r_pcrel, r_length } =>
            (r_type.0 as u32, 0x80 | (r_pcrel as u8) << 2 | r_length),
        _ => panic!("unsupported relocation flags"),
    };
    put(out, typ as u64);
    out.push(flags);
}

// Metadata only. Equal names have different payloads and defining sections.
// The file and section symbols force auxiliary rows in the COFF symbol table.
fn rich(fmt: object::BinaryFormat, arch: object::Architecture, endian: object::Endianness) -> Vec<u8> {
    use object::write::{Relocation, Symbol, SymbolSection as Section};
    use object::{RelocationFlags, RelocationKind as K, SymbolKind, SymbolScope};
    let mut obj = object::write::Object::new(fmt, arch, endian);
    let a = obj.add_section(b"__A".to_vec(), b"__info".to_vec(), SectionKind::Data);
    let b = obj.add_section(b"__B".to_vec(), b"__info".to_vec(), SectionKind::Data);
    obj.append_section_data(a, &[0;32], 8);
    obj.append_section_data(b, &[0x55;16], 8);
    if matches!(fmt, Coff | Elf) {
        obj.add_file_symbol(b"synthetic-long-file-name-for-auxiliary-symbols.dat".to_vec());
    }
    if fmt == Coff { obj.section_symbol(a); }
    let symbol = |name: &[u8], value, size, section, weak| Symbol {
        name: name.to_vec(), value, size, section, weak, kind: SymbolKind::Data,
        scope: SymbolScope::Linkage, flags: object::SymbolFlags::None,
    };
    obj.add_symbol(symbol(b"left", 0, 8, Section::Section(a), false));
    let right = obj.add_symbol(symbol(b"right", 0, 8, Section::Section(b), false));
    obj.add_symbol(symbol(b"absolute", 27, 0, Section::Absolute, false));
    obj.add_symbol(symbol(b"common", 8, 16, Section::Common, false));
    let import = obj.add_symbol(symbol(b"external_name", 0, 0, Section::Undefined, fmt != Coff));
    let width = if matches!(arch, I386 | PowerPc) { 32 } else { 64 };
    for (offset, target) in [(0, import), (8, right)] {
        obj.add_relocation(a, Relocation {
            offset, symbol: target, addend: if fmt == Elf { -12 } else { 0 },
            flags: RelocationFlags::Generic {
                kind: K::Absolute, encoding: object::RelocationEncoding::Generic, size: width,
            },
        }).unwrap();
    }
    if arch == X86_64 || (fmt == MachO && arch == Aarch64) {
        obj.add_relocation(a, Relocation {
            offset: 16, symbol: import, addend: if fmt == Coff { -9 } else { -4 },
            flags: RelocationFlags::Generic {
                kind: K::Relative, encoding: object::RelocationEncoding::Generic, size: 32,
            },
        }).unwrap();
    }
    if fmt == MachO && arch == Aarch64 {
        obj.add_relocation(a, Relocation {
            offset: 24, symbol: import, addend: -11,
            flags: RelocationFlags::MachO {
                r_type: object::macho::ARM64_RELOC_PAGE21, r_pcrel: true, r_length: 2,
            },
        }).unwrap();
    }
    let mut bytes = obj.write().unwrap();
    if fmt == MachO && arch == X86_64 {
        // Mark an unreferenced row as STAB. Subsequent symbol numbers must not shift.
        let u32_at = |p: usize| u32::from_le_bytes(bytes[p..p + 4].try_into().unwrap()) as usize;
        let mut cmd = 32;
        let mut skip = None;
        for _ in 0..u32_at(16) {
            if u32_at(cmd) == 2 {
                let (sym, n, strings) = (u32_at(cmd + 8), u32_at(cmd + 12), u32_at(cmd + 16));
                for i in 0..n {
                    let row = sym + i * 16;
                    if bytes[strings + u32_at(row)..].starts_with(b"_absolute\0") { skip = Some(row); }
                }
            }
            cmd += u32_at(cmd + 4);
        }
        bytes[skip.unwrap() + 4] = 0x20;
    }
    bytes
}

fn record(out: &mut Vec<u8>, bytes: &[u8], machine: u32) {
    let file = object::File::parse(bytes).unwrap();
    blob(out, bytes);
    for end in 0..=bytes.len() { out.push(tag(&bytes[..end])); }
    let cpu = match (file.format(), file.architecture()) {
        (Elf, X86_64) => 62, (Elf, I386) => 3, (Elf, PowerPc) => 20, (Elf, PowerPc64) => 21,
        (Elf, Aarch64) => 183, (MachO, I386) => 7, (MachO, X86_64) => 0x1000007,
        (MachO, Aarch64) => 0x100000c, (MachO, PowerPc) => 18, (MachO, PowerPc64) => 0x1000012,
        (Coff | Pe, X86_64) => 0x8664, (Coff | Pe, I386) => 0x14c, (Coff, Aarch64) => 0xaa64,
        _ => panic!("unexpected architecture"),
    };
    assert_eq!(machine, cpu);
    put(out, cpu.into());
    use object::ObjectKind as Kind;
    out.push(match file.kind() {
        Kind::Relocatable => 1, Kind::Executable => 2, Kind::Dynamic => 3, Kind::Core => 4, _ => 0,
    });
    out.push((!file.is_little_endian()) as u8);
    put(out, file.sections().count() as u64);
    for section in file.sections() {
        put(out, section.index().0 as u64);
        if let Some(segment) = section.segment_name_bytes().unwrap() {
            out.push(1);
            blob(out, segment);
        } else {
            out.push(0);
        }
        blob(out, section.name_bytes().unwrap());
        put(out, section.address());
        put(out, section.size());
        if let Some((offset, size)) = section.file_range() {
            out.push(1);
            put(out, offset);
            put(out, size);
        } else {
            out.push(0);
        }
        blob(out, section.data().unwrap());
        put(out, section.relocations().count() as u64);
        for (offset, r) in section.relocations() { relocation(out, offset, r); }
    }
    put(out, file.symbols().count() as u64);
    for symbol in file.symbols() {
        blob(out, symbol.name_bytes().unwrap());
        put(out, symbol.index().0 as u64);
        put(out, symbol.address());
        put(out, symbol.size());
        out.push(symbol.is_undefined() as u8);
        out.push(symbol.is_global() as u8);
        out.push(symbol.is_weak() as u8);
        use object::SymbolSection as Scope;
        let (tag, id) = match symbol.section() {
            Scope::None => (1, 0), Scope::Undefined => (2, 0), Scope::Absolute => (3, 0),
            Scope::Common => (4, 0), Scope::Section(index) => (5, index.0), _ => (0, 0),
        };
        out.push(tag);
        put(out, id as u64);
        assert_eq!(symbol.is_common(), tag == 4);
    }
}

// Inert PE with two data sections. Check padding, zero fill and 64-bit base.
fn pe(wide: bool, size: u32) -> Vec<u8> {
    let mut xs = vec![0; 1024];
    xs[..2].copy_from_slice(b"MZ");
    xs[60] = 64;
    xs[64..66].copy_from_slice(b"PE");
    let mut set = |pos: usize, n: u16| xs[pos..pos + 2].copy_from_slice(&n.to_le_bytes());
    set(68, if wide { 0x8664 } else { 0x14c });
    set(70, 2);
    let optional = if wide { 112 } else { 96 };
    set(84, optional);
    set(86, 2);
    set(88, if wide { 0x20b } else { 0x10b });
    let mut set = |pos: usize, n: u32| xs[pos..pos + 4].copy_from_slice(&n.to_le_bytes());
    set(116, if wide { 1 } else { 0x400000 });
    set(120, 4096);
    set(124, 512);
    set(144, 12288);
    set(148, 512);
    let first = 88 + optional as usize;
    set(first + 8, size);
    set(first + 12, 4096);
    set(first + 16, 512);
    set(first + 20, 512);
    set(first + 36, 0x40000040);
    set(first + 48, 73);
    set(first + 52, 8192);
    set(first + 76, 0xc0000080);
    xs[first..first + 6].copy_from_slice(b".rdata");
    xs[first + 40..first + 44].copy_from_slice(b".bss");
    xs[512..].fill(0xa5);
    xs
}

// Table extents are checked independently of the ordinary section comparisons.
fn elf_programs(wide: bool, big: bool, offset: u64, stride: u16, count: u16, len: usize) -> Vec<u8> {
    let mut xs = vec![0;len];
    xs[..4].copy_from_slice(b"\x7fELF");
    xs[4] = if wide { 2 } else { 1 };
    xs[5] = if big { 2 } else { 1 };
    xs[6] = 1;
    let mut set = |i: usize, n: u64, width: usize| {
        let le = n.to_le_bytes();
        xs[i..i + width].copy_from_slice(&le[..width]);
        if big { xs[i..i + width].reverse(); }
    };
    set(16, 2, 2);
    set(18, if wide { 62 } else { 3 }, 2);
    set(20, 1, 4);
    set(if wide { 32 } else { 28 }, offset, if wide { 8 } else { 4 });
    let pos = if wide { 52 } else { 40 };
    set(pos, if wide { 64 } else { 52 }, 2);
    set(pos + 2, stride.into(), 2);
    set(pos + 4, count.into(), 2);
    xs
}

fn directory_case(wide: bool, space: usize, count: u32) -> Vec<u8> {
    let mut xs = pe(wide, 3);
    let optional = if wide { 112 } else { 96 };
    let table = 88 + optional;
    xs.copy_within(table..table + 80, table + space);
    xs[table..table + space].fill(0);
    xs[84..86].copy_from_slice(&((optional + space) as u16).to_le_bytes());
    xs[table - 4..table].copy_from_slice(&count.to_le_bytes());
    xs
}

fn coff_symbols(section_count: u16, indices: &[u16]) -> Vec<u8> {
    let start = 20 + section_count as usize * 40;
    let strings = start + indices.len() * 18;
    let mut xs = vec![0;strings + 4];
    xs[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    xs[2..4].copy_from_slice(&section_count.to_le_bytes());
    xs[8..12].copy_from_slice(&(start as u32).to_le_bytes());
    xs[12..16].copy_from_slice(&(indices.len() as u32).to_le_bytes());
    for (n, section) in xs[20..start].chunks_exact_mut(40).enumerate() {
        section[0] = b'd';
        section[12..16].copy_from_slice(&((n as u32 + 1) * 16).to_le_bytes());
        section[36] = 128;
    }
    for (record, index) in xs[start..strings].chunks_exact_mut(18).zip(indices) {
        record[..3].copy_from_slice(b"sym");
        record[8] = 7;
        record[12..14].copy_from_slice(&index.to_le_bytes());
        record[16] = 2;
    }
    xs[strings] = 4;
    xs
}

fn boundaries(out: &mut Vec<u8>) {
    let mut total = 0;
    let mut check = |bytes: Vec<u8>, valid: bool| {
        let ok = object::File::parse(&bytes[..]).is_ok();
        assert_eq!(ok, valid, "table case {total}");
        blob(out, &bytes);
        out.push(ok as u8);
        total += 1;
    };
    for wide in [false, true] {
        let head = if wide { 64 } else { 52 };
        let stride = if wide { 56 } else { 32 };
        let full = head + stride;
        for big in [false, true] {
            for (off, width, count, len, valid) in [
                (head as u64, stride, 1, full, true),
                (head as u64, stride, 1, full - 1, false),
                (head as u64, stride, 1, head, false),
                (head as u64, stride, 2, full, false),
                (head as u64, stride - 1, 1, full, false),
                (head as u64, stride, 0, head, true),
                (0, stride, 1, head, true),
                (u64::MAX, stride, 1, full, false),
                (head as u64, stride, 65535, full, false),
            ] {
                check(elf_programs(wide, big, off, width as u16, count, len), valid);
            }
        }
        for (space, count, valid) in [
            (0, 0, true), (0, 1, false), (7, 1, false), (8, 1, true),
            (15, 2, false), (16, 2, true), (16, u32::MAX, false),
        ] {
            check(directory_case(wide, space, count), valid);
        }
    }
    assert_eq!(total, 50);
    for (sections, indices) in [
        (1, &[0, 1, 0xff00, 0xfffd, 0xfffe, 0xffff][..]),
        (0xfeff, &[0, 1, 0xfeff, 0xff00, 0xfffd, 0xfffe, 0xffff][..]),
    ] {
        let bytes = coff_symbols(sections, indices);
        let file = object::File::parse(&bytes[..]).unwrap();
        assert_eq!(file.symbols().count(), indices.len());
        blob(out, &bytes);
        put(out, indices.len() as u64);
        for (symbol, &index) in file.symbols().zip(indices) {
            let expected = if (1..=0xfeff).contains(&index) { index as u64 * 16 + 7 } else { 0 };
            assert_eq!(symbol.address(), expected);
            put(out, symbol.address());
        }
    }
}

fn readback(path: &str) {
    let data = fs::read(path).unwrap();
    let mut tail = &data[..];
    let mut count = 0;
    for arch in [I386, X86_64] {
        for n in [0, 1, 2, 7, 8, 255, 256, 65535, 65536] {
            let len = u64::from_le_bytes(tail[..8].try_into().unwrap()) as usize;
            let bytes = &tail[8..8 + len];
            tail = &tail[8 + len..];
            let file = object::File::parse(bytes).unwrap();
            assert_eq!(file.architecture(), arch);
            assert_eq!(file.format(), Coff);
            assert_eq!(file.kind(), object::ObjectKind::Relocatable);
            assert_eq!(file.sections().count(), 1);
            let section = file.section_by_name(".data").unwrap();
            assert_eq!(section.file_range(), Some((60, n)));
            assert_eq!(section.size(), n);
            assert_eq!(section.align(), 1);
            assert_eq!(section.kind(), SectionKind::Data);
            let payload: Vec<u8> = (0..n).map(|i| (i * 33) as u8).collect();
            assert_eq!(section.data().unwrap(), payload);
            count += 1;
        }
    }
    let mut multi = 0;
    for (format, arch) in [(Coff, I386), (Coff, X86_64), (Elf, I386), (Elf, X86_64)] {
        for n in [16, 17, 255, 4096] {
            let len = u64::from_le_bytes(tail[..8].try_into().unwrap()) as usize;
            let file = object::File::parse(&tail[8..8 + len]).unwrap();
            tail = &tail[8 + len..];
            assert_eq!(file.architecture(), arch);
            assert_eq!(file.format(), format);
            assert_eq!(file.kind(), object::ObjectKind::Relocatable);
            let a = file.section_by_name(".long-data").unwrap();
            let b = file.section_by_name(".items").unwrap();
            let c = file.section_by_name(".zero").unwrap();
            assert_eq!(a.data().unwrap(), vec![0; n]);
            assert_eq!(b.data().unwrap(), b"synthetic table!");
            assert_eq!((a.align(), b.align(), c.align()), (8, 16, 32));
            assert_eq!(c.kind(), SectionKind::UninitializedData);
            assert_eq!((c.size(), c.file_range()), (4096, None));
            let syms: Vec<_> = file.symbols().collect();
            assert_eq!(syms.len(), 3);
            assert_eq!(syms[0].name_bytes().unwrap(), b"long_data_symbol");
            assert_eq!(syms[0].section_index(), Some(b.index()));
            assert_eq!(syms[0].address(), 4);
            assert_eq!(syms[0].size(), if format == Elf { 8 } else { 0 });
            assert_eq!(syms[1].name_bytes().unwrap(), b"external_data_symbol");
            assert!(syms[1].is_undefined());
            assert_eq!(syms[2].section_index(), Some(c.index()));
            assert_eq!(syms[2].address(), 8);
            assert!(syms.iter().all(|s| s.is_global()));
            let records: Vec<_> = a.relocations().collect();
            assert_eq!(records.len(), 2);
            for ((offset, r), (place, sym)) in records.iter().zip([(0, 1), (8, 0)]) {
                assert_eq!(*offset, place);
                assert_eq!(r.target(), object::RelocationTarget::Symbol(syms[sym].index()));
                assert_eq!(r.addend(), 0);
                assert_eq!(r.kind(), object::RelocationKind::Absolute);
                assert_eq!(r.size(), if arch == I386 { 32 } else { 64 });
                assert_eq!(r.has_implicit_addend(), format == Coff || arch == I386);
            }
            multi += 1;
        }
    }
    println!("object 0.41.1 read back {multi} multi-section ELF/COFF files with relocations");
    for arch in [I386, X86_64] {
        let len = u64::from_le_bytes(tail[..8].try_into().unwrap()) as usize;
        let file = object::File::parse(&tail[8..8 + len]).unwrap();
        tail = &tail[8 + len..];
        assert_eq!(file.architecture(), arch);
        assert_eq!(file.format(), Coff);
        assert_eq!(file.symbols().count(), 0);
        assert_eq!(file.sections().count(), 1);
        assert_eq!(file.section_by_name(".records-without-symbols").unwrap().data().unwrap(), b"empty index");
    }
    println!("object 0.41.1 read back 2 COFF long section names with no symbols");
    assert!(tail.is_empty());
    println!("object 0.41.1 read back {count} COFF files");
}

fn main() {
    if let Some(readback_path) = env::args().nth(2) {
        readback(&readback_path);
        return;
    }
    let path = env::args().nth(1).unwrap();
    let mut out = Vec::new();
    for n in 0..=u16::MAX {
        let mut header = [0u8;16];
        header[..2].copy_from_slice(&n.to_le_bytes());
        out.push(tag(&header));
    }
    boundaries(&mut out);
    let mut count = 0;
    for (fmt, arch, endian, cpu) in [
        (Elf, X86_64, Little, 62), (Elf, I386, Little, 3),
        (Elf, Aarch64, Little, 183), (Elf, PowerPc, Big, 20),
        (Elf, PowerPc64, Big, 21), (MachO, I386, Little, 7),
        (MachO, X86_64, Little, 0x1000007), (MachO, Aarch64, Little, 0x100000c),
        (MachO, PowerPc, Big, 18), (MachO, PowerPc64, Big, 0x1000012),
        (Coff, X86_64, Little, 0x8664), (Coff, I386, Little, 0x14c),
        (Coff, Aarch64, Little, 0xaa64),
    ] {
        record(&mut out, &rich(fmt, arch, endian), cpu);
        count += 1;
        for n in [1, 2, 3, 7, 8, 15, 16, 31, 63, 255, 256, 511] {
            let mut build = object::write::Object::new(fmt, arch, endian);
            for (name, align) in [(".long-data", 8), ("short", 1), ("abcdefgh", 4)] {
                let id = build.add_section(b"__DATA".to_vec(), name.as_bytes().to_vec(), SectionKind::Data);
                let payload: Vec<u8> = (0..n).map(|k| (k * 93 + align) as u8).collect();
                build.append_section_data(id, &payload, align);
                build.add_symbol(object::write::Symbol {
                    name: format!("record_{name}").into_bytes(),
                    value: n / 2,
                    size: n - n / 2,
                    kind: object::SymbolKind::Data,
                    scope: if align == 8 { object::SymbolScope::Compilation } else { object::SymbolScope::Linkage },
                    weak: false,
                    section: object::write::SymbolSection::Section(id),
                    flags: object::SymbolFlags::None,
                });
            }
            let id = build.add_section(b"__DATA".to_vec(), b".bss".to_vec(), SectionKind::UninitializedData);
            build.append_section_bss(id, n + 8, 8);
            build.add_symbol(object::write::Symbol {
                name: b"import".to_vec(),
                value: 0,
                size: 0,
                kind: object::SymbolKind::Data,
                scope: object::SymbolScope::Unknown,
                weak: false,
                section: object::write::SymbolSection::Undefined,
                flags: object::SymbolFlags::None,
            });
            record(&mut out, &build.write().unwrap(), cpu);
            count += 1;
        }
    }
    for wide in [false, true] {
        for n in [0,1,3,511,512,513,1024] {
            record(&mut out, &pe(wide, n), if wide { 0x8664 } else { 0x14c });
            count += 1;
        }
    }
    fs::write(path, out).unwrap();
    println!("object 0.41.1 generated expectations for {count} files");
}

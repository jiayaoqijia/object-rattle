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

fn record(out: &mut Vec<u8>, bytes: &[u8], machine: u32) {
    let file = object::File::parse(bytes).unwrap();
    blob(out, bytes);
    for end in 0..=bytes.len() { out.push(tag(&bytes[..end])); }
    put(out, machine.into());
    out.push((!file.is_little_endian()) as u8);
    put(out, file.sections().count() as u64);
    for section in file.sections() {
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
    }
    put(out, file.symbols().count() as u64);
    for symbol in file.symbols() {
        blob(out, symbol.name_bytes().unwrap());
        put(out, symbol.index().0 as u64);
        put(out, symbol.address());
        put(out, symbol.size());
        out.push(symbol.is_undefined() as u8);
        out.push(symbol.is_global() as u8);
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

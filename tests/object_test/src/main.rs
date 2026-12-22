// SPDX-License-Identifier: GPL-3.0-only
//! Compare section metadata and bytes, classify prefixes, and check arithmetic edges.
use object::File;

fn take<'a>(xs: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (a, b) = xs.split_at(n);
    *xs = b;
    a
}

fn byte(xs: &mut &[u8]) -> u8 { take(xs, 1)[0] }
fn num(xs: &mut &[u8]) -> u64 { u64::from_le_bytes(take(xs, 8).try_into().unwrap()) }
fn blob<'a>(xs: &mut &'a [u8]) -> &'a [u8] {
    let n = num(xs) as usize;
    take(xs, n)
}

// The reference exposes some errors lazily. Require this eager reader to reject
// unusable section metadata without comparing all prefix parse outcomes.
fn malformed(data: &[u8]) {
    let mut bad = data.to_vec();
    let tag = obj_kind::parse(data);
    let field = match tag {
        obj_kind::ELF32 => 32,  // e_shoff
        obj_kind::ELF64 => 40,
        obj_kind::MACH32 => 32, // first command size
        obj_kind::MACH64 => 36,
        obj_kind::COFF => 16,   // optional header size
        obj_kind::PE32 | obj_kind::PE64 => obj_kind::nt(data).unwrap() + 20,
        _ => panic!(),
    };
    bad[field..field + 4].fill(255);
    assert!(File::parse(&bad).is_none());
}

fn bounded(bytes: &[u8]) {
    if let Some(file) = File::parse(bytes) {
        for s in file.sections() {
            assert!(s.data.len() as u64 <= s.size);
            if let Some((offset, n)) = s.file_range {
                let end = offset.checked_add(n).unwrap();
                assert_eq!(s.data, &bytes[offset as usize..end as usize]);
            } else {
                assert!(s.data.is_empty());
            }
        }
    }
}

fn compare(mut xs: &[u8]) -> usize {
    let mut count = 0;
    for n in 0..=u16::MAX {
        let mut header = [0u8; 16];
        header[..2].copy_from_slice(&n.to_le_bytes());
        assert_eq!(obj_kind::parse(&header), byte(&mut xs));
        count += 1;
    }
    for case in 0..50 {
        let data = blob(&mut xs);
        assert_eq!(File::parse(data).is_some(), byte(&mut xs) != 0, "table case {case}");
        count += 1;
    }
    for n in [6, 7] {
        let bytes = blob(&mut xs);
        let file = File::parse(bytes).unwrap();
        assert_eq!(num(&mut xs), n);
        assert_eq!(file.symbols().len(), n as usize);
        for symbol in file.symbols() {
            assert_eq!(symbol.address, num(&mut xs));
            count += 1;
        }
        let mut malformed = bytes.to_vec();
        let symbol_offset = obj_bytes::read(bytes, 8, 4, false).unwrap() as usize;
        malformed[symbol_offset] = 0; // Mixed long and short name encoding
        assert!(File::parse(&malformed).is_none());
        count += 1;
    }
    println!("Compared 50 ELF and PE table cases and 13 COFF symbol addresses");
    let mut files = 0;
    let mut sections = 0;
    let mut symbols = 0;
    while !xs.is_empty() {
        let data = blob(&mut xs);
        malformed(data);
        count += 1;
        for end in 0..=data.len() {
            bounded(&data[..end]);
            let expected = byte(&mut xs);
            assert_eq!(obj_kind::parse(&data[..end]), expected, "prefix {end} file {files}");
            count += 1;
        }
        let file = File::parse(data).unwrap_or_else(|| panic!("cannot parse file {files}"));
        assert_eq!(file.format, obj_kind::parse(data));
        assert_eq!(file.machine as u64, num(&mut xs));
        assert_eq!(file.big_endian, byte(&mut xs) != 0);
        assert_eq!(file.sections().len() as u64, num(&mut xs));
        for section in file.sections() {
            let name = blob(&mut xs);
            assert_eq!(section.name, name);
            assert_eq!(section.address, num(&mut xs));
            assert_eq!(section.size, num(&mut xs));
            let range = if byte(&mut xs) == 1 { Some((num(&mut xs), num(&mut xs))) } else { None };
            assert_eq!(section.file_range, range);
            assert_eq!(section.data, blob(&mut xs));
            assert_eq!(file.section_by_name(name).unwrap().data, section.data);
            sections += 1;
            count += 1;
        }
        assert!(file.section_by_name(b"absent").is_none());
        assert_eq!(file.symbols().len() as u64, num(&mut xs));
        for sym in file.symbols() {
            assert_eq!(sym.name, blob(&mut xs));
            assert_eq!(sym.index as u64, num(&mut xs));
            assert_eq!(sym.address, num(&mut xs), "file {files} {sym:?}");
            assert_eq!(sym.size, num(&mut xs), "file {files} {sym:?}");
            assert_eq!(sym.undefined, byte(&mut xs) != 0, "file {files} {sym:?}");
            assert_eq!(sym.global, byte(&mut xs) != 0, "file {files} {sym:?}");
            symbols += 1;
            count += 1;
        }
        files += 1;
        count += 1;
    }
    assert_eq!(files, 170);
    println!("Read {files} files, {sections} sections and {symbols} symbols");
    count
}

fn numbers() -> usize {
    let mut count = 0;
    let data: Vec<u8> = (0..=255).rev().collect();
    for len in [0, 1, 2, 7, 8, 13, 256] {
        let xs = &data[..len];
        for i in (0..=257usize).chain([usize::MAX - 1, usize::MAX]) {
            for n in (0..=10).chain([usize::MAX]) {
                let expected = i.checked_add(n).and_then(|end| xs.get(i..end));
                assert_eq!(obj_bytes::window(xs, i, n), expected);
                for big in [false, true] {
                    let value = expected.filter(|_| matches!(n, 1 | 2 | 4 | 8)).map(|field| {
                        let mut bytes = [0;8];
                        bytes[..n].copy_from_slice(field);
                        if big { bytes[..n].reverse(); }
                        u64::from_le_bytes(bytes)
                    });
                    assert_eq!(obj_bytes::read(xs, i, n, big), value);
                    count += 1;
                }
                count += 1;
            }
        }
    }
    count
}

fn write_test() -> usize {
    let mut out = Vec::new();
    let mut count = 0;
    for wide in [false, true] {
        for n in [0, 1, 2, 7, 8, 255, 256, 65535, 65536] {
            let data: Vec<u8> = (0..n).map(|i| (i * 33) as u8).collect();
            let bytes = obj_write::coff(wide, &data).unwrap();
            let file = File::parse(&bytes).unwrap();
            assert_eq!(file.section_by_name(b".data").unwrap().data, data);
            assert_eq!(file.sections().len(), 1);
            assert_eq!(file.machine, if wide { 0x8664 } else { 0x14c });
            out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(&bytes);
            count += 1;
            for end in 0..bytes.len() {
                assert!(File::parse(&bytes[..end]).is_none());
                count += 1;
            }
            let mut bad = bytes;
            for offset in [2, 16, 36, 40] {
                let mut copy = bad.clone();
                copy[offset..offset + 4].fill(255);
                assert!(File::parse(&copy).is_none());
                count += 1;
            }
            bad[20..28].copy_from_slice(b"/9999999");
            assert!(File::parse(&bad).is_none());
            count += 1;
        }
    }
    std::fs::write(std::env::args().nth(2).unwrap(), out).unwrap();
    count
}

fn main() {
    let fixtures = std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
    let n = numbers() + compare(&fixtures) + write_test();
    println!("{n} passed");
}

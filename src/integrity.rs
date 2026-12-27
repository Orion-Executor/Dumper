use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default, Clone)]
pub struct ScanSets {
    pub cfg: BTreeSet<u32>,
    pub remap: BTreeSet<u32>,
    pub external: BTreeSet<u32>,
    pub loadlib: BTreeSet<u32>,
    pub sigcheck: BTreeSet<u32>,
    pub ntsection: BTreeSet<u32>,
    pub whitelist: BTreeSet<u32>,
    pub console_check: BTreeSet<u32>,
    pub yara: BTreeSet<u32>,
    pub procscan: BTreeSet<u32>,
    pub trampoline: BTreeSet<u32>,
    pub integrity: BTreeSet<u32>,
    pub statics: BTreeSet<u32>,
}

impl ScanSets {
    pub fn total(&self) -> usize {
        self.cfg.len()
            + self.remap.len()
            + self.external.len()
            + self.loadlib.len()
            + self.sigcheck.len()
            + self.ntsection.len()
            + self.whitelist.len()
            + self.console_check.len()
            + self.yara.len()
            + self.procscan.len()
            + self.trampoline.len()
            + self.integrity.len()
            + self.statics.len()
    }

    pub fn merge_from(&mut self, other: &ScanSets) -> usize {
        let before = self.total();
        self.cfg.extend(&other.cfg);
        self.remap.extend(&other.remap);
        self.external.extend(&other.external);
        self.loadlib.extend(&other.loadlib);
        self.sigcheck.extend(&other.sigcheck);
        self.ntsection.extend(&other.ntsection);
        self.whitelist.extend(&other.whitelist);
        self.console_check.extend(&other.console_check);
        self.yara.extend(&other.yara);
        self.procscan.extend(&other.procscan);
        self.trampoline.extend(&other.trampoline);
        self.integrity.extend(&other.integrity);
        self.statics.extend(&other.statics);
        self.total() - before
    }

    pub fn category_rows(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("Control Flow Guard", self.cfg.len()),
            ("Remap Check", self.remap.len()),
            ("NtCreateThreadEx for External Checks", self.external.len()),
            ("LoadLibrary", self.loadlib.len()),
            ("Signature Check", self.sigcheck.len()),
            ("NtCreateSection Block", self.ntsection.len()),
            ("Whitelist Check", self.whitelist.len()),
            ("Console Check", self.console_check.len()),
            ("Yara Caller", self.yara.len()),
            ("Process Scan", self.procscan.len()),
            ("Trampolines Integrity Check", self.trampoline.len()),
            ("Integrity Checks", self.integrity.len()),
            ("Static Checks", self.statics.len()),
        ]
    }
}

pub struct Payload {
    pub bytes: Vec<u8>,
    pub base_rva: u32,
    pub origin: String,
}

pub struct IntegrityInfo {
    pub total: usize,
    pub recovered: usize,
    pub payload_size: usize,
    pub origin: String,
    pub categories: Vec<(&'static str, usize)>,
}

pub struct RunConfig<'a> {
    pub out_dir: &'a Path,
    pub input: &'a Path,
    pub version: &'a str,
    pub elapsed: f64,
    pub link: &'a str,
    pub no_stock: bool,
    pub banner: bool,
}

struct Section {
    name: String,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
}

struct PeInfo {
    image_base: u64,
    sections: Vec<Section>,
}

fn rd16(p: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([p[off], p[off + 1]])
}

fn rd32(p: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]])
}

fn rd64(p: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        p[off],
        p[off + 1],
        p[off + 2],
        p[off + 3],
        p[off + 4],
        p[off + 5],
        p[off + 6],
        p[off + 7],
    ])
}

fn trim_name(p: &[u8]) -> String {
    let mut n = 8usize.min(p.len());
    while n > 0 && p[n - 1] == 0 {
        n -= 1;
    }
    String::from_utf8_lossy(&p[..n]).into_owned()
}

fn parse_pe(data: &[u8]) -> Result<PeInfo, String> {
    if data.len() < 0x40 || data[0] != b'M' || data[1] != b'Z' {
        return Err("not a PE file (missing MZ header)".to_string());
    }

    let pe_off = rd32(data, 0x3C) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("invalid PE header".to_string());
    }

    let nsec = rd16(data, pe_off + 6) as usize;
    let opt_size = rd16(data, pe_off + 20) as usize;
    let opt = pe_off + 24;
    if opt + opt_size > data.len() || opt_size < 2 {
        return Err("truncated optional header".to_string());
    }

    let magic = rd16(data, opt);
    let image_base = if magic == 0x20B {
        if opt_size < 32 {
            return Err("truncated PE32+ optional header".to_string());
        }
        rd64(data, opt + 24)
    } else if magic == 0x10B {
        if opt_size < 32 {
            return Err("truncated PE32 optional header".to_string());
        }
        rd32(data, opt + 28) as u64
    } else {
        return Err("unknown optional header magic".to_string());
    };

    let sec_table = opt + opt_size;
    if sec_table + nsec * 40 > data.len() {
        return Err("truncated section table".to_string());
    }

    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = &data[sec_table + i * 40..sec_table + (i + 1) * 40];
        sections.push(Section {
            name: trim_name(&s[..8]),
            virtual_address: rd32(s, 12),
            raw_size: rd32(s, 16),
            raw_pointer: rd32(s, 20),
        });
    }
    Ok(PeInfo { image_base, sections })
}

fn find_section<'a>(pe: &'a PeInfo, name: &str) -> Option<&'a Section> {
    pe.sections.iter().find(|s| s.name == name)
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let data = fs::read(path).map_err(|_| "could not open file".to_string())?;
    if data.is_empty() {
        return Err("file is empty or unreadable".to_string());
    }
    Ok(data)
}

fn to_utf8(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn env_var(name: &str) -> Option<PathBuf> {
    let value = std::env::var_os(name)?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

fn find_all(b: &[u8], pat: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if pat.is_empty() || b.len() < pat.len() {
        return out;
    }
    let finder = memchr::memmem::Finder::new(pat);
    let mut pos = 0usize;
    while pos + pat.len() <= b.len() {
        match finder.find(&b[pos..]) {
            Some(rel) => {
                let abs = pos + rel;
                out.push(abs);
                pos = abs + 1;
            }
            None => break,
        }
    }
    out
}

fn static_skip_ok(s: &[u8]) -> bool {
    let n = s.len();
    if n == 0 || n > 19 {
        return false;
    }
    if n == 1 {
        return s[0] >= 0x50 && s[0] <= 0x5F;
    }
    if n == 2 {
        return s[0] == 0x41 && s[1] >= 0x50 && s[1] <= 0x5F;
    }
    if n == 4 {
        return s[0] == 0x48
            && s[1] == 0x83
            && (s[2] == 0xEC || s[2] == 0xC4)
            && (s[3] == 8 || s[3] == 0x10 || s[3] == 0x18 || s[3] == 0x20);
    }
    if n == 0x0C {
        return s[0] == 0x48 && s[1] == 0xBA && s[10] == 0x41 && s[11] >= 0x50 && s[11] <= 0x5F;
    }

    if n == 0x11 || n == 0x12 || n == 0x13 {
        let mut pos = 0usize;
        let mut insns = 0usize;
        while pos < n {
            if s[pos] == 0x66 && pos + 1 < n && s[pos + 1] == 0x90 {
                pos += 2;
            } else if s[pos] == 0x90 {
                pos += 1;
            } else if s[pos] == 0x49
                && pos + 6 < n
                && s[pos + 1] == 0xC7
                && (s[pos + 2] & 0xF8) == 0xC0
                && s[pos + 3] == 0
                && s[pos + 4] == 0
                && s[pos + 5] == 0
                && s[pos + 6] == 0
            {
                pos += 7;
            } else if (s[pos] == 0x48 || s[pos] == 0x4C)
                && pos + 6 < n
                && s[pos + 1] == 0x8D
                && (s[pos + 2] & 0xC7) == 0x05
            {
                pos += 7;
            } else if s[pos] >= 0x50 && s[pos] <= 0x5F {
                pos += 1;
            } else if s[pos] == 0x41 && pos + 1 < n && s[pos + 1] >= 0x50 && s[pos + 1] <= 0x5F {
                pos += 2;
            } else if s[pos] == 0x48
                && pos + 3 < n
                && s[pos + 1] == 0x83
                && (s[pos + 2] == 0xEC || s[pos + 2] == 0xC4)
            {
                pos += 4;
            } else {
                return false;
            }
            insns += 1;
        }
        return pos == n && insns >= 2;
    }
    false
}

pub fn scan_payload(b: &[u8], base_rva: u32) -> ScanSets {
    let mut out = ScanSets::default();

    {
        const PAT: &[u8] = &[
            0x49, 0xBB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x4C, 0x39, 0xD8, 0x77,
        ];
        for off in find_all(b, PAT) {
            out.cfg.insert(base_rva.wrapping_add(off as u32));
        }
    }

    {
        const PAT: &[u8] = &[
            0x48, 0x03, 0xBD, 0x08, 0x0F, 0x00, 0x00, 0x48, 0x39, 0xDF, 0x0F, 0x83,
        ];
        for off in find_all(b, PAT) {
            out.remap.insert(base_rva.wrapping_add(off.wrapping_add(10) as u32));
        }
    }

    if b.len() > 24 {
        for i in 24..b.len() - 24 {
            if b[i] != 0x0F || b[i + 1] != 0x05 {
                continue;
            }
            let mut has_xor_r8 = false;
            let mut has_xor_r9 = false;
            for k in i - 6..i - 2 {
                if b[k] == 0x45 && b[k + 1] == 0x31 && b[k + 2] == 0xC0 {
                    has_xor_r8 = true;
                }
                if b[k] == 0x45 && b[k + 1] == 0x31 && b[k + 2] == 0xC9 {
                    has_xor_r9 = true;
                }
            }
            if !has_xor_r8 || has_xor_r9 {
                continue;
            }
            let mut has_lea_r10 = false;
            for k in i - 24..i - 2 {
                if b[k] == 0x4C && b[k + 1] == 0x8D && b[k + 2] == 0x95 {
                    has_lea_r10 = true;
                    break;
                }
            }
            if !has_lea_r10 {
                continue;
            }
            let mut test_eax = false;
            for k in i + 2..i + 9 {
                if b[k] == 0x85 && b[k + 1] == 0xC0 {
                    test_eax = true;
                }
            }
            let mut js = false;
            for k in i + 2..i + 13 {
                if b[k] == 0x0F && b[k + 1] == 0x88 {
                    js = true;
                }
            }
            if test_eax && js {
                out.external.insert(base_rva.wrapping_add(i as u32));
            }
        }
    }

    {
        const PAT: &[u8] = &[
            0x55, 0x53, 0x41, 0x56, 0x57, 0x41, 0x55, 0x41, 0x54, 0x56, 0x41, 0x57, 0x48, 0x81,
            0xEC, 0x38, 0x05, 0x00, 0x00, 0x48, 0x8D, 0xAC, 0x24, 0x80, 0x00, 0x00, 0x00,
        ];
        for off in find_all(b, PAT) {
            out.loadlib.insert(base_rva.wrapping_add(off as u32));
        }
    }

    {
        const PAT: &[u8] = &[0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xD3];
        for off in find_all(b, PAT) {
            out.sigcheck.insert(base_rva.wrapping_add(off as u32));
        }
    }

    {
        const PAT: &[u8] = &[0xA9, 0x00, 0x00, 0x00, 0x01, 0x0F, 0x84];
        for off in find_all(b, PAT) {
            out.ntsection.insert(base_rva.wrapping_add(off.wrapping_add(5) as u32));
        }
    }

    {
        const PAT: &[u8] = &[
            0x48, 0x89, 0x95, 0xF0, 0x23, 0x00, 0x00, 0x48, 0x85, 0xD2, 0x0F, 0x84,
        ];
        for off in find_all(b, PAT) {
            out.whitelist.insert(base_rva.wrapping_add(off.wrapping_add(10) as u32));
        }
    }

    {
        const PAT: &[u8] = &[0x49, 0x83, 0x7B, 0x10, 0x00, 0x4C, 0x8D, 0x1D];
        for off in find_all(b, PAT) {
            let mut setne = false;
            let end = (off + 36).min(b.len() - 4);
            for k in off..end {
                if b[k] == 0x41
                    && b[k + 1] == 0x0F
                    && b[k + 2] == 0x95
                    && b[k + 3] == 0x04
                    && b[k + 4] == 0x03
                {
                    setne = true;
                    break;
                }
            }
            if setne {
                out.console_check.insert(base_rva.wrapping_add(off as u32));
            }
        }
    }

    {
        const PAT: &[u8] = &[0xF2, 0x0F, 0x10, 0xE9, 0x66, 0x0F, 0x56, 0xE8, 0xFF, 0xD2];
        for off in find_all(b, PAT) {
            out.yara.insert(base_rva.wrapping_add(off.wrapping_add(8) as u32));
        }
    }

    {
        const PAT: &[u8] = &[
            0x31, 0xC0, 0x41, 0xFF, 0xD2, 0xC7, 0x85, 0x70, 0x10, 0x00, 0x00,
        ];
        for off in find_all(b, PAT) {
            out.procscan.insert(base_rva.wrapping_add(off.wrapping_add(2) as u32));
        }
    }

    {
        const PAT: &[u8] = &[
            0x48, 0x3B, 0xB5, 0x70, 0x10, 0x00, 0x00, 0x74, 0x04, 0x48, 0x83, 0xEC, 0x10,
        ];
        for off in find_all(b, PAT) {
            out.trampoline.insert(base_rva.wrapping_add(off.wrapping_add(7) as u32));
        }
    }

    if b.len() > 40 {
        for i in 0..b.len() - 40 {
            if (b[i] != 0x48 && b[i] != 0x4C)
                || b[i + 1] != 0x39
                || (b[i + 2] & 0xC7) != 0x85
            {
                continue;
            }
            let disp = i32::from_le_bytes([b[i + 3], b[i + 4], b[i + 5], b[i + 6]]);
            if disp != 0x1070 {
                continue;
            }
            let limit = (i + 40).min(b.len() - 2);
            for j in i + 7..limit {
                if b[j] == 0x0F && b[j + 1] == 0x85 {
                    out.integrity.insert(base_rva.wrapping_add(j as u32));
                    break;
                }
            }
        }
    }

    let tramp_set = out.trampoline.clone();
    if b.len() > 40 {
        for i in 16..b.len() - 24 {
            let op = b[i];
            if op != 0x74 && op != 0x75 {
                continue;
            }
            let disp = b[i + 1];
            if !matches!(disp, 1 | 2 | 4 | 0x0C | 0x11 | 0x12 | 0x13) {
                continue;
            }
            if !static_skip_ok(&b[i + 2..i + 2 + disp as usize]) {
                continue;
            }
            let rva = base_rva.wrapping_add(i as u32);
            if tramp_set.contains(&rva) {
                continue;
            }
            if b[i - 2] == 0x85 && b[i - 1] == 0xC0 {
                continue;
            }
            if (0xB8..=0xBF).contains(&b[i - 1]) {
                continue;
            }
            if b[i - 2] == 0x42 && b[i - 1] == 0x32 {
                continue;
            }
            if b[i - 2] == 0x44 && b[i - 1] == 0x00 {
                continue;
            }
            if b[i - 10] == 0xF7 && b[i - 9] == 0x85 && b[i - 12] != 0x81 {
                continue;
            }
            if b[i - 4] != 0x41
                && b[i - 3] == 0xF6
                && b[i - 2] == 0xC1
                && b[i - 1] == 0x01
            {
                continue;
            }
            if b[i - 13] == 0x49
                && b[i - 12] == 0xB8
                && b[i - 3] == 0x4C
                && b[i - 2] == 0x39
                && b[i - 1] == 0xC1
            {
                continue;
            }
            out.statics.insert(rva);
        }
    }

    out
}

pub fn extract_payload(input: &Path) -> Result<Payload, String> {
    let file = read_file(input)?;
    let pe = parse_pe(&file)?;

    if let Some(hypbyf) = find_section(&pe, ".hypbyf") {
        let mut base_rva = 0x60000u32;
        if let Some(hyphdr) = find_section(&pe, ".hyphdr") {
            let hdr_start = hyphdr.raw_pointer as usize;
            if hdr_start < file.len() {
                let hdr_size = (hyphdr.raw_size as usize).min(file.len() - hdr_start);
                if let Ok(embedded) = parse_pe(&file[hdr_start..hdr_start + hdr_size]) {
                    if let Some(byfron) = find_section(&embedded, ".byfron") {
                        base_rva = byfron.virtual_address;
                    }
                }
            }
        }
        if hypbyf.raw_pointer as usize >= file.len() {
            return Err(".hypbyf raw pointer is out of file bounds".to_string());
        }
        let start = hypbyf.raw_pointer as usize;
        let len = (hypbyf.raw_size as usize).min(file.len() - start);
        return Ok(Payload {
            bytes: file[start..start + len].to_vec(),
            base_rva,
            origin: "embedded .byfron from .hypbyf".to_string(),
        });
    }

    if let Some(byfron) = find_section(&pe, ".byfron") {
        if byfron.raw_pointer as usize >= file.len() {
            return Err(".byfron raw pointer is out of file bounds".to_string());
        }
        let start = byfron.raw_pointer as usize;
        let len = (byfron.raw_size as usize).min(file.len() - start);
        return Ok(Payload {
            bytes: file[start..start + len].to_vec(),
            base_rva: byfron.virtual_address,
            origin: ".byfron section".to_string(),
        });
    }

    Err("no .hypbyf or .byfron section found in input".to_string())
}

pub fn load_stock_byfron(path: &Path) -> Result<Payload, String> {
    let file = read_file(path)?;
    let pe = parse_pe(&file)?;
    let byfron = find_section(&pe, ".byfron").ok_or_else(|| "no .byfron section".to_string())?;
    if byfron.raw_size < 0x100000 {
        return Err(".byfron section is too small".to_string());
    }
    if byfron.raw_pointer as usize >= file.len() {
        return Err(".byfron raw pointer is out of bounds".to_string());
    }
    let start = byfron.raw_pointer as usize;
    let len = (byfron.raw_size as usize).min(file.len() - start);
    Ok(Payload {
        bytes: file[start..start + len].to_vec(),
        base_rva: byfron.virtual_address,
        origin: ".byfron section".to_string(),
    })
}

pub fn stock_candidates(input: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    fn add(out: &mut Vec<PathBuf>, p: PathBuf) {
        if !p.as_os_str().is_empty() && !out.contains(&p) {
            out.push(p);
        }
    }
    let dir = input.parent().unwrap_or_else(|| Path::new(""));
    let stem = input.file_stem().map(PathBuf::from).unwrap_or_default();
    add(&mut out, dir.join("RobloxPlayerBeta.dll"));
    add(&mut out, dir.join("RobloxPlayerBeta.stock.bak"));
    add(&mut out, dir.join(&stem).join("RobloxPlayerBeta.dll"));
    add(&mut out, dir.join(&stem).join("RobloxPlayerBeta.stock.bak"));
    if let Some(local) = env_var("LOCALAPPDATA") {
        let versions = local.join("Roblox").join("Versions");
        add(&mut out, versions.join(&stem).join("RobloxPlayerBeta.dll"));
        add(&mut out, versions.join(&stem).join("RobloxPlayerBeta.stock.bak"));
    }
    out
}

fn has_overlap(a: &BTreeSet<u32>, b: &BTreeSet<u32>) -> bool {
    a.iter().any(|x| b.contains(x))
}

pub fn recover_stock<F: FnMut(&str)>(
    input: &Path,
    result: &mut ScanSets,
    no_stock: bool,
    mut log: F,
) -> (Option<PathBuf>, usize) {
    let mut stock_path: Option<PathBuf> = None;
    let mut recovered = 0usize;
    if no_stock {
        log("[i] Stock recovery disabled (--no-stock)");
        return (stock_path, recovered);
    }
    for candidate in stock_candidates(input) {
        if !candidate.is_file() {
            continue;
        }
        let stock = match load_stock_byfron(&candidate) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let stock_scan = scan_payload(&stock.bytes, stock.base_rva);
        let mut overlap = 0usize;
        overlap += has_overlap(&result.cfg, &stock_scan.cfg) as usize;
        overlap += has_overlap(&result.remap, &stock_scan.remap) as usize;
        overlap += has_overlap(&result.external, &stock_scan.external) as usize;
        overlap += has_overlap(&result.loadlib, &stock_scan.loadlib) as usize;
        overlap += has_overlap(&result.sigcheck, &stock_scan.sigcheck) as usize;
        overlap += has_overlap(&result.ntsection, &stock_scan.ntsection) as usize;
        overlap += has_overlap(&result.whitelist, &stock_scan.whitelist) as usize;
        overlap += has_overlap(&result.console_check, &stock_scan.console_check) as usize;
        overlap += has_overlap(&result.yara, &stock_scan.yara) as usize;
        overlap += has_overlap(&result.procscan, &stock_scan.procscan) as usize;
        overlap += has_overlap(&result.trampoline, &stock_scan.trampoline) as usize;
        overlap += has_overlap(&result.integrity, &stock_scan.integrity) as usize;
        overlap += has_overlap(&result.statics, &stock_scan.statics) as usize;
        if overlap < 6 {
            continue;
        }
        recovered = result.merge_from(&stock_scan);
        stock_path = Some(candidate.clone());
        log(&format!("[+] Matching stock loader: {}", to_utf8(&candidate)));
        log(&format!(
            "[+] Recovered {} previously resolved site(s) from stock loader",
            recovered
        ));
        break;
    }
    if stock_path.is_none() {
        log("[i] No matching stock loader found; using embedded dump results only");
    }
    (stock_path, recovered)
}

fn hex_rva(rva: u32) -> String {
    format!("0x{:X}", rva)
}

fn hex16_in(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i].is_ascii_hexdigit() {
            let st = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - st >= 16 {
                return s.get(st..st + 16);
            }
        } else {
            i += 1;
        }
    }
    None
}

pub fn client_version(input: &Path, fallback: &str) -> String {
    if let Some(name) = input.file_name().and_then(|s| s.to_str()) {
        if let Some(h) = hex16_in(name) {
            return format!("version-{}", h);
        }
    }
    for anc in input.ancestors().skip(1) {
        if let Some(name) = anc.file_name().and_then(|s| s.to_str()) {
            if let Some(h) = hex16_in(name) {
                return format!("version-{}", h);
            }
        }
    }
    let fb = fallback.strip_prefix("version-").unwrap_or(fallback);
    format!("version-{}", fb)
}

fn push_rva_vec(os: &mut String, name: &str, sites: &BTreeSet<u32>) {
    if sites.is_empty() {
        os.push_str(&format!(
            "    inline const std::vector<uintptr_t> {} = {{}};\n",
            name
        ));
        return;
    }
    os.push_str(&format!(
        "    inline const std::vector<uintptr_t> {} = {{\n",
        name
    ));
    let vals: Vec<String> = sites.iter().map(|rva| hex_rva(*rva)).collect();
    for (i, chunk) in vals.chunks(10).enumerate() {
        os.push_str("        ");
        os.push_str(&chunk.join(", "));
        if (i + 1) * 10 < vals.len() {
            os.push(',');
        }
        os.push('\n');
    }
    os.push_str("    };\n");
}

fn push_bytes_vec(os: &mut String, name: &str, bytes: &[u8]) {
    let vals: Vec<String> = bytes.iter().map(|b| format!("0x{:02X}", b)).collect();
    os.push_str(&format!(
        "    inline const std::vector<uint8_t> {} = {{ {} }};\n",
        name,
        vals.join(", ")
    ));
}

fn build_header(s: &ScanSets, roblox_version: &str) -> String {
    let mut os = String::new();
    os.push_str("#pragma once\n\n");
    os.push_str("#include <cstdint>\n");
    os.push_str("#include <vector>\n\n");
    os.push_str("struct Patch {\n");
    os.push_str("    std::vector<uintptr_t> rvas;\n");
    os.push_str("    std::vector<uint8_t> bytes;\n");
    os.push_str("};\n\n");
    os.push_str("// All credits for the patches is from leaf\n\n");
    os.push_str("namespace Update {\n");
    os.push_str("    // Roblox client build these patches were made for. Bump this together with\n");
    os.push_str("    // the RVA blocks below; injection refuses to run on any other build.\n");
    os.push_str(&format!(
        "    inline constexpr const char* RobloxVersion = \"{}\";\n",
        roblox_version
    ));

    os.push_str("\n    // Control Flow Guard\n");
    push_rva_vec(&mut os, "cfg", &s.cfg);
    os.push_str("\n    // Remap Check\n");
    push_rva_vec(&mut os, "remap_patch", &s.remap);
    os.push_str("\n    // NtCreateThreadEx for External Checks\n");
    push_rva_vec(&mut os, "external_check", &s.external);
    os.push_str("\n    // LoadLibrary\n");
    push_rva_vec(&mut os, "dll_intercept", &s.loadlib);
    push_rva_vec(&mut os, "dll_sig_check", &s.sigcheck);
    push_rva_vec(&mut os, "nt_section_block", &s.ntsection);
    os.push_str("\n    // Whitelist Check\n");
    push_rva_vec(&mut os, "whitelist_check", &s.whitelist);
    os.push_str("\n    // Console Check\n");
    push_rva_vec(&mut os, "console_check", &s.console_check);
    os.push_str("\n    // Yara Caller\n");
    push_rva_vec(&mut os, "yara_caller", &s.yara);
    os.push_str("\n    // Process Scan\n");
    push_rva_vec(&mut os, "process_scan", &s.procscan);
    os.push_str("\n    // Trampolines Integrity Check\n");
    push_rva_vec(&mut os, "trampolines_check", &s.trampoline);
    os.push_str("\n    // Integrity Checks\n");
    push_rva_vec(&mut os, "nop_6bytes", &s.integrity);
    os.push_str("\n    // Static Checks\n");
    push_rva_vec(&mut os, "jmp_short_eb", &s.statics);

    os.push_str("\n    // Patch byte sets\n");
    push_bytes_vec(&mut os, "bytes_cfg", &[0xFF, 0xE0, 0xC3]);
    push_bytes_vec(&mut os, "bytes_jmp_far", &[0x90, 0xE9]);
    push_bytes_vec(&mut os, "bytes_xor_eax", &[0x31, 0xC0]);
    push_bytes_vec(&mut os, "bytes_ret", &[0xC3]);
    push_bytes_vec(
        &mut os,
        "bytes_sig_check",
        &[0x41, 0xB3, 0x01, 0x90, 0x90, 0x90, 0x90, 0x90],
    );
    push_bytes_vec(
        &mut os,
        "bytes_console_check",
        &[0x38, 0xC9, 0x90, 0x90, 0x90],
    );
    push_bytes_vec(&mut os, "bytes_nop_2b", &[0x90, 0x90]);
    push_bytes_vec(&mut os, "bytes_nop_3b", &[0x90, 0x90, 0x90]);
    push_bytes_vec(
        &mut os,
        "bytes_nop_6b",
        &[0x90, 0x90, 0x90, 0x90, 0x90, 0x90],
    );
    push_bytes_vec(&mut os, "bytes_jmp_short", &[0xEB]);
    os.push_str("}\n\n");

    os.push_str("inline std::vector<Patch> GetPatches() {\n");
    os.push_str("    return {\n");
    os.push_str("        { Update::cfg, Update::bytes_cfg },\n");
    os.push_str("        { Update::remap_patch, Update::bytes_jmp_far },\n");
    os.push_str("        { Update::external_check, Update::bytes_xor_eax },\n");
    os.push_str("        { Update::dll_intercept, Update::bytes_ret },\n");
    os.push_str("        { Update::dll_sig_check, Update::bytes_sig_check },\n");
    os.push_str("        { Update::nt_section_block, Update::bytes_jmp_far },\n");
    os.push_str("        { Update::whitelist_check, Update::bytes_jmp_far },\n");
    os.push_str("        { Update::console_check, Update::bytes_console_check },\n");
    os.push_str("        { Update::yara_caller, Update::bytes_nop_2b },\n");
    os.push_str("        { Update::process_scan, Update::bytes_nop_3b },\n");
    os.push_str("        { Update::trampolines_check, Update::bytes_jmp_short },\n");
    os.push_str("        { Update::nop_6bytes, Update::bytes_nop_6b },\n");
    os.push_str("        { Update::jmp_short_eb, Update::bytes_jmp_short }\n");
    os.push_str("    };\n");
    os.push_str("}\n");
    os
}

pub fn write_artifacts(
    out_dir: &Path,
    version: &str,
    roblox_version: &str,
    elapsed: f64,
    link: &str,
    banner: bool,
    result: &ScanSets,
) -> Result<PathBuf, String> {
    let body = build_header(result, roblox_version);
    let header = if banner {
        format!(
            "// Orion Dumper - {} - {} patches - {:.2}s | {}\n{}",
            version,
            result.total(),
            elapsed,
            link,
            body
        )
    } else {
        body
    };
    let hpp_path = out_dir.join("patches.h");
    fs::write(&hpp_path, header.as_bytes())
        .map_err(|e| format!("could not write {}: {}", hpp_path.display(), e))?;
    Ok(hpp_path)
}

pub fn write_outputs<F: FnMut(&str)>(
    cfg: RunConfig<'_>,
    mut log: F,
) -> Result<IntegrityInfo, String> {
    let payload = extract_payload(cfg.input)?;
    log(&format!(
        "[+] Payload: {} ({} bytes, base RVA {})",
        payload.origin,
        payload.bytes.len(),
        hex_rva(payload.base_rva)
    ));
    let mut result = scan_payload(&payload.bytes, payload.base_rva);
    log(&format!(
        "[+] Embedded dump scan: {} patches",
        result.total()
    ));
    let (_, recovered) =
        recover_stock(cfg.input, &mut result, cfg.no_stock, &mut log);
    let roblox_version = client_version(cfg.input, cfg.version);
    write_artifacts(
        cfg.out_dir,
        cfg.version,
        &roblox_version,
        cfg.elapsed,
        cfg.link,
        cfg.banner,
        &result,
    )?;
    Ok(IntegrityInfo {
        total: result.total(),
        recovered,
        payload_size: payload.bytes.len(),
        origin: payload.origin,
        categories: result.category_rows(),
    })
}

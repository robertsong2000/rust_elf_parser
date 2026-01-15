use crate::elf::ElfFile;

/// Relocation entry information
pub struct RelocationInfo {
    pub offset: u64,
    pub info: u64,
    pub rel_type: String,
    pub sym_value: u64,
    pub sym_name: String,
    pub addend: Option<i64>,
}

/// Relocation section
pub struct RelocationSection {
    pub name: String,
    pub relocations: Vec<RelocationInfo>,
}

pub fn parse_relocations(elf_file: &ElfFile) -> Vec<RelocationSection> {
    let mut sections = Vec::new();

    // Get machine type for relocation type interpretation
    let machine = elf_file.elf.header.e_machine;

    // Parse PLT relocations
    if !elf_file.elf.pltrelocs.is_empty() {
        let relocations: Vec<RelocationInfo> = elf_file
            .elf
            .pltrelocs
            .iter()
            .map(|rel| reloc_to_info(&rel, elf_file, machine))
            .collect();

        sections.push(RelocationSection {
            name: ".rela.plt".to_string(),
            relocations,
        });
    }

    // Parse dynamic relocations
    if !elf_file.elf.dynrelas.is_empty() {
        let relocations: Vec<RelocationInfo> = elf_file
            .elf
            .dynrelas
            .iter()
            .map(|rel| reloc_to_info(&rel, elf_file, machine))
            .collect();

        sections.push(RelocationSection {
            name: ".rela.dyn".to_string(),
            relocations,
        });
    }

    // Parse REL type dynamic relocations
    if !elf_file.elf.dynrels.is_empty() {
        let relocations: Vec<RelocationInfo> = elf_file
            .elf
            .dynrels
            .iter()
            .map(|rel| rel_to_info(&rel, elf_file, machine))
            .collect();

        sections.push(RelocationSection {
            name: ".rel.dyn".to_string(),
            relocations,
        });
    }

    // Parse section-based relocations
    for sh in &elf_file.elf.section_headers {
        let sh_type = sh.sh_type;
        if sh_type != goblin::elf::section_header::SHT_RELA
            && sh_type != goblin::elf::section_header::SHT_REL
        {
            continue;
        }

        let section_name = elf_file
            .elf
            .shdr_strtab
            .get_at(sh.sh_name)
            .unwrap_or("")
            .to_string();

        // Skip if already parsed as plt or dyn relocs
        if section_name == ".rela.plt"
            || section_name == ".rela.dyn"
            || section_name == ".rel.dyn"
            || section_name == ".rel.plt"
        {
            continue;
        }

        if let Some(relocs) = parse_section_relocs(elf_file, sh, machine) {
            if !relocs.is_empty() {
                sections.push(RelocationSection {
                    name: section_name,
                    relocations: relocs,
                });
            }
        }
    }

    sections
}

fn parse_section_relocs(
    elf_file: &ElfFile,
    sh: &goblin::elf::SectionHeader,
    machine: u16,
) -> Option<Vec<RelocationInfo>> {
    let data = elf_file.bytes();
    let start = sh.sh_offset as usize;
    let end = start + sh.sh_size as usize;

    if end > data.len() {
        return None;
    }

    let section_data = &data[start..end];
    let entry_size = sh.sh_entsize as usize;

    if entry_size == 0 {
        return None;
    }

    let mut relocations = Vec::new();

    if sh.sh_type == goblin::elf::section_header::SHT_RELA {
        // RELA entries
        let is_64 = elf_file.is_64bit();
        let le = elf_file.is_little_endian();

        let mut offset = 0;
        while offset + entry_size <= section_data.len() {
            let entry_data = &section_data[offset..offset + entry_size];
            if let Some(rel) = parse_rela_entry(entry_data, is_64, le, elf_file, machine) {
                relocations.push(rel);
            }
            offset += entry_size;
        }
    } else {
        // REL entries
        let is_64 = elf_file.is_64bit();
        let le = elf_file.is_little_endian();

        let mut offset = 0;
        while offset + entry_size <= section_data.len() {
            let entry_data = &section_data[offset..offset + entry_size];
            if let Some(rel) = parse_rel_entry(entry_data, is_64, le, elf_file, machine) {
                relocations.push(rel);
            }
            offset += entry_size;
        }
    }

    Some(relocations)
}

fn parse_rela_entry(
    data: &[u8],
    is_64: bool,
    le: bool,
    elf_file: &ElfFile,
    machine: u16,
) -> Option<RelocationInfo> {
    if is_64 {
        if data.len() < 24 {
            return None;
        }
        let r_offset = read_u64(data, 0, le);
        let r_info = read_u64(data, 8, le);
        let r_addend = read_i64(data, 16, le);

        let sym_idx = (r_info >> 32) as usize;
        let r_type = (r_info & 0xffffffff) as u32;

        let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

        Some(RelocationInfo {
            offset: r_offset,
            info: r_info,
            rel_type: reloc_type_to_str(r_type, machine),
            sym_value,
            sym_name,
            addend: Some(r_addend),
        })
    } else {
        if data.len() < 12 {
            return None;
        }
        let r_offset = read_u32(data, 0, le) as u64;
        let r_info = read_u32(data, 4, le) as u64;
        let r_addend = read_i32(data, 8, le) as i64;

        let sym_idx = (r_info >> 8) as usize;
        let r_type = (r_info & 0xff) as u32;

        let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

        Some(RelocationInfo {
            offset: r_offset,
            info: r_info,
            rel_type: reloc_type_to_str(r_type, machine),
            sym_value,
            sym_name,
            addend: Some(r_addend),
        })
    }
}

fn parse_rel_entry(
    data: &[u8],
    is_64: bool,
    le: bool,
    elf_file: &ElfFile,
    machine: u16,
) -> Option<RelocationInfo> {
    if is_64 {
        if data.len() < 16 {
            return None;
        }
        let r_offset = read_u64(data, 0, le);
        let r_info = read_u64(data, 8, le);

        let sym_idx = (r_info >> 32) as usize;
        let r_type = (r_info & 0xffffffff) as u32;

        let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

        Some(RelocationInfo {
            offset: r_offset,
            info: r_info,
            rel_type: reloc_type_to_str(r_type, machine),
            sym_value,
            sym_name,
            addend: None,
        })
    } else {
        if data.len() < 8 {
            return None;
        }
        let r_offset = read_u32(data, 0, le) as u64;
        let r_info = read_u32(data, 4, le) as u64;

        let sym_idx = (r_info >> 8) as usize;
        let r_type = (r_info & 0xff) as u32;

        let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

        Some(RelocationInfo {
            offset: r_offset,
            info: r_info,
            rel_type: reloc_type_to_str(r_type, machine),
            sym_value,
            sym_name,
            addend: None,
        })
    }
}

fn reloc_to_info(
    rel: &goblin::elf::reloc::Reloc,
    elf_file: &ElfFile,
    machine: u16,
) -> RelocationInfo {
    let sym_idx = rel.r_sym;
    let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

    let info = if elf_file.is_64bit() {
        ((sym_idx as u64) << 32) | (rel.r_type as u64)
    } else {
        ((sym_idx as u64) << 8) | (rel.r_type as u64)
    };

    RelocationInfo {
        offset: rel.r_offset,
        info,
        rel_type: reloc_type_to_str(rel.r_type, machine),
        sym_value,
        sym_name,
        addend: rel.r_addend,
    }
}

fn rel_to_info(
    rel: &goblin::elf::reloc::Reloc,
    elf_file: &ElfFile,
    machine: u16,
) -> RelocationInfo {
    let sym_idx = rel.r_sym;
    let (sym_value, sym_name) = get_symbol_info(elf_file, sym_idx);

    let info = if elf_file.is_64bit() {
        ((sym_idx as u64) << 32) | (rel.r_type as u64)
    } else {
        ((sym_idx as u64) << 8) | (rel.r_type as u64)
    };

    RelocationInfo {
        offset: rel.r_offset,
        info,
        rel_type: reloc_type_to_str(rel.r_type, machine),
        sym_value,
        sym_name,
        addend: None,
    }
}

fn get_symbol_info(elf_file: &ElfFile, sym_idx: usize) -> (u64, String) {
    // Try dynamic symbols first (most relocations reference these)
    if let Some(sym) = elf_file.elf.dynsyms.get(sym_idx) {
        let name = elf_file
            .elf
            .dynstrtab
            .get_at(sym.st_name)
            .unwrap_or("")
            .to_string();
        return (sym.st_value, name);
    }

    // Fall back to regular symbol table
    if let Some(sym) = elf_file.elf.syms.get(sym_idx) {
        let name = elf_file
            .elf
            .strtab
            .get_at(sym.st_name)
            .unwrap_or("")
            .to_string();
        return (sym.st_value, name);
    }

    (0, String::new())
}

fn reloc_type_to_str(r_type: u32, machine: u16) -> String {
    use goblin::elf::header::*;

    match machine {
        EM_X86_64 => x86_64_reloc_type(r_type),
        EM_386 => i386_reloc_type(r_type),
        EM_AARCH64 => aarch64_reloc_type(r_type),
        EM_ARM => arm_reloc_type(r_type),
        EM_RISCV => riscv_reloc_type(r_type),
        _ => format!("R_UNKNOWN_{}", r_type),
    }
}

fn x86_64_reloc_type(r_type: u32) -> String {
    match r_type {
        0 => "R_X86_64_NONE".to_string(),
        1 => "R_X86_64_64".to_string(),
        2 => "R_X86_64_PC32".to_string(),
        3 => "R_X86_64_GOT32".to_string(),
        4 => "R_X86_64_PLT32".to_string(),
        5 => "R_X86_64_COPY".to_string(),
        6 => "R_X86_64_GLOB_DAT".to_string(),
        7 => "R_X86_64_JUMP_SLOT".to_string(),
        8 => "R_X86_64_RELATIVE".to_string(),
        9 => "R_X86_64_GOTPCREL".to_string(),
        10 => "R_X86_64_32".to_string(),
        11 => "R_X86_64_32S".to_string(),
        12 => "R_X86_64_16".to_string(),
        13 => "R_X86_64_PC16".to_string(),
        14 => "R_X86_64_8".to_string(),
        15 => "R_X86_64_PC8".to_string(),
        16 => "R_X86_64_DTPMOD64".to_string(),
        17 => "R_X86_64_DTPOFF64".to_string(),
        18 => "R_X86_64_TPOFF64".to_string(),
        19 => "R_X86_64_TLSGD".to_string(),
        20 => "R_X86_64_TLSLD".to_string(),
        21 => "R_X86_64_DTPOFF32".to_string(),
        22 => "R_X86_64_GOTTPOFF".to_string(),
        23 => "R_X86_64_TPOFF32".to_string(),
        24 => "R_X86_64_PC64".to_string(),
        25 => "R_X86_64_GOTOFF64".to_string(),
        26 => "R_X86_64_GOTPC32".to_string(),
        37 => "R_X86_64_IRELATIVE".to_string(),
        _ => format!("R_X86_64_{}", r_type),
    }
}

fn i386_reloc_type(r_type: u32) -> String {
    match r_type {
        0 => "R_386_NONE".to_string(),
        1 => "R_386_32".to_string(),
        2 => "R_386_PC32".to_string(),
        3 => "R_386_GOT32".to_string(),
        4 => "R_386_PLT32".to_string(),
        5 => "R_386_COPY".to_string(),
        6 => "R_386_GLOB_DAT".to_string(),
        7 => "R_386_JMP_SLOT".to_string(),
        8 => "R_386_RELATIVE".to_string(),
        9 => "R_386_GOTOFF".to_string(),
        10 => "R_386_GOTPC".to_string(),
        42 => "R_386_IRELATIVE".to_string(),
        _ => format!("R_386_{}", r_type),
    }
}

fn aarch64_reloc_type(r_type: u32) -> String {
    match r_type {
        0 => "R_AARCH64_NONE".to_string(),
        257 => "R_AARCH64_ABS64".to_string(),
        258 => "R_AARCH64_ABS32".to_string(),
        259 => "R_AARCH64_ABS16".to_string(),
        260 => "R_AARCH64_PREL64".to_string(),
        261 => "R_AARCH64_PREL32".to_string(),
        262 => "R_AARCH64_PREL16".to_string(),
        1024 => "R_AARCH64_COPY".to_string(),
        1025 => "R_AARCH64_GLOB_DAT".to_string(),
        1026 => "R_AARCH64_JUMP_SLOT".to_string(),
        1027 => "R_AARCH64_RELATIVE".to_string(),
        1028 => "R_AARCH64_TLS_DTPREL64".to_string(),
        1029 => "R_AARCH64_TLS_DTPMOD64".to_string(),
        1030 => "R_AARCH64_TLS_TPREL64".to_string(),
        1031 => "R_AARCH64_TLSDESC".to_string(),
        1032 => "R_AARCH64_IRELATIVE".to_string(),
        _ => format!("R_AARCH64_{}", r_type),
    }
}

fn arm_reloc_type(r_type: u32) -> String {
    match r_type {
        0 => "R_ARM_NONE".to_string(),
        2 => "R_ARM_ABS32".to_string(),
        3 => "R_ARM_REL32".to_string(),
        20 => "R_ARM_COPY".to_string(),
        21 => "R_ARM_GLOB_DAT".to_string(),
        22 => "R_ARM_JUMP_SLOT".to_string(),
        23 => "R_ARM_RELATIVE".to_string(),
        160 => "R_ARM_IRELATIVE".to_string(),
        _ => format!("R_ARM_{}", r_type),
    }
}

fn riscv_reloc_type(r_type: u32) -> String {
    match r_type {
        0 => "R_RISCV_NONE".to_string(),
        1 => "R_RISCV_32".to_string(),
        2 => "R_RISCV_64".to_string(),
        3 => "R_RISCV_RELATIVE".to_string(),
        4 => "R_RISCV_COPY".to_string(),
        5 => "R_RISCV_JUMP_SLOT".to_string(),
        58 => "R_RISCV_IRELATIVE".to_string(),
        _ => format!("R_RISCV_{}", r_type),
    }
}

// Helper functions for reading bytes
fn read_u32(data: &[u8], offset: usize, le: bool) -> u32 {
    let bytes: [u8; 4] = data[offset..offset + 4].try_into().unwrap_or([0; 4]);
    if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

fn read_u64(data: &[u8], offset: usize, le: bool) -> u64 {
    let bytes: [u8; 8] = data[offset..offset + 8].try_into().unwrap_or([0; 8]);
    if le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    }
}

fn read_i32(data: &[u8], offset: usize, le: bool) -> i32 {
    let bytes: [u8; 4] = data[offset..offset + 4].try_into().unwrap_or([0; 4]);
    if le {
        i32::from_le_bytes(bytes)
    } else {
        i32::from_be_bytes(bytes)
    }
}

fn read_i64(data: &[u8], offset: usize, le: bool) -> i64 {
    let bytes: [u8; 8] = data[offset..offset + 8].try_into().unwrap_or([0; 8]);
    if le {
        i64::from_le_bytes(bytes)
    } else {
        i64::from_be_bytes(bytes)
    }
}

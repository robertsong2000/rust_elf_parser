use crate::elf::ElfFile;
use goblin::elf::section_header::{SHT_GNU_VERDEF, SHT_GNU_VERNEED, SHT_GNU_VERSYM};

/// Version requirement entry
pub struct VersionNeed {
    pub file: String,
    pub version: u16,
    pub entries: Vec<VersionNeedEntry>,
}

pub struct VersionNeedEntry {
    pub name: String,
    pub version: u16,
    pub flags: u16,
}

/// Version definition entry
pub struct VersionDef {
    pub version: u16,
    pub flags: u16,
    pub index: u16,
    pub names: Vec<String>,
}

/// Symbol version information
pub struct SymbolVersion {
    pub symbol_index: usize,
    pub symbol_name: String,
    pub version: String,
    pub version_index: u16,
    pub hidden: bool,
}

pub struct VersionInfo {
    pub needs: Vec<VersionNeed>,
    pub defs: Vec<VersionDef>,
    pub symbols: Vec<SymbolVersion>,
}

pub fn parse_version_info(elf_file: &ElfFile) -> VersionInfo {
    let needs = parse_version_needs(elf_file);
    let defs = parse_version_defs(elf_file);
    let symbols = parse_version_symbols(elf_file, &defs, &needs);

    VersionInfo {
        needs,
        defs,
        symbols,
    }
}

fn parse_version_needs(elf_file: &ElfFile) -> Vec<VersionNeed> {
    let mut needs = Vec::new();
    let data = elf_file.bytes();
    let le = elf_file.is_little_endian();

    // Find .gnu.version_r section
    let verneed_sh = elf_file
        .elf
        .section_headers
        .iter()
        .find(|sh| sh.sh_type == SHT_GNU_VERNEED);

    let verneed_sh = match verneed_sh {
        Some(sh) => sh,
        None => return needs,
    };

    let start = verneed_sh.sh_offset as usize;
    let size = verneed_sh.sh_size as usize;

    if start + size > data.len() {
        return needs;
    }

    let section_data = &data[start..start + size];
    let mut offset = 0;

    while offset < section_data.len() {
        if offset + 16 > section_data.len() {
            break;
        }

        let vn_version = read_u16(section_data, offset, le);
        let vn_cnt = read_u16(section_data, offset + 2, le);
        let vn_file = read_u32(section_data, offset + 4, le);
        let vn_aux = read_u32(section_data, offset + 8, le);
        let vn_next = read_u32(section_data, offset + 12, le);

        if vn_version != 1 {
            break;
        }

        let file_name = elf_file
            .elf
            .dynstrtab
            .get_at(vn_file as usize)
            .unwrap_or("")
            .to_string();

        let mut entries = Vec::new();
        let mut aux_offset = offset + vn_aux as usize;

        for _ in 0..vn_cnt {
            if aux_offset + 16 > section_data.len() {
                break;
            }

            let vna_hash = read_u32(section_data, aux_offset, le);
            let vna_flags = read_u16(section_data, aux_offset + 4, le);
            let vna_other = read_u16(section_data, aux_offset + 6, le);
            let vna_name = read_u32(section_data, aux_offset + 8, le);
            let vna_next = read_u32(section_data, aux_offset + 12, le);

            let _ = vna_hash; // Suppress unused warning

            let name = elf_file
                .elf
                .dynstrtab
                .get_at(vna_name as usize)
                .unwrap_or("")
                .to_string();

            entries.push(VersionNeedEntry {
                name,
                version: vna_other,
                flags: vna_flags,
            });

            if vna_next == 0 {
                break;
            }
            aux_offset += vna_next as usize;
        }

        needs.push(VersionNeed {
            file: file_name,
            version: vn_version,
            entries,
        });

        if vn_next == 0 {
            break;
        }
        offset += vn_next as usize;
    }

    needs
}

fn parse_version_defs(elf_file: &ElfFile) -> Vec<VersionDef> {
    let mut defs = Vec::new();
    let data = elf_file.bytes();
    let le = elf_file.is_little_endian();

    // Find .gnu.version_d section
    let verdef_sh = elf_file
        .elf
        .section_headers
        .iter()
        .find(|sh| sh.sh_type == SHT_GNU_VERDEF);

    let verdef_sh = match verdef_sh {
        Some(sh) => sh,
        None => return defs,
    };

    let start = verdef_sh.sh_offset as usize;
    let size = verdef_sh.sh_size as usize;

    if start + size > data.len() {
        return defs;
    }

    let section_data = &data[start..start + size];
    let mut offset = 0;

    while offset < section_data.len() {
        if offset + 20 > section_data.len() {
            break;
        }

        let vd_version = read_u16(section_data, offset, le);
        let vd_flags = read_u16(section_data, offset + 2, le);
        let vd_ndx = read_u16(section_data, offset + 4, le);
        let vd_cnt = read_u16(section_data, offset + 6, le);
        let _vd_hash = read_u32(section_data, offset + 8, le);
        let vd_aux = read_u32(section_data, offset + 12, le);
        let vd_next = read_u32(section_data, offset + 16, le);

        if vd_version != 1 {
            break;
        }

        let mut names = Vec::new();
        let mut aux_offset = offset + vd_aux as usize;

        for _ in 0..vd_cnt {
            if aux_offset + 8 > section_data.len() {
                break;
            }

            let vda_name = read_u32(section_data, aux_offset, le);
            let vda_next = read_u32(section_data, aux_offset + 4, le);

            let name = elf_file
                .elf
                .dynstrtab
                .get_at(vda_name as usize)
                .unwrap_or("")
                .to_string();

            names.push(name);

            if vda_next == 0 {
                break;
            }
            aux_offset += vda_next as usize;
        }

        defs.push(VersionDef {
            version: vd_version,
            flags: vd_flags,
            index: vd_ndx,
            names,
        });

        if vd_next == 0 {
            break;
        }
        offset += vd_next as usize;
    }

    defs
}

fn parse_version_symbols(
    elf_file: &ElfFile,
    defs: &[VersionDef],
    needs: &[VersionNeed],
) -> Vec<SymbolVersion> {
    let mut symbols = Vec::new();
    let data = elf_file.bytes();
    let le = elf_file.is_little_endian();

    // Find .gnu.version section
    let versym_sh = elf_file
        .elf
        .section_headers
        .iter()
        .find(|sh| sh.sh_type == SHT_GNU_VERSYM);

    let versym_sh = match versym_sh {
        Some(sh) => sh,
        None => return symbols,
    };

    let start = versym_sh.sh_offset as usize;
    let size = versym_sh.sh_size as usize;

    if start + size > data.len() {
        return symbols;
    }

    let section_data = &data[start..start + size];
    let num_entries = size / 2;

    for i in 0..num_entries {
        let offset = i * 2;
        if offset + 2 > section_data.len() {
            break;
        }

        let vs = read_u16(section_data, offset, le);
        let hidden = (vs & 0x8000) != 0;
        let version_index = vs & 0x7fff;

        let symbol_name = if i < elf_file.elf.dynsyms.len() {
            let sym = &elf_file.elf.dynsyms.get(i);
            match sym {
                Some(s) => elf_file
                    .elf
                    .dynstrtab
                    .get_at(s.st_name)
                    .unwrap_or("")
                    .to_string(),
                None => String::new(),
            }
        } else {
            String::new()
        };

        let version = get_version_name(version_index, defs, needs);

        symbols.push(SymbolVersion {
            symbol_index: i,
            symbol_name,
            version,
            version_index,
            hidden,
        });
    }

    symbols
}

fn get_version_name(index: u16, defs: &[VersionDef], needs: &[VersionNeed]) -> String {
    match index {
        0 => "*local*".to_string(),
        1 => "*global*".to_string(),
        _ => {
            // Check definitions first
            for def in defs {
                if def.index == index {
                    return def.names.first().cloned().unwrap_or_default();
                }
            }

            // Then check needs
            for need in needs {
                for entry in &need.entries {
                    if entry.version == index {
                        return format!("{} ({})", entry.name, need.file);
                    }
                }
            }

            format!("({})", index)
        }
    }
}

fn read_u16(data: &[u8], offset: usize, le: bool) -> u16 {
    if offset + 2 > data.len() {
        return 0;
    }
    let bytes: [u8; 2] = data[offset..offset + 2].try_into().unwrap_or([0; 2]);
    if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    }
}

fn read_u32(data: &[u8], offset: usize, le: bool) -> u32 {
    if offset + 4 > data.len() {
        return 0;
    }
    let bytes: [u8; 4] = data[offset..offset + 4].try_into().unwrap_or([0; 4]);
    if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

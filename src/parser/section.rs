use crate::elf::ElfFile;
use goblin::elf::section_header::*;

/// Section header information
pub struct SectionHeaderInfo {
    pub index: usize,
    pub name: String,
    pub sh_type: String,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub entsize: u64,
    pub flags: String,
    pub flags_raw: u64,
    pub link: u32,
    pub info: u32,
    pub addralign: u64,
}

pub fn parse_section_headers(elf_file: &ElfFile) -> Vec<SectionHeaderInfo> {
    elf_file
        .elf
        .section_headers
        .iter()
        .enumerate()
        .map(|(idx, sh)| {
            let name = elf_file
                .elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .unwrap_or("")
                .to_string();

            SectionHeaderInfo {
                index: idx,
                name,
                sh_type: section_type_to_str(sh.sh_type),
                addr: sh.sh_addr,
                offset: sh.sh_offset,
                size: sh.sh_size,
                entsize: sh.sh_entsize,
                flags: section_flags_to_str(sh.sh_flags),
                flags_raw: sh.sh_flags,
                link: sh.sh_link,
                info: sh.sh_info,
                addralign: sh.sh_addralign,
            }
        })
        .collect()
}

fn section_type_to_str(sh_type: u32) -> String {
    match sh_type {
        SHT_NULL => "NULL".to_string(),
        SHT_PROGBITS => "PROGBITS".to_string(),
        SHT_SYMTAB => "SYMTAB".to_string(),
        SHT_STRTAB => "STRTAB".to_string(),
        SHT_RELA => "RELA".to_string(),
        SHT_HASH => "HASH".to_string(),
        SHT_DYNAMIC => "DYNAMIC".to_string(),
        SHT_NOTE => "NOTE".to_string(),
        SHT_NOBITS => "NOBITS".to_string(),
        SHT_REL => "REL".to_string(),
        SHT_SHLIB => "SHLIB".to_string(),
        SHT_DYNSYM => "DYNSYM".to_string(),
        SHT_INIT_ARRAY => "INIT_ARRAY".to_string(),
        SHT_FINI_ARRAY => "FINI_ARRAY".to_string(),
        SHT_PREINIT_ARRAY => "PREINIT_ARRAY".to_string(),
        SHT_GROUP => "GROUP".to_string(),
        SHT_SYMTAB_SHNDX => "SYMTAB_SHNDX".to_string(),
        SHT_GNU_HASH => "GNU_HASH".to_string(),
        SHT_GNU_VERDEF => "VERDEF".to_string(),
        SHT_GNU_VERNEED => "VERNEED".to_string(),
        SHT_GNU_VERSYM => "VERSYM".to_string(),
        _ if sh_type >= SHT_LOOS && sh_type <= SHT_HIOS => {
            format!("LOOS+{:#x}", sh_type - SHT_LOOS)
        }
        _ if sh_type >= SHT_LOPROC && sh_type <= SHT_HIPROC => {
            format!("LOPROC+{:#x}", sh_type - SHT_LOPROC)
        }
        _ if sh_type >= SHT_LOUSER && sh_type <= SHT_HIUSER => {
            format!("LOUSER+{:#x}", sh_type - SHT_LOUSER)
        }
        _ => format!("Unknown ({:#x})", sh_type),
    }
}

fn section_flags_to_str(flags: u64) -> String {
    let mut s = String::new();
    if flags & SHF_WRITE as u64 != 0 {
        s.push('W');
    }
    if flags & SHF_ALLOC as u64 != 0 {
        s.push('A');
    }
    if flags & SHF_EXECINSTR as u64 != 0 {
        s.push('X');
    }
    if flags & SHF_MERGE as u64 != 0 {
        s.push('M');
    }
    if flags & SHF_STRINGS as u64 != 0 {
        s.push('S');
    }
    if flags & SHF_INFO_LINK as u64 != 0 {
        s.push('I');
    }
    if flags & SHF_LINK_ORDER as u64 != 0 {
        s.push('L');
    }
    if flags & SHF_OS_NONCONFORMING as u64 != 0 {
        s.push('O');
    }
    if flags & SHF_GROUP as u64 != 0 {
        s.push('G');
    }
    if flags & SHF_TLS as u64 != 0 {
        s.push('T');
    }
    if flags & SHF_COMPRESSED as u64 != 0 {
        s.push('C');
    }
    if flags & SHF_EXCLUDE as u64 != 0 {
        s.push('E');
    }
    s
}

/// Get flags legend for display
pub fn get_flags_legend() -> &'static str {
    "Key to Flags:
  W (write), A (alloc), X (execute), M (merge), S (strings), I (info),
  L (link order), O (extra OS processing required), G (group), T (TLS),
  C (compressed), E (exclude)"
}

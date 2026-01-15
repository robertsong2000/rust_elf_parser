use crate::elf::ElfFile;
use goblin::elf::dynamic::*;

/// Dynamic entry information
pub struct DynamicInfo {
    pub tag: String,
    pub tag_value: u64,
    pub value: String,
}

pub fn parse_dynamic(elf_file: &ElfFile) -> Vec<DynamicInfo> {
    let dynamic = match &elf_file.elf.dynamic {
        Some(d) => d,
        None => return Vec::new(),
    };

    dynamic
        .dyns
        .iter()
        .map(|dyn_entry| {
            let tag_value = dyn_entry.d_tag;
            let tag = dynamic_tag_to_str(tag_value);
            let value = format_dynamic_value(dyn_entry, elf_file);

            DynamicInfo {
                tag,
                tag_value,
                value,
            }
        })
        .collect()
}

fn dynamic_tag_to_str(tag: u64) -> String {
    // Use explicit numeric values to avoid goblin constant conflicts
    match tag {
        0 => "NULL".to_string(),             // DT_NULL
        1 => "NEEDED".to_string(),           // DT_NEEDED
        2 => "PLTRELSZ".to_string(),         // DT_PLTRELSZ
        3 => "PLTGOT".to_string(),           // DT_PLTGOT
        4 => "HASH".to_string(),             // DT_HASH
        5 => "STRTAB".to_string(),           // DT_STRTAB
        6 => "SYMTAB".to_string(),           // DT_SYMTAB
        7 => "RELA".to_string(),             // DT_RELA
        8 => "RELASZ".to_string(),           // DT_RELASZ
        9 => "RELAENT".to_string(),          // DT_RELAENT
        10 => "STRSZ".to_string(),           // DT_STRSZ
        11 => "SYMENT".to_string(),          // DT_SYMENT
        12 => "INIT".to_string(),            // DT_INIT
        13 => "FINI".to_string(),            // DT_FINI
        14 => "SONAME".to_string(),          // DT_SONAME
        15 => "RPATH".to_string(),           // DT_RPATH
        16 => "SYMBOLIC".to_string(),        // DT_SYMBOLIC
        17 => "REL".to_string(),             // DT_REL
        18 => "RELSZ".to_string(),           // DT_RELSZ
        19 => "RELENT".to_string(),          // DT_RELENT
        20 => "PLTREL".to_string(),          // DT_PLTREL
        21 => "DEBUG".to_string(),           // DT_DEBUG
        22 => "TEXTREL".to_string(),         // DT_TEXTREL
        23 => "JMPREL".to_string(),          // DT_JMPREL
        24 => "BIND_NOW".to_string(),        // DT_BIND_NOW
        25 => "INIT_ARRAY".to_string(),      // DT_INIT_ARRAY
        26 => "FINI_ARRAY".to_string(),      // DT_FINI_ARRAY
        27 => "INIT_ARRAYSZ".to_string(),    // DT_INIT_ARRAYSZ
        28 => "FINI_ARRAYSZ".to_string(),    // DT_FINI_ARRAYSZ
        29 => "RUNPATH".to_string(),         // DT_RUNPATH
        30 => "FLAGS".to_string(),           // DT_FLAGS
        32 => "PREINIT_ARRAY".to_string(),   // DT_PREINIT_ARRAY
        33 => "PREINIT_ARRAYSZ".to_string(), // DT_PREINIT_ARRAYSZ
        34 => "SYMTAB_SHNDX".to_string(),    // DT_SYMTAB_SHNDX
        // GNU extensions
        0x6ffffef5 => "GNU_HASH".to_string(),
        0x6ffffff9 => "RELACOUNT".to_string(),
        0x6ffffffa => "RELCOUNT".to_string(),
        0x6ffffffb => "FLAGS_1".to_string(),
        0x6ffffff0 => "VERSYM".to_string(),
        0x6ffffffc => "VERDEF".to_string(),
        0x6ffffffd => "VERDEFNUM".to_string(),
        0x6ffffffe => "VERNEED".to_string(),
        0x6fffffff => "VERNEEDNUM".to_string(),
        _ if tag >= 0x6000000d && tag <= 0x6fffffff => format!("LOOS+{:#x}", tag - 0x6000000d),
        _ if tag >= 0x70000000 && tag <= 0x7fffffff => format!("LOPROC+{:#x}", tag - 0x70000000),
        _ => format!("Unknown ({:#x})", tag),
    }
}

fn format_dynamic_value(dyn_entry: &goblin::elf::dynamic::Dyn, elf_file: &ElfFile) -> String {
    let val = dyn_entry.d_val;
    let tag = dyn_entry.d_tag;

    match tag {
        DT_NEEDED | DT_SONAME | DT_RPATH | DT_RUNPATH => {
            // These reference strings in dynstrtab
            let name = elf_file
                .elf
                .dynstrtab
                .get_at(val as usize)
                .unwrap_or("<unknown>");
            format!("Shared library: [{}]", name)
        }
        DT_INIT | DT_FINI | DT_PLTGOT | DT_HASH | DT_STRTAB | DT_SYMTAB | DT_RELA | DT_REL
        | DT_JMPREL | DT_INIT_ARRAY | DT_FINI_ARRAY | DT_PREINIT_ARRAY | DT_DEBUG => {
            // Address values
            format!("{:#x}", val)
        }
        0x6ffffef5 | 0x6ffffff0 | 0x6ffffffc | 0x6ffffffe => {
            // GNU_HASH, VERSYM, VERDEF, VERNEED - address values
            format!("{:#x}", val)
        }
        DT_PLTRELSZ | DT_RELASZ | DT_RELAENT | DT_STRSZ | DT_SYMENT | DT_RELSZ | DT_RELENT
        | DT_INIT_ARRAYSZ | DT_FINI_ARRAYSZ | DT_PREINIT_ARRAYSZ => {
            // Size values in bytes
            format!("{} (bytes)", val)
        }
        0x6ffffff9 | 0x6ffffffa | 0x6ffffffd | 0x6fffffff => {
            // RELACOUNT, RELCOUNT, VERDEFNUM, VERNEEDNUM - count values
            format!("{}", val)
        }
        DT_PLTREL => {
            // Relocation type
            if val == DT_RELA {
                "RELA".to_string()
            } else if val == DT_REL {
                "REL".to_string()
            } else {
                format!("{}", val)
            }
        }
        DT_FLAGS => format_dt_flags(val),
        0x6ffffffb => format_dt_flags_1(val), // FLAGS_1
        DT_NULL => "".to_string(),
        _ => format!("{:#x}", val),
    }
}

fn format_dt_flags(flags: u64) -> String {
    let mut parts = Vec::new();

    if flags & DF_ORIGIN != 0 {
        parts.push("ORIGIN");
    }
    if flags & DF_SYMBOLIC != 0 {
        parts.push("SYMBOLIC");
    }
    if flags & DF_TEXTREL != 0 {
        parts.push("TEXTREL");
    }
    if flags & DF_BIND_NOW != 0 {
        parts.push("BIND_NOW");
    }
    if flags & DF_STATIC_TLS != 0 {
        parts.push("STATIC_TLS");
    }

    if parts.is_empty() {
        format!("{:#x}", flags)
    } else {
        parts.join(" ")
    }
}

fn format_dt_flags_1(flags: u64) -> String {
    let mut parts = Vec::new();

    if flags & DF_1_NOW != 0 {
        parts.push("NOW");
    }
    if flags & DF_1_GLOBAL != 0 {
        parts.push("GLOBAL");
    }
    if flags & DF_1_GROUP != 0 {
        parts.push("GROUP");
    }
    if flags & DF_1_NODELETE != 0 {
        parts.push("NODELETE");
    }
    if flags & DF_1_LOADFLTR != 0 {
        parts.push("LOADFLTR");
    }
    if flags & DF_1_INITFIRST != 0 {
        parts.push("INITFIRST");
    }
    if flags & DF_1_NOOPEN != 0 {
        parts.push("NOOPEN");
    }
    if flags & DF_1_ORIGIN != 0 {
        parts.push("ORIGIN");
    }
    if flags & DF_1_DIRECT != 0 {
        parts.push("DIRECT");
    }
    if flags & DF_1_INTERPOSE != 0 {
        parts.push("INTERPOSE");
    }
    if flags & DF_1_NODEFLIB != 0 {
        parts.push("NODEFLIB");
    }
    if flags & DF_1_NODUMP != 0 {
        parts.push("NODUMP");
    }
    if flags & DF_1_CONFALT != 0 {
        parts.push("CONFALT");
    }
    if flags & DF_1_ENDFILTEE != 0 {
        parts.push("ENDFILTEE");
    }
    if flags & DF_1_DISPRELDNE != 0 {
        parts.push("DISPRELDNE");
    }
    if flags & DF_1_DISPRELPND != 0 {
        parts.push("DISPRELPND");
    }
    if flags & DF_1_PIE != 0 {
        parts.push("PIE");
    }

    if parts.is_empty() {
        format!("{:#x}", flags)
    } else {
        format!("Flags: {}", parts.join(" "))
    }
}

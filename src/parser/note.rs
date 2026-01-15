use crate::elf::ElfFile;
use goblin::elf::program_header::PT_NOTE;

/// Note entry information
pub struct NoteInfo {
    pub owner: String,
    pub note_type: String,
    pub description: String,
}

/// Note section
pub struct NoteSection {
    pub name: String,
    pub notes: Vec<NoteInfo>,
}

pub fn parse_notes(elf_file: &ElfFile) -> Vec<NoteSection> {
    let mut sections = Vec::new();
    let data = elf_file.bytes();
    let is_64 = elf_file.is_64bit();
    let le = elf_file.is_little_endian();

    // Parse notes from PT_NOTE segments
    for (idx, ph) in elf_file.elf.program_headers.iter().enumerate() {
        if ph.p_type != PT_NOTE {
            continue;
        }

        let start = ph.p_offset as usize;
        let size = ph.p_filesz as usize;

        if start + size > data.len() {
            continue;
        }

        let note_data = &data[start..start + size];
        let notes = parse_note_data(note_data, is_64, le);

        if !notes.is_empty() {
            sections.push(NoteSection {
                name: format!("PT_NOTE segment {}", idx),
                notes,
            });
        }
    }

    // Parse notes from NOTE sections
    for sh in &elf_file.elf.section_headers {
        if sh.sh_type != goblin::elf::section_header::SHT_NOTE {
            continue;
        }

        let section_name = elf_file
            .elf
            .shdr_strtab
            .get_at(sh.sh_name)
            .unwrap_or("")
            .to_string();

        let start = sh.sh_offset as usize;
        let size = sh.sh_size as usize;

        if start + size > data.len() {
            continue;
        }

        let note_data = &data[start..start + size];
        let notes = parse_note_data(note_data, is_64, le);

        if !notes.is_empty() {
            sections.push(NoteSection {
                name: section_name,
                notes,
            });
        }
    }

    sections
}

fn parse_note_data(data: &[u8], _is_64: bool, le: bool) -> Vec<NoteInfo> {
    let mut notes = Vec::new();
    let mut offset = 0;

    while offset + 12 <= data.len() {
        // Read note header (always 32-bit values)
        let namesz = read_u32(data, offset, le) as usize;
        let descsz = read_u32(data, offset + 4, le) as usize;
        let note_type = read_u32(data, offset + 8, le);

        offset += 12;

        // Read name (aligned to 4 bytes)
        let name_end = offset + namesz;
        if name_end > data.len() {
            break;
        }

        let owner = if namesz > 0 {
            let name_data = &data[offset..name_end];
            // Remove null terminator if present
            let name_len = name_data.iter().position(|&b| b == 0).unwrap_or(namesz);
            String::from_utf8_lossy(&name_data[..name_len]).to_string()
        } else {
            String::new()
        };

        offset = align_up(name_end, 4);

        // Read description (aligned to 4 bytes)
        let desc_end = offset + descsz;
        if desc_end > data.len() {
            break;
        }

        let description = if descsz > 0 {
            let desc_data = &data[offset..desc_end];
            format_note_description(&owner, note_type, desc_data)
        } else {
            String::new()
        };

        offset = align_up(desc_end, 4);

        notes.push(NoteInfo {
            owner: owner.clone(),
            note_type: note_type_to_str(&owner, note_type),
            description,
        });
    }

    notes
}

fn note_type_to_str(owner: &str, note_type: u32) -> String {
    match owner {
        "GNU" => gnu_note_type(note_type),
        "Linux" | "LINUX" => linux_note_type(note_type),
        "FreeBSD" => freebsd_note_type(note_type),
        "CORE" | "core" => core_note_type(note_type),
        _ => format!("Unknown (0x{:x})", note_type),
    }
}

fn gnu_note_type(note_type: u32) -> String {
    match note_type {
        1 => "NT_GNU_ABI_TAG".to_string(),
        2 => "NT_GNU_HWCAP".to_string(),
        3 => "NT_GNU_BUILD_ID".to_string(),
        4 => "NT_GNU_GOLD_VERSION".to_string(),
        5 => "NT_GNU_PROPERTY_TYPE_0".to_string(),
        _ => format!("Unknown GNU note (0x{:x})", note_type),
    }
}

fn linux_note_type(note_type: u32) -> String {
    match note_type {
        0x100 => "NT_LINUX_AUXV".to_string(),
        _ => format!("Unknown Linux note (0x{:x})", note_type),
    }
}

fn freebsd_note_type(note_type: u32) -> String {
    match note_type {
        1 => "NT_FREEBSD_ABI_TAG".to_string(),
        2 => "NT_FREEBSD_NOINIT_TAG".to_string(),
        3 => "NT_FREEBSD_ARCH_TAG".to_string(),
        4 => "NT_FREEBSD_FEATURE_CTL".to_string(),
        _ => format!("Unknown FreeBSD note (0x{:x})", note_type),
    }
}

fn core_note_type(note_type: u32) -> String {
    match note_type {
        1 => "NT_PRSTATUS".to_string(),
        2 => "NT_FPREGSET".to_string(),
        3 => "NT_PRPSINFO".to_string(),
        4 => "NT_TASKSTRUCT".to_string(),
        6 => "NT_AUXV".to_string(),
        0x46494c45 => "NT_FILE".to_string(),
        0x53494749 => "NT_SIGINFO".to_string(),
        _ => format!("Unknown core note (0x{:x})", note_type),
    }
}

fn format_note_description(owner: &str, note_type: u32, data: &[u8]) -> String {
    match (owner, note_type) {
        ("GNU", 3) => {
            // Build ID
            let hex: String = data.iter().map(|b| format!("{:02x}", b)).collect();
            format!("Build ID: {}", hex)
        }
        ("GNU", 1) if data.len() >= 16 => {
            // ABI tag
            let os = read_u32(data, 0, true);
            let major = read_u32(data, 4, true);
            let minor = read_u32(data, 8, true);
            let patch = read_u32(data, 12, true);

            let os_name = match os {
                0 => "Linux",
                1 => "Hurd",
                2 => "Solaris",
                3 => "FreeBSD",
                4 => "NetBSD",
                5 => "Syllable",
                _ => "Unknown",
            };

            format!("OS: {}, ABI: {}.{}.{}", os_name, major, minor, patch)
        }
        ("GNU", 5) => {
            // GNU property
            format!("property data ({} bytes)", data.len())
        }
        _ => {
            // Generic hex dump for unknown types
            if data.len() <= 32 {
                let hex: String = data.iter().map(|b| format!("{:02x}", b)).collect();
                format!("data: {}", hex)
            } else {
                format!("data ({} bytes)", data.len())
            }
        }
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

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

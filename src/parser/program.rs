use crate::elf::ElfFile;
use goblin::elf::program_header::*;

/// Program header information
pub struct ProgramHeaderInfo {
    pub ph_type: String,
    pub offset: u64,
    pub vaddr: u64,
    pub paddr: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub flags: String,
    pub align: u64,
}

/// Section to segment mapping
pub struct SegmentMapping {
    pub segment_index: usize,
    pub segment_type: String,
    pub sections: Vec<String>,
}

pub fn parse_program_headers(elf_file: &ElfFile) -> Vec<ProgramHeaderInfo> {
    elf_file
        .elf
        .program_headers
        .iter()
        .map(|ph| ProgramHeaderInfo {
            ph_type: ph_type_to_str(ph.p_type),
            offset: ph.p_offset,
            vaddr: ph.p_vaddr,
            paddr: ph.p_paddr,
            filesz: ph.p_filesz,
            memsz: ph.p_memsz,
            flags: flags_to_str(ph.p_flags),
            align: ph.p_align,
        })
        .collect()
}

pub fn parse_segment_mappings(elf_file: &ElfFile) -> Vec<SegmentMapping> {
    let mut mappings = Vec::new();

    for (idx, ph) in elf_file.elf.program_headers.iter().enumerate() {
        if ph.p_type == PT_NULL {
            continue;
        }

        let mut sections = Vec::new();
        let seg_start = ph.p_vaddr;
        let seg_end = ph.p_vaddr + ph.p_memsz;

        for sh in &elf_file.elf.section_headers {
            if sh.sh_size == 0 {
                continue;
            }

            let sec_start = sh.sh_addr;
            let sec_end = sh.sh_addr + sh.sh_size;

            // Check if section falls within segment
            if sec_start >= seg_start && sec_end <= seg_end {
                if let Some(name) = elf_file.elf.shdr_strtab.get_at(sh.sh_name) {
                    if !name.is_empty() {
                        sections.push(name.to_string());
                    }
                }
            }
        }

        mappings.push(SegmentMapping {
            segment_index: idx,
            segment_type: ph_type_to_str(ph.p_type),
            sections,
        });
    }

    mappings
}

fn ph_type_to_str(ph_type: u32) -> String {
    match ph_type {
        PT_NULL => "NULL".to_string(),
        PT_LOAD => "LOAD".to_string(),
        PT_DYNAMIC => "DYNAMIC".to_string(),
        PT_INTERP => "INTERP".to_string(),
        PT_NOTE => "NOTE".to_string(),
        PT_SHLIB => "SHLIB".to_string(),
        PT_PHDR => "PHDR".to_string(),
        PT_TLS => "TLS".to_string(),
        PT_GNU_EH_FRAME => "GNU_EH_FRAME".to_string(),
        PT_GNU_STACK => "GNU_STACK".to_string(),
        PT_GNU_RELRO => "GNU_RELRO".to_string(),
        PT_GNU_PROPERTY => "GNU_PROPERTY".to_string(),
        _ if ph_type >= PT_LOOS && ph_type <= PT_HIOS => format!("LOOS+{:#x}", ph_type - PT_LOOS),
        _ if ph_type >= PT_LOPROC && ph_type <= PT_HIPROC => {
            format!("LOPROC+{:#x}", ph_type - PT_LOPROC)
        }
        _ => format!("Unknown ({:#x})", ph_type),
    }
}

fn flags_to_str(flags: u32) -> String {
    let mut s = String::with_capacity(3);
    s.push(if flags & PF_R != 0 { 'R' } else { ' ' });
    s.push(if flags & PF_W != 0 { 'W' } else { ' ' });
    s.push(if flags & PF_X != 0 { 'E' } else { ' ' });
    s
}

use crate::parser::program::{ProgramHeaderInfo, SegmentMapping};

pub fn format_program_headers(
    headers: &[ProgramHeaderInfo],
    mappings: &[SegmentMapping],
    elf_type: &str,
    entry: u64,
    is_64bit: bool,
) -> String {
    let mut output = String::new();

    output.push_str(&format!("\nElf file type is {}\n", elf_type));
    output.push_str(&format!("Entry point {:#x}\n", entry));
    output.push_str(&format!(
        "There are {} program headers, starting at offset ",
        headers.len()
    ));
    // Note: offset would need to be passed in for complete accuracy
    output.push_str("\n\n");

    output.push_str("Program Headers:\n");

    if is_64bit {
        output.push_str("  Type           Offset             VirtAddr           PhysAddr\n");
        output.push_str("                 FileSiz            MemSiz              Flags  Align\n");

        for ph in headers {
            output.push_str(&format!(
                "  {:14} {:#018x} {:#018x} {:#018x}\n",
                ph.ph_type, ph.offset, ph.vaddr, ph.paddr
            ));
            output.push_str(&format!(
                "                 {:#018x} {:#018x}  {}    {:#x}\n",
                ph.filesz, ph.memsz, ph.flags, ph.align
            ));
        }
    } else {
        output.push_str(
            "  Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align\n",
        );

        for ph in headers {
            output.push_str(&format!(
                "  {:14} {:#08x} {:#010x} {:#010x} {:#07x} {:#07x} {} {:#x}\n",
                ph.ph_type, ph.offset, ph.vaddr, ph.paddr, ph.filesz, ph.memsz, ph.flags, ph.align
            ));
        }
    }

    // Section to segment mapping
    output.push_str("\n Section to Segment mapping:\n");
    output.push_str("  Segment Sections...\n");

    for mapping in mappings {
        let sections_str = mapping.sections.join(" ");
        output.push_str(&format!(
            "   {:02}     {}\n",
            mapping.segment_index, sections_str
        ));
    }

    output
}

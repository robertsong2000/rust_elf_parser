use crate::elf::ElfFile;

pub fn format_hex_dump(elf_file: &ElfFile, section_name: &str) -> Option<String> {
    let sh = elf_file.get_section_by_name(section_name)?;
    let data = elf_file.bytes();

    let start = sh.sh_offset as usize;
    let size = sh.sh_size as usize;

    if start + size > data.len() {
        return None;
    }

    let section_data = &data[start..start + size];
    let mut output = String::new();

    output.push_str(&format!("\nHex dump of section '{}':\n", section_name));

    // Use the section's virtual address as the display address
    let base_addr = sh.sh_addr;

    for (chunk_idx, chunk) in section_data.chunks(16).enumerate() {
        let addr = base_addr + (chunk_idx * 16) as u64;

        // Address
        output.push_str(&format!("  {:#010x} ", addr));

        // Hex bytes in groups of 4
        for (i, byte) in chunk.iter().enumerate() {
            if i > 0 && i % 4 == 0 {
                output.push(' ');
            }
            output.push_str(&format!("{:02x}", byte));
        }

        // Padding for incomplete lines
        let padding_bytes = 16 - chunk.len();
        for i in 0..padding_bytes {
            if (chunk.len() + i) % 4 == 0 {
                output.push(' ');
            }
            output.push_str("  ");
        }

        output.push_str("  ");

        // ASCII representation
        for byte in chunk {
            if *byte >= 0x20 && *byte < 0x7f {
                output.push(*byte as char);
            } else {
                output.push('.');
            }
        }

        output.push('\n');
    }

    Some(output)
}

pub fn format_string_dump(elf_file: &ElfFile, section_name: &str) -> Option<String> {
    let sh = elf_file.get_section_by_name(section_name)?;
    let data = elf_file.bytes();

    let start = sh.sh_offset as usize;
    let size = sh.sh_size as usize;

    if start + size > data.len() {
        return None;
    }

    let section_data = &data[start..start + size];
    let mut output = String::new();

    output.push_str(&format!("\nString dump of section '{}':\n", section_name));

    let base_addr = sh.sh_addr;
    let mut offset = 0;

    while offset < section_data.len() {
        // Find the end of the string
        let string_start = offset;
        while offset < section_data.len() && section_data[offset] != 0 {
            offset += 1;
        }

        if offset > string_start {
            let string_data = &section_data[string_start..offset];
            let s = String::from_utf8_lossy(string_data);

            // Only print non-empty strings
            if !s.trim().is_empty() {
                output.push_str(&format!(
                    "  [{:6x}]  {}\n",
                    base_addr + string_start as u64,
                    s
                ));
            }
        }

        // Skip the null terminator
        offset += 1;
    }

    Some(output)
}

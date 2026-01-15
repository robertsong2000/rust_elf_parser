use crate::parser::version::VersionInfo;

pub fn format_version_info(info: &VersionInfo) -> String {
    let mut output = String::new();

    // Version needs
    if !info.needs.is_empty() {
        output.push_str("\nVersion needs section '.gnu.version_r' contains entries:\n");
        output.push_str(" Addr: 0x0  Offset: 0x0  Link: 0 (.dynstr)\n");

        for need in &info.needs {
            output.push_str(&format!("  File: {}\n", need.file));
            for entry in &need.entries {
                let flags_str = if entry.flags != 0 {
                    format!("Flags: {:#x}", entry.flags)
                } else {
                    String::new()
                };
                output.push_str(&format!(
                    "   Name: {:16}  {} Version: {}\n",
                    entry.name, flags_str, entry.version
                ));
            }
        }
    }

    // Version definitions
    if !info.defs.is_empty() {
        output.push_str("\nVersion definition section '.gnu.version_d' contains entries:\n");

        for def in &info.defs {
            let flags_str = match def.flags {
                0 => "none".to_string(),
                1 => "BASE".to_string(),
                _ => format!("{:#x}", def.flags),
            };

            output.push_str(&format!(
                "  {:04x}: Rev: {}  Flags: {}  Index: {}  Cnt: {}  Name: {}\n",
                0,
                def.version,
                flags_str,
                def.index,
                def.names.len(),
                def.names.first().unwrap_or(&String::new())
            ));

            for name in def.names.iter().skip(1) {
                output.push_str(&format!("    Parent: {}\n", name));
            }
        }
    }

    // Symbol version mapping (brief summary)
    let versioned_count = info.symbols.iter().filter(|s| s.version_index > 1).count();

    if versioned_count > 0 {
        output.push_str(&format!(
            "\nVersion symbols section '.gnu.version' contains {} entries:\n",
            info.symbols.len()
        ));
        output.push_str(" Addr: 0x0  Offset: 0x0  Link: 0 (.dynsym)\n");

        // Display in rows of 4
        let symbols_per_row = 4;
        for (idx, chunk) in info.symbols.chunks(symbols_per_row).enumerate() {
            let start_idx = idx * symbols_per_row;
            output.push_str(&format!("  {:04x}:", start_idx));

            for sym in chunk {
                let version_str = if sym.hidden {
                    format!("({})", sym.version)
                } else {
                    sym.version.clone()
                };
                output.push_str(&format!(" {:>4}", version_str));
            }
            output.push('\n');
        }
    }

    if output.is_empty() {
        output.push_str("\nNo version information found in this file.\n");
    }

    output
}

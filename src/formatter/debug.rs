use crate::parser::debug::{DebugInfoResult, DebugSections};

pub fn format_debug_info(info: &DebugInfoResult, sections: &DebugSections) -> String {
    let mut output = String::new();

    // List available debug sections
    output.push_str("\nDebug sections found:\n");
    if sections.has_info {
        output.push_str("  .debug_info\n");
    }
    if sections.has_abbrev {
        output.push_str("  .debug_abbrev\n");
    }
    if sections.has_line {
        output.push_str("  .debug_line\n");
    }
    if sections.has_str {
        output.push_str("  .debug_str\n");
    }
    if sections.has_loc {
        output.push_str("  .debug_loc\n");
    }
    if sections.has_ranges {
        output.push_str("  .debug_ranges\n");
    }
    if sections.has_frame {
        output.push_str("  .debug_frame / .eh_frame\n");
    }

    // Format compilation units
    if !info.compilation_units.is_empty() {
        output.push_str(&format!("\nContents of the .debug_info section:\n\n"));

        for cu in &info.compilation_units {
            output.push_str(&format!("  Compilation Unit @ offset {:#x}:\n", cu.offset));
            output.push_str(&format!("   Version:       {}\n", cu.version));
            output.push_str(&format!("   Address size:  {}\n", cu.address_size));
            output.push_str(&format!("   Unit type:     {}\n", cu.unit_type));
            output.push('\n');

            for entry in &cu.entries {
                output.push_str(&format!(" <{:x}> {}\n", entry.offset, entry.tag));
                for attr in &entry.attributes {
                    output.push_str(&format!("    {}: {}\n", attr.name, attr.value));
                }
            }

            // Limit output for large debug info
            if cu.entries.len() > 100 {
                output.push_str(&format!(
                    "\n  ... ({} more entries)\n",
                    cu.entries.len() - 100
                ));
                break;
            }
        }
    }

    if info.compilation_units.is_empty()
        && !sections.has_info
        && !sections.has_abbrev
        && !sections.has_line
    {
        output.push_str("\nNo DWARF debug information found in this file.\n");
    }

    output
}

use crate::parser::relocation::RelocationSection;

pub fn format_relocations(sections: &[RelocationSection], is_64bit: bool) -> String {
    let mut output = String::new();

    if sections.is_empty() {
        output.push_str("\nThere are no relocations in this file.\n");
        return output;
    }

    for section in sections {
        output.push_str(&format!(
            "\nRelocation section '{}' at offset 0x0 contains {} entries:\n",
            section.name,
            section.relocations.len()
        ));

        let has_addend = section.relocations.iter().any(|r| r.addend.is_some());

        if is_64bit {
            if has_addend {
                output.push_str("  Offset          Info           Type           Sym. Value    Sym. Name + Addend\n");
            } else {
                output.push_str(
                    "  Offset          Info           Type           Sym. Value    Sym. Name\n",
                );
            }
        } else {
            if has_addend {
                output.push_str(
                    " Offset     Info    Type            Sym.Value  Sym. Name + Addend\n",
                );
            } else {
                output.push_str(" Offset     Info    Type            Sym.Value  Sym. Name\n");
            }
        }

        for rel in &section.relocations {
            let addend_str = match rel.addend {
                Some(a) if a >= 0 => format!(" + {:#x}", a),
                Some(a) => format!(" - {:#x}", -a),
                None => String::new(),
            };

            if is_64bit {
                output.push_str(&format!(
                    "{:012x}  {:012x} {:18} {:016x} {}{}\n",
                    rel.offset, rel.info, rel.rel_type, rel.sym_value, rel.sym_name, addend_str
                ));
            } else {
                output.push_str(&format!(
                    "{:08x}  {:08x} {:18} {:08x}   {}{}\n",
                    rel.offset as u32,
                    rel.info as u32,
                    rel.rel_type,
                    rel.sym_value as u32,
                    rel.sym_name,
                    addend_str
                ));
            }
        }
    }

    output
}

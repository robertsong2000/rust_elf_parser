use crate::parser::dynamic::DynamicInfo;

pub fn format_dynamic(entries: &[DynamicInfo]) -> String {
    let mut output = String::new();

    if entries.is_empty() {
        output.push_str("\nThere is no dynamic section in this file.\n");
        return output;
    }

    output.push_str(&format!(
        "\nDynamic section at offset 0x0 contains {} entries:\n",
        entries.len()
    ));
    output.push_str("  Tag        Type                         Name/Value\n");

    for entry in entries {
        output.push_str(&format!(
            " {:#018x} {:24} {}\n",
            entry.tag_value,
            format!("({})", entry.tag),
            entry.value
        ));
    }

    output
}

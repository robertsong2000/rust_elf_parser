use crate::parser::note::NoteSection;

pub fn format_notes(sections: &[NoteSection]) -> String {
    let mut output = String::new();

    if sections.is_empty() {
        output.push_str("\nThere are no notes in this file.\n");
        return output;
    }

    for section in sections {
        output.push_str(&format!("\nDisplaying notes found in: {}\n", section.name));
        output.push_str("  Owner                Data size 	Description\n");

        for note in &section.notes {
            output.push_str(&format!(
                "  {:20} {:10} {}\n",
                note.owner,
                note.description.len(),
                note.note_type
            ));
            if !note.description.is_empty() {
                output.push_str(&format!("    {}\n", note.description));
            }
        }
    }

    output
}

use crate::parser::symbol::SymbolTable;

pub fn format_symbol_tables(tables: &[SymbolTable], is_64bit: bool) -> String {
    let mut output = String::new();

    for table in tables {
        output.push_str(&format!(
            "\nSymbol table '{}' contains {} entries:\n",
            table.name,
            table.symbols.len()
        ));

        if is_64bit {
            output.push_str("   Num:    Value          Size Type    Bind   Vis      Ndx Name\n");
        } else {
            output.push_str("   Num:    Value  Size Type    Bind   Vis      Ndx Name\n");
        }

        for sym in &table.symbols {
            if is_64bit {
                output.push_str(&format!(
                    "{:6}: {:016x} {:5} {:7} {:6} {:8} {:>3} {}\n",
                    sym.index,
                    sym.value,
                    sym.size,
                    sym.sym_type,
                    sym.bind,
                    sym.vis,
                    sym.ndx,
                    sym.name
                ));
            } else {
                output.push_str(&format!(
                    "{:6}: {:08x} {:5} {:7} {:6} {:8} {:>3} {}\n",
                    sym.index,
                    sym.value as u32,
                    sym.size,
                    sym.sym_type,
                    sym.bind,
                    sym.vis,
                    sym.ndx,
                    sym.name
                ));
            }
        }
    }

    output
}

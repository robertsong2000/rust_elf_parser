use crate::parser::section::{get_flags_legend, SectionHeaderInfo};

pub fn format_section_headers(headers: &[SectionHeaderInfo], is_64bit: bool, wide: bool) -> String {
    let mut output = String::new();

    output.push_str(&format!(
        "There are {} section headers, starting at offset ",
        headers.len()
    ));
    output.push_str(":\n\n");

    output.push_str("Section Headers:\n");

    if is_64bit && !wide {
        output.push_str("  [Nr] Name              Type             Address           Offset\n");
        output.push_str("       Size              EntSize          Flags  Link  Info  Align\n");

        for sh in headers {
            let name = truncate_name(&sh.name, 17);
            output.push_str(&format!(
                "  [{:2}] {:17} {:16} {:016x}  {:08x}\n",
                sh.index, name, sh.sh_type, sh.addr, sh.offset
            ));
            output.push_str(&format!(
                "       {:016x}  {:016x} {:6}   {:4}  {:4}     {:}\n",
                sh.size, sh.entsize, sh.flags, sh.link, sh.info, sh.addralign
            ));
        }
    } else if is_64bit && wide {
        output.push_str("  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al\n");

        for sh in headers {
            let name = truncate_name(&sh.name, 17);
            output.push_str(&format!(
                "  [{:2}] {:17} {:15} {:016x} {:06x} {:06x} {:02x} {:3} {:2} {:3} {:2}\n",
                sh.index,
                name,
                sh.sh_type,
                sh.addr,
                sh.offset,
                sh.size,
                sh.entsize,
                sh.flags,
                sh.link,
                sh.info,
                sh.addralign
            ));
        }
    } else {
        output.push_str(
            "  [Nr] Name              Type            Addr     Off    Size   ES Flg Lk Inf Al\n",
        );

        for sh in headers {
            let name = truncate_name(&sh.name, 17);
            output.push_str(&format!(
                "  [{:2}] {:17} {:15} {:08x} {:06x} {:06x} {:02x} {:3} {:2} {:3} {:2}\n",
                sh.index,
                name,
                sh.sh_type,
                sh.addr as u32,
                sh.offset as u32,
                sh.size as u32,
                sh.entsize as u32,
                sh.flags,
                sh.link,
                sh.info,
                sh.addralign as u32
            ));
        }
    }

    output.push_str(get_flags_legend());
    output.push('\n');

    output
}

fn truncate_name(name: &str, max_len: usize) -> String {
    if name.len() <= max_len {
        format!("{:width$}", name, width = max_len)
    } else {
        format!("{}[...]", &name[..max_len - 5])
    }
}

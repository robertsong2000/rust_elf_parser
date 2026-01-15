use crate::parser::header::HeaderInfo;

pub fn format_header(info: &HeaderInfo, _path: &str) -> String {
    let mut output = String::new();

    output.push_str(&format!("ELF Header:\n"));
    output.push_str(&format!(
        "  Magic:   7f 45 4c 46 {:02x} {:02x} {:02x} 00 00 00 00 00 00 00 00 00\n",
        if info.class == "ELF64" { 2 } else { 1 },
        if info.data.contains("little") { 1 } else { 2 },
        info.version
    ));
    output.push_str(&format!(
        "  Class:                             {}\n",
        info.class
    ));
    output.push_str(&format!(
        "  Data:                              {}\n",
        info.data
    ));
    output.push_str(&format!(
        "  Version:                           {} (current)\n",
        info.version
    ));
    output.push_str(&format!(
        "  OS/ABI:                            {}\n",
        info.os_abi
    ));
    output.push_str(&format!(
        "  ABI Version:                       {}\n",
        info.abi_version
    ));
    output.push_str(&format!(
        "  Type:                              {}\n",
        info.elf_type
    ));
    output.push_str(&format!(
        "  Machine:                           {}\n",
        info.machine
    ));
    output.push_str(&format!(
        "  Version:                           {:#x}\n",
        info.elf_version
    ));
    output.push_str(&format!(
        "  Entry point address:               {:#x}\n",
        info.entry
    ));
    output.push_str(&format!(
        "  Start of program headers:          {} (bytes into file)\n",
        info.phoff
    ));
    output.push_str(&format!(
        "  Start of section headers:          {} (bytes into file)\n",
        info.shoff
    ));
    output.push_str(&format!(
        "  Flags:                             {:#x}\n",
        info.flags
    ));
    output.push_str(&format!(
        "  Size of this header:               {} (bytes)\n",
        info.ehsize
    ));
    output.push_str(&format!(
        "  Size of program headers:           {} (bytes)\n",
        info.phentsize
    ));
    output.push_str(&format!(
        "  Number of program headers:         {}\n",
        info.phnum
    ));
    output.push_str(&format!(
        "  Size of section headers:           {} (bytes)\n",
        info.shentsize
    ));
    output.push_str(&format!(
        "  Number of section headers:         {}\n",
        info.shnum
    ));
    output.push_str(&format!(
        "  Section header string table index: {}\n",
        info.shstrndx
    ));

    output
}

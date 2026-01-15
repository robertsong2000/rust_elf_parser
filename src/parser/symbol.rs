use crate::elf::ElfFile;
use goblin::elf::sym::*;

/// Symbol information
pub struct SymbolInfo {
    pub index: usize,
    pub value: u64,
    pub size: u64,
    pub sym_type: String,
    pub bind: String,
    pub vis: String,
    pub ndx: String,
    pub name: String,
}

/// Symbol table with metadata
pub struct SymbolTable {
    pub name: String,
    pub symbols: Vec<SymbolInfo>,
}

pub fn parse_symbols(elf_file: &ElfFile) -> Vec<SymbolTable> {
    let mut tables = Vec::new();

    // Parse .symtab
    if !elf_file.elf.syms.is_empty() {
        let symbols: Vec<SymbolInfo> = elf_file
            .elf
            .syms
            .iter()
            .enumerate()
            .map(|(idx, sym)| {
                let name = elf_file
                    .elf
                    .strtab
                    .get_at(sym.st_name)
                    .unwrap_or("")
                    .to_string();
                symbol_to_info(idx, &sym, name)
            })
            .collect();

        tables.push(SymbolTable {
            name: ".symtab".to_string(),
            symbols,
        });
    }

    // Parse .dynsym
    if !elf_file.elf.dynsyms.is_empty() {
        let symbols: Vec<SymbolInfo> = elf_file
            .elf
            .dynsyms
            .iter()
            .enumerate()
            .map(|(idx, sym)| {
                let name = elf_file
                    .elf
                    .dynstrtab
                    .get_at(sym.st_name)
                    .unwrap_or("")
                    .to_string();
                symbol_to_info(idx, &sym, name)
            })
            .collect();

        tables.push(SymbolTable {
            name: ".dynsym".to_string(),
            symbols,
        });
    }

    tables
}

pub fn parse_dynamic_symbols_only(elf_file: &ElfFile) -> Option<SymbolTable> {
    if elf_file.elf.dynsyms.is_empty() {
        return None;
    }

    let symbols: Vec<SymbolInfo> = elf_file
        .elf
        .dynsyms
        .iter()
        .enumerate()
        .map(|(idx, sym)| {
            let name = elf_file
                .elf
                .dynstrtab
                .get_at(sym.st_name)
                .unwrap_or("")
                .to_string();
            symbol_to_info(idx, &sym, name)
        })
        .collect();

    Some(SymbolTable {
        name: ".dynsym".to_string(),
        symbols,
    })
}

fn symbol_to_info(idx: usize, sym: &goblin::elf::Sym, name: String) -> SymbolInfo {
    SymbolInfo {
        index: idx,
        value: sym.st_value,
        size: sym.st_size,
        sym_type: sym_type_to_str(sym.st_type()),
        bind: sym_bind_to_str(sym.st_bind()),
        vis: sym_vis_to_str(sym.st_visibility()),
        ndx: section_index_to_str(sym.st_shndx),
        name,
    }
}

fn sym_type_to_str(st_type: u8) -> String {
    match st_type {
        STT_NOTYPE => "NOTYPE".to_string(),
        STT_OBJECT => "OBJECT".to_string(),
        STT_FUNC => "FUNC".to_string(),
        STT_SECTION => "SECTION".to_string(),
        STT_FILE => "FILE".to_string(),
        STT_COMMON => "COMMON".to_string(),
        STT_TLS => "TLS".to_string(),
        STT_GNU_IFUNC => "IFUNC".to_string(),
        _ => format!("<unknown>: {}", st_type),
    }
}

fn sym_bind_to_str(st_bind: u8) -> String {
    match st_bind {
        STB_LOCAL => "LOCAL".to_string(),
        STB_GLOBAL => "GLOBAL".to_string(),
        STB_WEAK => "WEAK".to_string(),
        STB_GNU_UNIQUE => "UNIQUE".to_string(),
        _ if st_bind >= STB_LOOS && st_bind <= STB_HIOS => format!("<OS specific>: {}", st_bind),
        _ if st_bind >= STB_LOPROC && st_bind <= STB_HIPROC => {
            format!("<processor specific>: {}", st_bind)
        }
        _ => format!("<unknown>: {}", st_bind),
    }
}

fn sym_vis_to_str(st_vis: u8) -> String {
    match st_vis {
        STV_DEFAULT => "DEFAULT".to_string(),
        STV_INTERNAL => "INTERNAL".to_string(),
        STV_HIDDEN => "HIDDEN".to_string(),
        STV_PROTECTED => "PROTECTED".to_string(),
        _ => format!("<unknown>: {}", st_vis),
    }
}

fn section_index_to_str(shndx: usize) -> String {
    match shndx as u32 {
        0 => "UND".to_string(),
        0xfff1 => "ABS".to_string(),
        0xfff2 => "COM".to_string(),
        0xffff => "XINDEX".to_string(),
        _ => format!("{}", shndx),
    }
}

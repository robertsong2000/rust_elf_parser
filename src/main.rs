use anyhow::Result;
use clap::{CommandFactory, Parser};
use std::path::Path;
use std::process;

use rust_elf_parser::cli::Args;
use rust_elf_parser::elf::ElfFile;
use rust_elf_parser::formatter;
use rust_elf_parser::parser;

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {:#}", e);
        process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args = Args::parse();

    // Handle help flag
    if args.help {
        Args::command().print_help().unwrap();
        println!();
        return Ok(());
    }

    // Handle version flag
    if args.version {
        println!("readelf (rust_elf_parser) {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // Check if files are provided
    if args.files.is_empty() {
        eprintln!("readelf: Error: No input file(s) specified.");
        eprintln!("Use -H or --help for usage information.");
        process::exit(1);
    }

    // Expand -a flag
    args.expand_all();

    // If no display option selected, show help hint
    if !args.has_display_option() {
        eprintln!("readelf: Warning: Nothing to do.");
        eprintln!("Use -H or --help for usage information.");
        return Ok(());
    }

    // Process each file
    for file_path in &args.files {
        if args.files.len() > 1 {
            println!("\nFile: {}", file_path.display());
        }

        if let Err(e) = process_file(file_path, &args) {
            eprintln!("readelf: Error: '{}': {}", file_path.display(), e);
        }
    }

    Ok(())
}

fn process_file(path: &Path, args: &Args) -> Result<()> {
    let elf_file = match ElfFile::load(path) {
        Ok(f) => f,
        Err(e) => {
            return Err(anyhow::anyhow!("{}", e));
        }
    };

    let is_64bit = elf_file.is_64bit();
    let path_str = path.to_string_lossy().to_string();

    // File header (-h)
    if args.file_header {
        let header_info = parser::header::parse_header(&elf_file);
        print!(
            "{}",
            formatter::header::format_header(&header_info, &path_str)
        );
    }

    // Program headers (-l)
    if args.program_headers {
        let headers = parser::program::parse_program_headers(&elf_file);
        let mappings = parser::program::parse_segment_mappings(&elf_file);
        let header_info = parser::header::parse_header(&elf_file);
        print!(
            "{}",
            formatter::program::format_program_headers(
                &headers,
                &mappings,
                header_info.elf_type,
                header_info.entry,
                is_64bit
            )
        );
    }

    // Section headers (-S)
    if args.section_headers {
        let sections = parser::section::parse_section_headers(&elf_file);
        print!(
            "{}",
            formatter::section::format_section_headers(&sections, is_64bit, args.wide)
        );
    }

    // Symbols (-s)
    if args.symbols {
        let tables = parser::symbol::parse_symbols(&elf_file);
        print!(
            "{}",
            formatter::symbol::format_symbol_tables(&tables, is_64bit)
        );
    }

    // Dynamic symbols only (--dyn-syms)
    if args.dyn_syms && !args.symbols {
        if let Some(table) = parser::symbol::parse_dynamic_symbols_only(&elf_file) {
            print!(
                "{}",
                formatter::symbol::format_symbol_tables(&[table], is_64bit)
            );
        }
    }

    // Relocations (-r)
    if args.relocations {
        let relocs = parser::relocation::parse_relocations(&elf_file);
        print!(
            "{}",
            formatter::relocation::format_relocations(&relocs, is_64bit)
        );
    }

    // Dynamic section (-d)
    if args.dynamic {
        let dynamic = parser::dynamic::parse_dynamic(&elf_file);
        print!("{}", formatter::dynamic::format_dynamic(&dynamic));
    }

    // Notes (-n)
    if args.notes {
        let notes = parser::note::parse_notes(&elf_file);
        print!("{}", formatter::note::format_notes(&notes));
    }

    // Version info (-V)
    if args.version_info {
        let version = parser::version::parse_version_info(&elf_file);
        print!("{}", formatter::version::format_version_info(&version));
    }

    // Debug dump (--debug-dump)
    if let Some(ref debug_section) = args.debug_dump {
        let section = debug_section.as_deref();
        match parser::debug::parse_debug_info(&elf_file, section) {
            Ok(debug_info) => {
                let sections = parser::debug::check_debug_sections(&elf_file);
                print!(
                    "{}",
                    formatter::debug::format_debug_info(&debug_info, &sections)
                );
            }
            Err(e) => {
                eprintln!("Warning: Failed to parse debug info: {}", e);
            }
        }
    }

    // Hex dump (-x)
    if let Some(ref section_name) = args.hex_dump {
        match formatter::hex_dump::format_hex_dump(&elf_file, section_name) {
            Some(output) => print!("{}", output),
            None => eprintln!(
                "readelf: Warning: Section '{}' was not dumped because it does not exist.",
                section_name
            ),
        }
    }

    // String dump (-p)
    if let Some(ref section_name) = args.string_dump {
        match formatter::hex_dump::format_string_dump(&elf_file, section_name) {
            Some(output) => print!("{}", output),
            None => eprintln!(
                "readelf: Warning: Section '{}' was not dumped because it does not exist.",
                section_name
            ),
        }
    }

    Ok(())
}

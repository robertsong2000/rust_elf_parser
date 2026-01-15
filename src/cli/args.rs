use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "readelf")]
#[command(author, version, about = "Display information about ELF files", long_about = None)]
#[command(disable_help_flag = true, disable_version_flag = true)]
pub struct Args {
    /// ELF file(s) to analyze
    #[arg(required = false)]
    pub files: Vec<PathBuf>,

    /// Display the ELF file header
    #[arg(short = 'h', long = "file-header")]
    pub file_header: bool,

    /// Display the program headers
    #[arg(short = 'l', long = "program-headers", visible_alias = "segments")]
    pub program_headers: bool,

    /// Display the section headers
    #[arg(short = 'S', long = "section-headers", visible_alias = "sections")]
    pub section_headers: bool,

    /// Display the symbol table
    #[arg(short = 's', long = "symbols", visible_alias = "syms")]
    pub symbols: bool,

    /// Display the relocations
    #[arg(short = 'r', long = "relocs")]
    pub relocations: bool,

    /// Display the dynamic section
    #[arg(short = 'd', long = "dynamic")]
    pub dynamic: bool,

    /// Display the notes
    #[arg(short = 'n', long = "notes")]
    pub notes: bool,

    /// Display the version sections
    #[arg(short = 'V', long = "version-info")]
    pub version_info: bool,

    /// Equivalent to: -h -l -S -s -r -d -n -V
    #[arg(short = 'a', long = "all")]
    pub all: bool,

    /// Display DWARF debug sections
    #[arg(long = "debug-dump", value_name = "SECTION")]
    pub debug_dump: Option<Option<String>>,

    /// Display the dynamic symbol table
    #[arg(long = "dyn-syms")]
    pub dyn_syms: bool,

    /// Dump the contents of section <name> as bytes
    #[arg(short = 'x', long = "hex-dump", value_name = "NAME")]
    pub hex_dump: Option<String>,

    /// Dump the contents of section <name> as strings
    #[arg(short = 'p', long = "string-dump", value_name = "NAME")]
    pub string_dump: Option<String>,

    /// Allow output width to exceed 80 characters
    #[arg(short = 'W', long = "wide")]
    pub wide: bool,

    /// Print help information
    #[arg(short = 'H', long = "help")]
    pub help: bool,

    /// Print version information
    #[arg(short = 'v', long = "version")]
    pub version: bool,
}

impl Args {
    /// Check if any display option is selected
    pub fn has_display_option(&self) -> bool {
        self.file_header
            || self.program_headers
            || self.section_headers
            || self.symbols
            || self.relocations
            || self.dynamic
            || self.notes
            || self.version_info
            || self.all
            || self.debug_dump.is_some()
            || self.dyn_syms
            || self.hex_dump.is_some()
            || self.string_dump.is_some()
    }

    /// Expand -a flag to set all individual flags
    pub fn expand_all(&mut self) {
        if self.all {
            self.file_header = true;
            self.program_headers = true;
            self.section_headers = true;
            self.symbols = true;
            self.relocations = true;
            self.dynamic = true;
            self.notes = true;
            self.version_info = true;
        }
    }
}

use std::path::PathBuf;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ElfError {
    #[error("Failed to open file '{path}': {source}")]
    FileOpen {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("Failed to read file '{path}': {source}")]
    FileRead {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("Failed to memory map file '{path}': {source}")]
    MemoryMap {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("Failed to parse ELF file '{path}': {message}")]
    ParseError { path: PathBuf, message: String },

    #[error("Not an ELF file: '{path}': {message}")]
    NotElf { path: PathBuf, message: String },

    #[error("Section '{name}' not found in '{path}'")]
    SectionNotFound { path: PathBuf, name: String },

    #[error("Invalid section index {index} in '{path}'")]
    InvalidSectionIndex { path: PathBuf, index: usize },

    #[error("Invalid string table offset {offset}")]
    InvalidStringOffset { offset: usize },

    #[error("DWARF parsing error: {message}")]
    DwarfError { message: String },

    #[error("{message}")]
    Other { message: String },
}

pub type Result<T> = std::result::Result<T, ElfError>;

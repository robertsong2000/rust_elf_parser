use crate::error::{ElfError, Result};
use goblin::elf::Elf;
use goblin::Object;
use memmap2::Mmap;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Represents a loaded ELF file with its parsed content
pub struct ElfFile<'a> {
    pub path: PathBuf,
    pub elf: Elf<'a>,
    _mmap: Mmap,
}

impl<'a> ElfFile<'a> {
    /// Load an ELF file from the given path
    pub fn load(path: &Path) -> Result<ElfFile<'static>> {
        let file = File::open(path).map_err(|e| ElfError::FileOpen {
            path: path.to_path_buf(),
            source: e,
        })?;

        let mmap = unsafe {
            Mmap::map(&file).map_err(|e| ElfError::MemoryMap {
                path: path.to_path_buf(),
                source: e,
            })?
        };

        // First check if this is an ELF file
        let mmap_slice: &[u8] = &mmap;
        match Object::parse(mmap_slice) {
            Ok(Object::Elf(_)) => {} // Good, it's an ELF file
            Ok(Object::Mach(_)) => {
                return Err(ElfError::NotElf {
                    path: path.to_path_buf(),
                    message: "This is a Mach-O file (macOS executable), not an ELF file. ELF files are used on Linux/Unix systems.".to_string(),
                });
            }
            Ok(Object::PE(_)) => {
                return Err(ElfError::NotElf {
                    path: path.to_path_buf(),
                    message: "This is a PE file (Windows executable), not an ELF file. ELF files are used on Linux/Unix systems.".to_string(),
                });
            }
            Ok(Object::Archive(_)) => {
                return Err(ElfError::NotElf {
                    path: path.to_path_buf(),
                    message: "This is an archive file (.a), not an ELF file.".to_string(),
                });
            }
            Ok(Object::Unknown(magic)) => {
                return Err(ElfError::NotElf {
                    path: path.to_path_buf(),
                    message: format!("Unknown file format (magic: {:#x}). This is not an ELF file.", magic),
                });
            }
            Ok(_) => {
                return Err(ElfError::NotElf {
                    path: path.to_path_buf(),
                    message: "This file is not an ELF file.".to_string(),
                });
            }
            Err(e) => {
                return Err(ElfError::ParseError {
                    path: path.to_path_buf(),
                    message: e.to_string(),
                });
            }
        }

        // Now parse as ELF with static lifetime
        let mmap_static: &'static [u8] = unsafe {
            let ptr = mmap.as_ptr();
            let len = mmap.len();
            std::slice::from_raw_parts(ptr, len)
        };

        let elf = Elf::parse(mmap_static).map_err(|e| ElfError::ParseError {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

        Ok(ElfFile {
            path: path.to_path_buf(),
            elf,
            _mmap: mmap,
        })
    }

    /// Get the raw bytes of the file
    pub fn bytes(&self) -> &[u8] {
        unsafe {
            let ptr = self._mmap.as_ptr();
            let len = self._mmap.len();
            std::slice::from_raw_parts(ptr, len)
        }
    }

    /// Check if this is a 64-bit ELF
    pub fn is_64bit(&self) -> bool {
        self.elf.is_64
    }

    /// Check if this is little endian
    pub fn is_little_endian(&self) -> bool {
        self.elf.little_endian
    }

    /// Get a section by name
    pub fn get_section_by_name(&self, name: &str) -> Option<&goblin::elf::SectionHeader> {
        self.elf.section_headers.iter().find(|sh| {
            self.elf
                .shdr_strtab
                .get_at(sh.sh_name)
                .map(|n| n == name)
                .unwrap_or(false)
        })
    }

    /// Get section data by name
    pub fn get_section_data(&self, name: &str) -> Option<&[u8]> {
        self.get_section_by_name(name).map(|sh| {
            let start = sh.sh_offset as usize;
            let end = start + sh.sh_size as usize;
            &self.bytes()[start..end]
        })
    }
}

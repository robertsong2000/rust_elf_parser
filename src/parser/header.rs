use crate::elf::ElfFile;
use goblin::elf::header::*;

/// ELF header information
pub struct HeaderInfo {
    pub class: &'static str,
    pub data: &'static str,
    pub version: u8,
    pub os_abi: &'static str,
    pub abi_version: u8,
    pub elf_type: &'static str,
    pub machine: &'static str,
    pub elf_version: u32,
    pub entry: u64,
    pub phoff: u64,
    pub shoff: u64,
    pub flags: u32,
    pub ehsize: u16,
    pub phentsize: u16,
    pub phnum: u16,
    pub shentsize: u16,
    pub shnum: u16,
    pub shstrndx: u16,
}

pub fn parse_header(elf_file: &ElfFile) -> HeaderInfo {
    let header = &elf_file.elf.header;

    HeaderInfo {
        class: if elf_file.is_64bit() {
            "ELF64"
        } else {
            "ELF32"
        },
        data: if elf_file.is_little_endian() {
            "2's complement, little endian"
        } else {
            "2's complement, big endian"
        },
        version: header.e_ident[EI_VERSION],
        os_abi: os_abi_to_str(header.e_ident[EI_OSABI]),
        abi_version: header.e_ident[EI_ABIVERSION],
        elf_type: elf_type_to_str(header.e_type),
        machine: machine_to_str(header.e_machine),
        elf_version: header.e_version,
        entry: header.e_entry,
        phoff: header.e_phoff,
        shoff: header.e_shoff,
        flags: header.e_flags,
        ehsize: header.e_ehsize,
        phentsize: header.e_phentsize,
        phnum: header.e_phnum,
        shentsize: header.e_shentsize,
        shnum: header.e_shnum,
        shstrndx: header.e_shstrndx,
    }
}

fn os_abi_to_str(abi: u8) -> &'static str {
    match abi {
        ELFOSABI_SYSV => "UNIX - System V",
        ELFOSABI_HPUX => "HP-UX",
        ELFOSABI_NETBSD => "NetBSD",
        ELFOSABI_LINUX => "Linux",
        ELFOSABI_SOLARIS => "Solaris",
        ELFOSABI_AIX => "AIX",
        ELFOSABI_IRIX => "IRIX",
        ELFOSABI_FREEBSD => "FreeBSD",
        ELFOSABI_TRU64 => "TRU64 UNIX",
        ELFOSABI_ARM => "ARM",
        ELFOSABI_STANDALONE => "Standalone",
        _ => "Unknown",
    }
}

fn elf_type_to_str(elf_type: u16) -> &'static str {
    match elf_type {
        ET_NONE => "NONE (No file type)",
        ET_REL => "REL (Relocatable file)",
        ET_EXEC => "EXEC (Executable file)",
        ET_DYN => "DYN (Shared object file)",
        ET_CORE => "CORE (Core file)",
        _ => "Unknown",
    }
}

fn machine_to_str(machine: u16) -> &'static str {
    match machine {
        EM_NONE => "None",
        EM_386 => "Intel 80386",
        EM_ARM => "ARM",
        EM_X86_64 => "Advanced Micro Devices X86-64",
        EM_AARCH64 => "AArch64",
        EM_RISCV => "RISC-V",
        EM_MIPS => "MIPS R3000",
        EM_PPC => "PowerPC",
        EM_PPC64 => "PowerPC64",
        EM_SPARC => "Sparc",
        EM_SPARCV9 => "SPARC v9 64-bit",
        EM_S390 => "IBM S/390",
        EM_SH => "Renesas / SuperH SH",
        _ => "Unknown",
    }
}

use crate::elf::ElfFile;
use crate::error::Result;
use gimli::{BigEndian, DebugAbbrev, DebugInfo, DebugStr, EndianSlice, LittleEndian};

/// DWARF debug information
pub struct DebugInfoResult {
    pub compilation_units: Vec<CompilationUnit>,
    pub line_info: Vec<LineInfo>,
}

pub struct CompilationUnit {
    pub offset: u64,
    pub version: u16,
    pub address_size: u8,
    pub unit_type: String,
    pub entries: Vec<DebugEntry>,
}

pub struct DebugEntry {
    pub offset: u64,
    pub tag: String,
    pub attributes: Vec<DebugAttribute>,
}

pub struct DebugAttribute {
    pub name: String,
    pub value: String,
}

pub struct LineInfo {
    pub file: String,
    pub line: u64,
    pub column: u64,
    pub address: u64,
}

/// Available debug sections
pub struct DebugSections {
    pub has_info: bool,
    pub has_abbrev: bool,
    pub has_line: bool,
    pub has_str: bool,
    pub has_loc: bool,
    pub has_ranges: bool,
    pub has_frame: bool,
}

pub fn check_debug_sections(elf_file: &ElfFile) -> DebugSections {
    DebugSections {
        has_info: elf_file.get_section_by_name(".debug_info").is_some(),
        has_abbrev: elf_file.get_section_by_name(".debug_abbrev").is_some(),
        has_line: elf_file.get_section_by_name(".debug_line").is_some(),
        has_str: elf_file.get_section_by_name(".debug_str").is_some(),
        has_loc: elf_file.get_section_by_name(".debug_loc").is_some(),
        has_ranges: elf_file.get_section_by_name(".debug_ranges").is_some(),
        has_frame: elf_file.get_section_by_name(".debug_frame").is_some()
            || elf_file.get_section_by_name(".eh_frame").is_some(),
    }
}

pub fn parse_debug_info(elf_file: &ElfFile, section: Option<&str>) -> Result<DebugInfoResult> {
    let sections = check_debug_sections(elf_file);

    if !sections.has_info && !sections.has_line {
        return Ok(DebugInfoResult {
            compilation_units: Vec::new(),
            line_info: Vec::new(),
        });
    }

    let compilation_units = if section.is_none() || section == Some("info") {
        parse_compilation_units(elf_file)?
    } else {
        Vec::new()
    };

    Ok(DebugInfoResult {
        compilation_units,
        line_info: Vec::new(),
    })
}

fn parse_compilation_units(elf_file: &ElfFile) -> Result<Vec<CompilationUnit>> {
    let debug_info_data = match elf_file.get_section_data(".debug_info") {
        Some(d) => d,
        None => return Ok(Vec::new()),
    };

    let debug_abbrev_data = match elf_file.get_section_data(".debug_abbrev") {
        Some(d) => d,
        None => return Ok(Vec::new()),
    };

    let debug_str_data = elf_file.get_section_data(".debug_str").unwrap_or(&[]);

    let mut units = Vec::new();

    if elf_file.is_little_endian() {
        parse_units_le(
            debug_info_data,
            debug_abbrev_data,
            debug_str_data,
            &mut units,
        );
    } else {
        parse_units_be(
            debug_info_data,
            debug_abbrev_data,
            debug_str_data,
            &mut units,
        );
    }

    Ok(units)
}

fn parse_units_le(
    debug_info_data: &[u8],
    debug_abbrev_data: &[u8],
    debug_str_data: &[u8],
    units: &mut Vec<CompilationUnit>,
) {
    let debug_info = DebugInfo::new(debug_info_data, LittleEndian);
    let debug_abbrev = DebugAbbrev::new(debug_abbrev_data, LittleEndian);
    let debug_str = DebugStr::new(debug_str_data, LittleEndian);

    let mut iter = debug_info.units();
    while let Ok(Some(header)) = iter.next() {
        let unit_offset = header
            .offset()
            .as_debug_info_offset()
            .map(|o| o.0)
            .unwrap_or(0) as u64;

        let abbrevs = match header.abbreviations(&debug_abbrev) {
            Ok(a) => a,
            Err(_) => continue,
        };

        let mut entries_vec = Vec::new();
        let mut cursor = header.entries(&abbrevs);

        while let Ok(Some((_, entry))) = cursor.next_dfs() {
            let tag = format!("{:?}", entry.tag());
            let mut attributes = Vec::new();

            let mut attrs = entry.attrs();
            while let Ok(Some(attr)) = attrs.next() {
                let name = format!("{:?}", attr.name());
                let value = format_attr_value_le(&attr, &debug_str);
                attributes.push(DebugAttribute { name, value });
            }

            entries_vec.push(DebugEntry {
                offset: entry.offset().0 as u64,
                tag,
                attributes,
            });
        }

        units.push(CompilationUnit {
            offset: unit_offset,
            version: header.version(),
            address_size: header.address_size(),
            unit_type: format!("{:?}", header.type_()),
            entries: entries_vec,
        });
    }
}

fn parse_units_be(
    debug_info_data: &[u8],
    debug_abbrev_data: &[u8],
    debug_str_data: &[u8],
    units: &mut Vec<CompilationUnit>,
) {
    let debug_info = DebugInfo::new(debug_info_data, BigEndian);
    let debug_abbrev = DebugAbbrev::new(debug_abbrev_data, BigEndian);
    let debug_str = DebugStr::new(debug_str_data, BigEndian);

    let mut iter = debug_info.units();
    while let Ok(Some(header)) = iter.next() {
        let unit_offset = header
            .offset()
            .as_debug_info_offset()
            .map(|o| o.0)
            .unwrap_or(0) as u64;

        let abbrevs = match header.abbreviations(&debug_abbrev) {
            Ok(a) => a,
            Err(_) => continue,
        };

        let mut entries_vec = Vec::new();
        let mut cursor = header.entries(&abbrevs);

        while let Ok(Some((_, entry))) = cursor.next_dfs() {
            let tag = format!("{:?}", entry.tag());
            let mut attributes = Vec::new();

            let mut attrs = entry.attrs();
            while let Ok(Some(attr)) = attrs.next() {
                let name = format!("{:?}", attr.name());
                let value = format_attr_value_be(&attr, &debug_str);
                attributes.push(DebugAttribute { name, value });
            }

            entries_vec.push(DebugEntry {
                offset: entry.offset().0 as u64,
                tag,
                attributes,
            });
        }

        units.push(CompilationUnit {
            offset: unit_offset,
            version: header.version(),
            address_size: header.address_size(),
            unit_type: format!("{:?}", header.type_()),
            entries: entries_vec,
        });
    }
}

fn format_attr_value_le(
    attr: &gimli::Attribute<EndianSlice<LittleEndian>>,
    debug_str: &DebugStr<EndianSlice<LittleEndian>>,
) -> String {
    match attr.value() {
        gimli::AttributeValue::Addr(addr) => format!("{:#x}", addr),
        gimli::AttributeValue::Data1(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data2(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data4(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data8(d) => format!("{:#x}", d),
        gimli::AttributeValue::Sdata(d) => format!("{}", d),
        gimli::AttributeValue::Udata(d) => format!("{}", d),
        gimli::AttributeValue::Flag(f) => format!("{}", f),
        gimli::AttributeValue::String(s) => String::from_utf8_lossy(s.slice()).to_string(),
        gimli::AttributeValue::DebugStrRef(offset) => {
            if let Ok(s) = debug_str.get_str(offset) {
                String::from_utf8_lossy(s.slice()).to_string()
            } else {
                format!("<.debug_str+{:#x}>", offset.0)
            }
        }
        gimli::AttributeValue::UnitRef(offset) => format!("<{:#x}>", offset.0),
        gimli::AttributeValue::DebugInfoRef(offset) => format!("<{:#x}>", offset.0),
        gimli::AttributeValue::Exprloc(expr) => format!("<expr len={}>", expr.0.len()),
        _ => format!("{:?}", attr.value()),
    }
}

fn format_attr_value_be(
    attr: &gimli::Attribute<EndianSlice<BigEndian>>,
    debug_str: &DebugStr<EndianSlice<BigEndian>>,
) -> String {
    match attr.value() {
        gimli::AttributeValue::Addr(addr) => format!("{:#x}", addr),
        gimli::AttributeValue::Data1(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data2(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data4(d) => format!("{:#x}", d),
        gimli::AttributeValue::Data8(d) => format!("{:#x}", d),
        gimli::AttributeValue::Sdata(d) => format!("{}", d),
        gimli::AttributeValue::Udata(d) => format!("{}", d),
        gimli::AttributeValue::Flag(f) => format!("{}", f),
        gimli::AttributeValue::String(s) => String::from_utf8_lossy(s.slice()).to_string(),
        gimli::AttributeValue::DebugStrRef(offset) => {
            if let Ok(s) = debug_str.get_str(offset) {
                String::from_utf8_lossy(s.slice()).to_string()
            } else {
                format!("<.debug_str+{:#x}>", offset.0)
            }
        }
        gimli::AttributeValue::UnitRef(offset) => format!("<{:#x}>", offset.0),
        gimli::AttributeValue::DebugInfoRef(offset) => format!("<{:#x}>", offset.0),
        gimli::AttributeValue::Exprloc(expr) => format!("<expr len={}>", expr.0.len()),
        _ => format!("{:?}", attr.value()),
    }
}

/// Get raw hex dump of a debug section
pub fn get_debug_section_hex(elf_file: &ElfFile, section_name: &str) -> Option<Vec<u8>> {
    let full_name = if section_name.starts_with(".debug_") {
        section_name.to_string()
    } else {
        format!(".debug_{}", section_name)
    };

    elf_file.get_section_data(&full_name).map(|d| d.to_vec())
}

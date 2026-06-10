#include "ElfReader.hpp"
#include <cstring>

namespace {
  uint16_t read_u16(const uint8_t* bytes) {
    uint16_t value;
    std::memcpy(&value, bytes, 2);
    return value;
  }

  uint32_t read_u32(const uint8_t* bytes) {
    uint32_t value;
    std::memcpy(&value, bytes, 4);
    return value;
  }

  const int HEADER_SIZE = 52;
  const size_t E_MACHINE_OFFSET = 18;
  const uint16_t MACHINE_RISCV = 243;
  const size_t E_SHOFF_OFFSET = 32;
  const size_t E_SHNUM_OFFSET = 48;

  const size_t SECTION_HEADER_SIZE = 40;
  const size_t SH_TYPE_OFFSET = 4;
  const size_t SH_FLAGS_OFFSET = 8;
  const size_t SH_ADDR_OFFSET = 12;
  const size_t SH_OFFSET_OFFSET = 16;
  const size_t SH_SIZE_OFFSET = 20;
  const size_t SH_LINK_OFFSET = 24;

  const size_t SYMTAB_ENTRY_SIZE = 16;
}  // namespace

ElfReader::ElfReader(const uint8_t* elf_f, size_t file_s)
    : elf_file(elf_f), file_size(file_s) {
}

std::expected<ElfParsed, ErrorStates> ElfReader::ParseFile() {
  uint32_t total_offset = 0;
  uint16_t total_count = 0;

  ErrorStates validate_status = ValidateElf(total_offset, total_count);
  if (validate_status != VALID) {
    return std::unexpected(validate_status);
  }

  bool symtab_found = false;

  ErrorStates section_status =
      ParseSectionHeaders(total_offset, total_count, symtab_found);
  if (section_status != VALID) {
    return std::unexpected(section_status);
  }

  std::vector<uint32_t> commands = ExtractCommands(sec_text);
  std::unordered_map<uint32_t, std::string> names;
  std::vector<SymbolTableEntry> symtab_entries;

  if (symtab_found) {
    auto [extracted_names, extracted_entries] = ExtractSymbols();
    return ElfParsed{commands, extracted_names, extracted_entries,
                     sec_text.addr, true};
  }

  return ElfParsed{commands, names, symtab_entries, sec_text.addr, false};
}

ErrorStates ElfReader::ValidateElf(uint32_t& sh_offset, uint16_t& sh_count) {
  if (file_size < HEADER_SIZE)
    return FILE_TO_SMALL;
  if (elf_file[0] != 0x7F or elf_file[1] != 'E' or elf_file[2] != 'L'
      or elf_file[3] != 'F')
    return WRONG_MAGIC;
  if (elf_file[4] != 1)
    return WRONG_MAGIC;
  if (elf_file[5] != 1)
    return WRONG_ENDIANS;
  if (read_u16(elf_file + E_MACHINE_OFFSET) != MACHINE_RISCV)
    return WRONG_ARCHITECTURE;

  sh_offset = read_u32(elf_file + E_SHOFF_OFFSET);
  sh_count = read_u16(elf_file + E_SHNUM_OFFSET);

  return VALID;
}

ErrorStates ElfReader::ParseSectionHeaders(uint32_t total_offset,
                                           uint16_t total_count,
                                           bool& symtab_found) {
  bool text_found = false;
  symtab_found = false;
  uint32_t strtab_number = 0;

  for (uint16_t i = 0; i < total_count; ++i) {
    const uint8_t* current_section =
        elf_file + total_offset + i * SECTION_HEADER_SIZE;

    uint32_t s_type = read_u32(current_section + SH_TYPE_OFFSET);
    uint32_t s_flags = read_u32(current_section + SH_FLAGS_OFFSET);

    if (s_type == 1 and (s_flags & 0x4)) {
      sec_text.addr = read_u32(current_section + SH_ADDR_OFFSET);
      sec_text.offset = read_u32(current_section + SH_OFFSET_OFFSET);
      sec_text.size = read_u32(current_section + SH_SIZE_OFFSET);
      text_found = true;
    } else if (s_type == 2) {
      sec_symtab.offset = read_u32(current_section + SH_OFFSET_OFFSET);
      sec_symtab.size = read_u32(current_section + SH_SIZE_OFFSET);
      strtab_number = read_u32(current_section + SH_LINK_OFFSET);
      symtab_found = true;
    }
  }

  if (!text_found)
    return MISSED_TEXT_SECTION;

  if (symtab_found and strtab_number < total_count) {
    const uint8_t* strtab_pointer =
        elf_file + total_offset + (strtab_number * SECTION_HEADER_SIZE);
    sec_strtab.offset = read_u32(strtab_pointer + SH_OFFSET_OFFSET);
    sec_strtab.size = read_u32(strtab_pointer + SH_SIZE_OFFSET);
  }

  return VALID;
}

std::vector<uint32_t>
ElfReader::ExtractCommands(const SectionLinker& sec_text) {
  std::vector<uint32_t> commands_output;
  for (uint32_t i = 0; i < sec_text.size; i += 4) {
    commands_output.push_back(read_u32(elf_file + sec_text.offset + i));
  }
  return commands_output;
}

std::pair<std::unordered_map<uint32_t, std::string>,
          std::vector<SymbolTableEntry>>
ElfReader::ExtractSymbols() {
  std::unordered_map<uint32_t, std::string> symbols_map;
  std::vector<SymbolTableEntry> entries_output;

  uint32_t total_symbols = sec_symtab.size / SYMTAB_ENTRY_SIZE;

  for (uint32_t i = 0; i < total_symbols; ++i) {
    const uint8_t* current_symbol =
        elf_file + sec_symtab.offset + (i * SYMTAB_ENTRY_SIZE);

    uint32_t s_name = read_u32(current_symbol);
    uint32_t s_value = read_u32(current_symbol + 4);
    uint32_t s_size = read_u32(current_symbol + 8);
    uint8_t s_info = current_symbol[12];
    uint8_t s_other = current_symbol[13];
    uint16_t s_shndx = read_u16(current_symbol + 14);

    uint8_t s_type = s_info & 0x0F;
    uint8_t s_bind = s_info >> 4;
    uint8_t s_vis = s_other & 0x03;

    SymbolTableEntry entry;
    entry.value = s_value;
    entry.size = s_size;

    if (s_type == 0)
      entry.type = "NOTYPE";
    else if (s_type == 1)
      entry.type = "OBJECT";
    else if (s_type == 2)
      entry.type = "FUNC";
    else if (s_type == 3)
      entry.type = "SECTION";
    else if (s_type == 4)
      entry.type = "FILE";
    else
      entry.type = "UNKNOWN";

    if (s_bind == 0)
      entry.bind = "LOCAL";
    else if (s_bind == 1)
      entry.bind = "GLOBAL";
    else if (s_bind == 2)
      entry.bind = "WEAK";
    else
      entry.bind = "UNKNOWN";

    if (s_vis == 0)
      entry.vis = "DEFAULT";
    else if (s_vis == 1)
      entry.vis = "INTERNAL";
    else if (s_vis == 2)
      entry.vis = "HIDDEN";
    else if (s_vis == 3)
      entry.vis = "PROTECTED";

    if (s_shndx == 0)
      entry.index = "UNDEF";
    else if (s_shndx == 0xFFF1)
      entry.index = "ABS";
    else
      entry.index = std::to_string(s_shndx);

    if (s_name < sec_strtab.size) {
      const uint8_t* name_pointer = elf_file + sec_strtab.offset + s_name;
      while (*name_pointer != '\0') {
        entry.name.push_back(static_cast<char>(*name_pointer));
        ++name_pointer;
      }
    }

    if (!entry.name.empty() and (s_type == 2 or s_type == 0)) {
      symbols_map[s_value] = entry.name;
    }

    entries_output.push_back(entry);
  }

  return {symbols_map, entries_output};
}
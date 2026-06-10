#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

enum ErrorStates {
  VALID,
  FILE_TO_SMALL,
  WRONG_MAGIC,
  WRONG_ENDIANS,
  WRONG_ARCHITECTURE,
  MISSED_TEXT_SECTION,
};

struct SymbolTableEntry {
  uint32_t value = 0;
  uint32_t size = 0;
  std::string type;
  std::string bind;
  std::string vis;
  std::string index;
  std::string name;
};

struct ElfParsed {
  std::vector<uint32_t> commands;
  std::unordered_map<uint32_t, std::string> names;
  std::vector<SymbolTableEntry> symtab_entries;
  uint32_t text_addr = 0;
  bool symtab = false;
};

class ElfReader {
 private:
  struct SectionLinker {
    uint32_t offset = 0;
    uint32_t size = 0;
    uint32_t addr = 0;
  };

  SectionLinker sec_text;
  SectionLinker sec_symtab;
  SectionLinker sec_strtab;

  const uint8_t* elf_file;
  size_t file_size;

 public:
  ElfReader(const uint8_t* elf_f, size_t file_s);

  std::expected<ElfParsed, ErrorStates> ParseFile();

 private:
  ErrorStates ValidateElf(uint32_t& sh_offset, uint16_t& sh_count);
  ErrorStates ParseSectionHeaders(uint32_t total_offset, uint16_t total_count,
                                  bool& symtab_found);

  std::vector<uint32_t> ExtractCommands(const SectionLinker& sec_text);
  std::pair<std::unordered_map<uint32_t, std::string>,
            std::vector<SymbolTableEntry>>
  ExtractSymbols();
};
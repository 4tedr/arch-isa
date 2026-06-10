#pragma once

#include "Disassembler.hpp"
#include "ElfReader.hpp"
#include <string>
#include <vector>

class DisasmWriter {
 public:
  static bool WriteToFile(const std::string& output_path,
                          const std::vector<DecodedInstruction>& instructions,
                          const std::vector<SymbolTableEntry>& symtab_entries);
};
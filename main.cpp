#include <fstream>
#include <iostream>
#include <vector>

#include "Disassembler.hpp"
#include "ElfReader.hpp"
#include "OutputWriter.hpp"

int main(int argc, char* argv[]) {
  if (argc != 3) {
    return 0;
  }

  std::string input_path = argv[1];
  std::string output_path = argv[2];

  std::ifstream file(input_path, std::ios::binary | std::ios::ate);
  if (!file.is_open()) {
    return 0;
  }

  std::streamsize file_size = file.tellg();
  file.seekg(0, std::ios::beg);

  std::vector<uint8_t> buffer(file_size);
  if (!file.read(reinterpret_cast<char*>(buffer.data()), file_size)) {
    return 0;
  }
  file.close();

  ElfReader elf_reader(buffer.data(), buffer.size());
  auto elf_parsed = elf_reader.ParseFile();

  if (!elf_parsed.has_value()) {
    return 0;
  }

  Disassembler disasm(elf_parsed.value());

  if (disasm.ScanLabels() != DISASM_VALID) {
    return 0;
  }

  if (disasm.DecodeAll() != DISASM_VALID) {
    return 0;
  }

  bool write_success =
      DisasmWriter::WriteToFile(output_path, disasm.GetDecodedInstructions(),
                                elf_parsed.value().symtab_entries);

  if (!write_success) {
    return 0;
  }

  return 0;
}
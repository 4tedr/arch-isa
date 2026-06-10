#include "OutputWriter.hpp"
#include <cstdio>

bool DisasmWriter::WriteToFile(
    const std::string& output_path,
    const std::vector<DecodedInstruction>& instructions,
    const std::vector<SymbolTableEntry>& symtab_entries) {

  FILE* out_file = std::fopen(output_path.c_str(), "w");
  if (!out_file) {
    return false;
  }

  std::fprintf(out_file, ".text\n");

  for (const auto& inst : instructions) {
    if (!inst.extra_link_name.empty()) {
      std::fprintf(out_file, "%08x <%s>:\n", inst.address,
                   inst.extra_link_name.c_str());
    }

    if (inst.arguments.empty()) {
      std::fprintf(out_file, "%05x:\t%08x\t%7s\n", inst.address, inst.raw_code,
                   inst.name.c_str());
    } else {
      std::fprintf(out_file, "%05x:\t%08x\t%7s\t%s\n", inst.address,
                   inst.raw_code, inst.name.c_str(), inst.arguments.c_str());
    }
  }

  std::fprintf(out_file, "\n");
  std::fprintf(out_file, ".symtab\n");
  std::fprintf(out_file, "Symbol Value              Size Type     Bind     Vis "
                         "      Index Name\n");

  for (size_t i = 0; i < symtab_entries.size(); ++i) {
    const auto& entry = symtab_entries[i];

    std::fprintf(out_file, "[%4i] 0x%-15X %5i %-8s %-8s %-8s %6s %s\n",
                 static_cast<int>(i), entry.value, entry.size,
                 entry.type.c_str(), entry.bind.c_str(), entry.vis.c_str(),
                 entry.index.c_str(), entry.name.c_str());
  }

  std::fclose(out_file);
  return true;
}
#pragma once

#include "ElfReader.hpp"
#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

enum DisasmErrorStates {
  DISASM_VALID,
  UNKNOWN_OPCODE,
};

struct DecodedInstruction {
  uint32_t address = 0;
  uint32_t raw_code = 0;
  std::string name;
  std::string arguments;
  std::string extra_link_name;
};

class Disassembler {
 private:
  ElfParsed elf_data;
  std::unordered_map<uint32_t, std::string> generated_labels;
  uint32_t label_counter = 0;
  std::vector<DecodedInstruction> decoded_instructions;

  const std::array<std::string_view, 32> abi_registers = {
      "zero", "ra", "sp", "gp", "tp",  "t0",  "t1", "t2", "s0", "s1", "a0",
      "a1",   "a2", "a3", "a4", "a5",  "a6",  "a7", "s2", "s3", "s4", "s5",
      "s6",   "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6"};

  std::string_view GetAbiName(uint32_t reg_num);
  std::string GetLabelNameByAddress(uint32_t target_addr);

  DecodedInstruction DecodeSingle(uint32_t cmd, uint32_t address);

  void ParseRType(uint32_t funct3, uint32_t funct7, uint32_t rd, uint32_t rs1,
                  uint32_t rs2, DecodedInstruction& inst);
  void ParseIType(uint32_t cmd, uint32_t opcode, uint32_t funct3, uint32_t rd,
                  uint32_t rs1, DecodedInstruction& inst);
  void ParseSType(uint32_t cmd, uint32_t funct3, uint32_t rs1, uint32_t rs2,
                  DecodedInstruction& inst);
  void ParseBType(uint32_t cmd, uint32_t funct3, uint32_t rs1, uint32_t rs2,
                  uint32_t current_addr, DecodedInstruction& inst);
  void ParseUType(uint32_t cmd, uint32_t opcode, uint32_t rd,
                  DecodedInstruction& inst);
  void ParseJType(uint32_t cmd, uint32_t rd, uint32_t current_addr,
                  DecodedInstruction& inst);

 public:
  Disassembler(const ElfParsed& parsed_elf) : elf_data(parsed_elf) {
  }

  DisasmErrorStates ScanLabels();
  DisasmErrorStates DecodeAll();

  const std::vector<DecodedInstruction>& GetDecodedInstructions() const {
    return decoded_instructions;
  }
  const std::unordered_map<uint32_t, std::string>& GetGeneratedLabels() const {
    return generated_labels;
  }
};
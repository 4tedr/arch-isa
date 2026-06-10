#include "Disassembler.hpp"
#include <cstdint>
#include <sstream>

namespace {
  inline uint32_t GetOpcode(uint32_t cmd) {
    return cmd & 0x7F;
  }
  inline uint32_t GetRd(uint32_t cmd) {
    return (cmd >> 7) & 0x1F;
  }
  inline uint32_t GetFunct3(uint32_t cmd) {
    return (cmd >> 12) & 0x07;
  }
  inline uint32_t GetRs1(uint32_t cmd) {
    return (cmd >> 15) & 0x1F;
  }
  inline uint32_t GetRs2(uint32_t cmd) {
    return (cmd >> 20) & 0x1F;
  }
  inline uint32_t GetFunct7(uint32_t cmd) {
    return (cmd >> 25) & 0x7F;
  }

  inline int32_t GetImmI(uint32_t cmd) {
    int32_t imm = (cmd >> 20) & 0xFFF;
    if (imm & 0x800)
      imm |= 0xFFFFF000;
    return imm;
  }

  inline int32_t GetImmS(uint32_t cmd) {
    int32_t imm = ((cmd >> 7) & 0x1F) | (((cmd >> 25) & 0x7F) << 5);
    if (imm & 0x800)
      imm |= 0xFFFFF000;
    return imm;
  }

  inline int32_t GetImmB(uint32_t cmd) {
    int32_t imm = (((cmd >> 8) & 0xF) << 1) | (((cmd >> 25) & 0x3F) << 5)
                  | (((cmd >> 7) & 0x1) << 11) | (((cmd >> 31) & 0x1) << 12);
    if (imm & 0x1000)
      imm |= 0xFFFFE000;
    return imm;
  }

  inline int32_t GetImmU(uint32_t cmd) {
    return (cmd >> 12) & 0xFFFFF;
  }

  inline int32_t GetImmJ(uint32_t cmd) {
    int32_t imm = (((cmd >> 21) & 0x3FF) << 1) | (((cmd >> 20) & 0x1) << 11)
                  | (((cmd >> 12) & 0xFF) << 12) | (((cmd >> 31) & 0x1) << 20);
    if (imm & 0x100000)
      imm |= 0xFFE00000;
    return imm;
  }
}  // namespace

std::string_view Disassembler::GetAbiName(uint32_t reg_num) {
  return (reg_num < 32) ? abi_registers[reg_num] : "unknown";
}

std::string Disassembler::GetLabelNameByAddress(uint32_t target_addr) {
  if (elf_data.names.find(target_addr) != elf_data.names.end()) {
    return elf_data.names.at(target_addr);
  }
  if (generated_labels.find(target_addr) != generated_labels.end()) {
    return generated_labels.at(target_addr);
  }
  std::stringstream ss;
  ss << "0x" << std::hex << target_addr;
  return ss.str();
}

DisasmErrorStates Disassembler::ScanLabels() {
  uint32_t current_addr = elf_data.text_addr;

  for (size_t i = 0; i < elf_data.commands.size(); ++i) {
    uint32_t cmd = elf_data.commands[i];
    uint32_t opcode = GetOpcode(cmd);

    int32_t target_addr = 0;
    bool is_jump = false;

    if (opcode == 0x63) {
      target_addr = current_addr + GetImmB(cmd);
      is_jump = true;
    } else if (opcode == 0x6F) {
      target_addr = current_addr + GetImmJ(cmd);
      is_jump = true;
    }

    if (is_jump) {
      bool in_symtab = elf_data.names.find(target_addr) != elf_data.names.end();
      bool already_generated =
          generated_labels.find(target_addr) != generated_labels.end();

      if (!in_symtab && !already_generated) {
        generated_labels[target_addr] = "L" + std::to_string(label_counter);
        label_counter++;
      }
    }
    current_addr += 4;
  }
  return DISASM_VALID;
}

DisasmErrorStates Disassembler::DecodeAll() {
  uint32_t current_addr = elf_data.text_addr;

  for (size_t i = 0; i < elf_data.commands.size(); ++i) {
    uint32_t cmd = elf_data.commands[i];
    DecodedInstruction inst = DecodeSingle(cmd, current_addr);

    if (elf_data.names.find(current_addr) != elf_data.names.end()) {
      inst.extra_link_name = elf_data.names[current_addr];
    } else if (generated_labels.find(current_addr) != generated_labels.end()) {
      inst.extra_link_name = generated_labels[current_addr];
    }

    decoded_instructions.push_back(inst);
    current_addr += 4;
  }
  return DISASM_VALID;
}

DecodedInstruction Disassembler::DecodeSingle(uint32_t cmd, uint32_t address) {
  DecodedInstruction inst;
  inst.address = address;
  inst.raw_code = cmd;

  uint32_t opcode = GetOpcode(cmd);
  uint32_t rd = GetRd(cmd);
  uint32_t funct3 = GetFunct3(cmd);
  uint32_t rs1 = GetRs1(cmd);
  uint32_t rs2 = GetRs2(cmd);
  uint32_t funct7 = GetFunct7(cmd);

  switch (opcode) {
  case 0x33:
    ParseRType(funct3, funct7, rd, rs1, rs2, inst);
    break;

  case 0x13:
    ParseIType(cmd, opcode, funct3, rd, rs1, inst);
    break;
  case 0x03:
    ParseIType(cmd, opcode, funct3, rd, rs1, inst);
    break;
  case 0x67:
    ParseIType(cmd, opcode, funct3, rd, rs1, inst);
    break;

  case 0x23:
    ParseSType(cmd, funct3, rs1, rs2, inst);
    break;

  case 0x63:
    ParseBType(cmd, funct3, rs1, rs2, address, inst);
    break;

  case 0x37:
    ParseUType(cmd, opcode, rd, inst);
    break;
  case 0x17:
    ParseUType(cmd, opcode, rd, inst);
    break;

  case 0x6F:
    ParseJType(cmd, rd, address, inst);
    break;

  case 0x73:
    if (cmd == 0x00000073) {
      inst.name = "ecall";
    } else if (cmd == 0x00100073) {
      inst.name = "ebreak";
    } else {
      inst.name = "unknown_instruction";
    }
    inst.arguments = "";
    break;

  default:
    inst.name = "unknown_instruction";
    break;
  }

  return inst;
}

void Disassembler::ParseRType(uint32_t funct3, uint32_t funct7, uint32_t rd,
                              uint32_t rs1, uint32_t rs2,
                              DecodedInstruction& inst) {
  inst.name = "unknown_instruction";
  inst.arguments = std::string(GetAbiName(rd)) + ", "
                   + std::string(GetAbiName(rs1)) + ", "
                   + std::string(GetAbiName(rs2));

  if (funct7 == 0x00) {
    if (funct3 == 0x0)
      inst.name = "add";
    else if (funct3 == 0x1)
      inst.name = "sll";
    else if (funct3 == 0x2)
      inst.name = "slt";
    else if (funct3 == 0x3)
      inst.name = "sltu";
    else if (funct3 == 0x4)
      inst.name = "xor";
    else if (funct3 == 0x5)
      inst.name = "srl";
    else if (funct3 == 0x6)
      inst.name = "or";
    else if (funct3 == 0x7)
      inst.name = "and";
  } else if (funct7 == 0x20) {
    if (funct3 == 0x0)
      inst.name = "sub";
    else if (funct3 == 0x5)
      inst.name = "sra";
  } else if (funct7 == 0x01) {
    if (funct3 == 0x0)
      inst.name = "mul";
    else if (funct3 == 0x1)
      inst.name = "mulh";
    else if (funct3 == 0x2)
      inst.name = "mulhsu";
    else if (funct3 == 0x3)
      inst.name = "mulhu";
    else if (funct3 == 0x4)
      inst.name = "div";
    else if (funct3 == 0x5)
      inst.name = "divu";
    else if (funct3 == 0x6)
      inst.name = "rem";
    else if (funct3 == 0x7)
      inst.name = "remu";
  }
}

void Disassembler::ParseIType(uint32_t cmd, uint32_t opcode, uint32_t funct3,
                              uint32_t rd, uint32_t rs1,
                              DecodedInstruction& inst) {
  inst.name = "unknown_instruction";
  int32_t imm = GetImmI(cmd);

  if (opcode == 0x13) {
    if (funct3 == 0x1) {
      inst.name = "slli";
      imm = imm & 0x1F;
    } else if (funct3 == 0x5) {
      uint32_t funct7 = GetFunct7(cmd);
      inst.name = (funct7 == 0x20) ? "srai" : "srli";
      imm = imm & 0x1F;
    } else {
      if (funct3 == 0x0)
        inst.name = "addi";
      else if (funct3 == 0x2)
        inst.name = "slti";
      else if (funct3 == 0x3)
        inst.name = "sltiu";
      else if (funct3 == 0x4)
        inst.name = "xori";
      else if (funct3 == 0x6)
        inst.name = "ori";
      else if (funct3 == 0x7)
        inst.name = "andi";
    }
    inst.arguments = std::string(GetAbiName(rd)) + ", "
                     + std::string(GetAbiName(rs1)) + ", "
                     + std::to_string(imm);
  } else if (opcode == 0x03) {
    if (funct3 == 0x0)
      inst.name = "lb";
    else if (funct3 == 0x1)
      inst.name = "lh";
    else if (funct3 == 0x2)
      inst.name = "lw";
    else if (funct3 == 0x4)
      inst.name = "lbu";
    else if (funct3 == 0x5)
      inst.name = "lhu";
    inst.arguments = std::string(GetAbiName(rd)) + ", " + std::to_string(imm)
                     + "(" + std::string(GetAbiName(rs1)) + ")";
  } else if (opcode == 0x67) {
    if (funct3 == 0x0)
      inst.name = "jalr";
    inst.arguments = std::string(GetAbiName(rd)) + ", " + std::to_string(imm)
                     + "(" + std::string(GetAbiName(rs1)) + ")";
  }
}

void Disassembler::ParseSType(uint32_t cmd, uint32_t funct3, uint32_t rs1,
                              uint32_t rs2, DecodedInstruction& inst) {
  inst.name = "unknown_instruction";
  int32_t imm = GetImmS(cmd);

  if (funct3 == 0x0)
    inst.name = "sb";
  else if (funct3 == 0x1)
    inst.name = "sh";
  else if (funct3 == 0x2)
    inst.name = "sw";

  inst.arguments = std::string(GetAbiName(rs2)) + ", " + std::to_string(imm)
                   + "(" + std::string(GetAbiName(rs1)) + ")";
}

void Disassembler::ParseBType(uint32_t cmd, uint32_t funct3, uint32_t rs1,
                              uint32_t rs2, uint32_t current_addr,
                              DecodedInstruction& inst) {
  inst.name = "unknown_instruction";
  int32_t imm = GetImmB(cmd);
  uint32_t target_addr = current_addr + imm;
  std::string label_name = GetLabelNameByAddress(target_addr);

  if (funct3 == 0x0)
    inst.name = "beq";
  else if (funct3 == 0x1)
    inst.name = "bne";
  else if (funct3 == 0x4)
    inst.name = "blt";
  else if (funct3 == 0x5)
    inst.name = "bge";
  else if (funct3 == 0x6)
    inst.name = "bltu";
  else if (funct3 == 0x7)
    inst.name = "bgeu";

  std::stringstream args;
  args << GetAbiName(rs1) << ", " << GetAbiName(rs2) << ", " << label_name
       << "; 0x" << std::hex << target_addr;
  inst.arguments = args.str();
}

void Disassembler::ParseUType(uint32_t cmd, uint32_t opcode, uint32_t rd,
                              DecodedInstruction& inst) {
  uint32_t imm = GetImmU(cmd);

  if (opcode == 0x37)
    inst.name = "lui";
  else if (opcode == 0x17)
    inst.name = "auipc";
  else
    inst.name = "unknown_instruction";

  inst.arguments = std::string(GetAbiName(rd)) + ", " + std::to_string(imm);
}

void Disassembler::ParseJType(uint32_t cmd, uint32_t rd, uint32_t current_addr,
                              DecodedInstruction& inst) {
  inst.name = "jal";
  int32_t imm = GetImmJ(cmd);
  uint32_t target_addr = current_addr + imm;
  std::string label_name = GetLabelNameByAddress(target_addr);

  std::stringstream args;
  args << GetAbiName(rd) << ", " << label_name << "; 0x" << std::hex
       << target_addr;
  inst.arguments = args.str();
}
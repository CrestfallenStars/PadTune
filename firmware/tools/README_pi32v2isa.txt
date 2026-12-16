pi32v2isa - open-source pi32v2 instruction table / assembler / disassembler
Author: Julius Vitkauskas, license MIT-0
https://github.com/jvitkauskas/pi32v2-isa

用于反汇编 app_code.bin（pi32v2）。用法：
  import pi32v2isa
  t = pi32v2isa.load('tools/pi32v2isa/isa/pi32v2.toml')
  insn, fields, ln = pi32v2isa.decode(t, data, off)
  print(pi32v2isa.format(insn, fields))

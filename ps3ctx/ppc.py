# SPDX-License-Identifier: GPL-2.0-only
"""Instruction decoding and annotation for file-backed regions."""

import struct
import capstone as cs


class Decoder:
    def references(self, target):
        if self.cpu not in ('PPC', 'PPC64'):
            raise ValueError('Reference search currently supports PowerPC lis pairs')
        for r in self.regions:
            if 'X' not in r.flags:
                continue
            previous = None
            aligned = (-r.va) % 4
            for delta in range(aligned, r.size - 3, 4):
                (word,) = self.unpack('I', r.offset + delta)
                reference = self.ppc_reference(previous, word)
                if reference and reference[1] == target:
                    label = 'address' if reference[0] == 14 else 'load from'
                    yield f'{r.va + delta:#010x}  {label} {target:#x}  (candidate lis pair)'
                previous = word

    def decoder(self):
        configs = {
            'x86': (cs.CS_ARCH_X86, cs.CS_MODE_32, 32),
            'x86-64': (cs.CS_ARCH_X86, cs.CS_MODE_64, 64),
            'PPC': (cs.CS_ARCH_PPC, cs.CS_MODE_32, 32),
            'PPC64': (cs.CS_ARCH_PPC, cs.CS_MODE_64, 64),
            'AArch64': (cs.CS_ARCH_ARM64, 0, 64),
        }
        if self.cpu not in configs:
            raise ValueError(f'No instruction decoder for {self.cpu}')
        arch, mode, bits = configs[self.cpu]
        if bits != self.bits or (arch == cs.CS_ARCH_X86 and self.order == '>'):
            raise ValueError('Unsupported machine and ELF/PE layout combination')
        return cs.Cs(arch, mode | (cs.CS_MODE_BIG_ENDIAN if self.order == '>' else 0))

    def disassemble(self, start, end):
        if end <= start:
            raise ValueError('End must be greater than start')
        region = self.locate(start, end - start, executable=True)
        if region is None:
            raise ValueError(f'{start:#x}..{end:#x} must fit one file-backed executable region')
        if self.cpu in ('PPC', 'PPC64', 'AArch64', 'SPU') and (start % 4 or end % 4):
            raise ValueError('Instruction range must be four-byte aligned')
        offset = region.offset + start - region.va
        code = self.data[offset : offset + end - start]
        if self.cpu == 'SPU':
            from .spu import decode_spu

            for index, (word,) in enumerate(struct.iter_unpack('>I', code)):
                pc = start + 4 * index
                yield f'{pc:08x}: {decode_spu(word, pc)}'
            return
        decoder = self.decoder()
        previous = None
        cursor = start
        for ins in decoder.disasm(code, start):
            note = ''
            if self.cpu in ('PPC', 'PPC64'):
                order = 'little' if self.order == '<' else 'big'
                word = int.from_bytes(ins.bytes, order)
                note = self.ppc_note(previous, word)
                previous = word
            yield f'{ins.address:08x}: {ins.mnemonic:8s} {ins.op_str:28s} {note}'.rstrip()
            cursor += ins.size
        if cursor != end:
            raise ValueError(f'Decoding stopped at {cursor:#x} (invalid or incomplete instruction)')

    def ppc_reference(self, previous, word):
        # Only adjacent lis + consumer pairs; never propagate across other writes or branches.
        if previous is None or previous >> 26 != 15 or (previous >> 16) & 31:
            return None
        reg = (previous >> 21) & 31
        opcode = word >> 26
        if reg == 0 or (word >> 16) & 31 != reg or opcode not in (14, 32, 58):
            return None
        if opcode == 58 and (word & 3 or self.bits != 64):
            return None
        high = struct.unpack('>h', (previous & 0xFFFF).to_bytes(2, 'big'))[0]
        low = struct.unpack('>h', (word & 0xFFFF).to_bytes(2, 'big'))[0]
        va = ((high << 16) + low) % (1 << self.bits)
        return opcode, va

    def ppc_note(self, previous, word):
        reference = self.ppc_reference(previous, word)
        if reference is None:
            return ''
        opcode, va = reference
        if opcode == 14:
            return f'-> {va:#x}' + self.string(va)
        size = 4 if opcode == 32 else 8
        r = self.locate(va, size)
        if r is None:
            return ''
        (value,) = self.unpack('I' if size == 4 else 'Q', r.offset + va - r.va)
        return f'[{va:#x}] = {value:#x}' + self.string(value)

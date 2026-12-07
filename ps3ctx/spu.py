# SPDX-License-Identifier: GPL-2.0-only
"""Cell SPU decoder ported from RPCS3 SPUOpcodes.h and SPUDisAsm.{cpp,h}.

Upstream revision ee50b804ac62483b452daa1e6df80ffed1e72c99.
See RPCS3-LICENSE.txt for the license.
"""

# Entries are (low dispatch bits occupied by operands, opcode, mnemonic, operands).
OPCODES = (
    (0, 0x0, 'stop', '{stop:#x}'),
    (0, 0x1, 'lnop', ''),
    (0, 0x2, 'sync', ''),
    (0, 0x3, 'dsync', ''),
    (0, 0xC, 'mfspr', '{rt},spr{a}'),
    (0, 0xD, 'rdch', '{rt},{channel}'),
    (0, 0xF, 'rchcnt', '{rt},{channel}'),
    (0, 0x40, 'sf', '{rt},{ra},{rb}'),
    (0, 0x41, 'or', '{rt},{ra},{rb}'),
    (0, 0x42, 'bg', '{rt},{ra},{rb}'),
    (0, 0x48, 'sfh', '{rt},{ra},{rb}'),
    (0, 0x49, 'nor', '{rt},{ra},{rb}'),
    (0, 0x53, 'absdb', '{rt},{ra},{rb}'),
    (0, 0x58, 'rot', '{rt},{ra},{rb}'),
    (0, 0x59, 'rotm', '{rt},{ra},{rb}'),
    (0, 0x5A, 'rotma', '{rt},{ra},{rb}'),
    (0, 0x5B, 'shl', '{rt},{ra},{rb}'),
    (0, 0x5C, 'roth', '{rt},{ra},{rb}'),
    (0, 0x5D, 'rothm', '{rt},{ra},{rb}'),
    (0, 0x5E, 'rotmah', '{rt},{ra},{rb}'),
    (0, 0x5F, 'shlh', '{rt},{ra},{rb}'),
    (0, 0x78, 'roti', '{rt},{ra},{si7}'),
    (0, 0x79, 'rotmi', '{rt},{ra},{si7}'),
    (0, 0x7A, 'rotmai', '{rt},{ra},{si7}'),
    (0, 0x7B, 'shli', '{rt},{ra},{si7}'),
    (0, 0x7C, 'rothi', '{rt},{ra},{si7}'),
    (0, 0x7D, 'rothmi', '{rt},{ra},{si7}'),
    (0, 0x7E, 'rotmahi', '{rt},{ra},{si7}'),
    (0, 0x7F, 'shlhi', '{rt},{ra},{si7}'),
    (0, 0xC0, 'a', '{rt},{ra},{rb}'),
    (0, 0xC1, 'and', '{rt},{ra},{rb}'),
    (0, 0xC2, 'cg', '{rt},{ra},{rb}'),
    (0, 0xC8, 'ah', '{rt},{ra},{rb}'),
    (0, 0xC9, 'nand', '{rt},{ra},{rb}'),
    (0, 0xD3, 'avgb', '{rt},{ra},{rb}'),
    (0, 0x10C, 'mtspr', 'spr{a},{rt}'),
    (0, 0x10D, 'wrch', '{channel},{rt}'),
    (0, 0x128, 'biz', '{rt},{ra}'),
    (0, 0x129, 'binz', '{rt},{ra}'),
    (0, 0x12A, 'bihz', '{rt},{ra}'),
    (0, 0x12B, 'bihnz', '{rt},{ra}'),
    (0, 0x140, 'stopd', '{rc},{ra},{rb}'),
    (0, 0x144, 'stqx', '{rt},{ra},{rb}'),
    (0, 0x1A8, 'bi', '{ra}'),
    (0, 0x1A9, 'bisl', '{rt},{ra}'),
    (0, 0x1AA, 'iret', '{ra}'),
    (0, 0x1AB, 'bisled', '{rt},{ra}'),
    (0, 0x1AC, 'hbr', '{hint},{ra}'),
    (0, 0x1B0, 'gb', '{rt},{ra}'),
    (0, 0x1B1, 'gbh', '{rt},{ra}'),
    (0, 0x1B2, 'gbb', '{rt},{ra}'),
    (0, 0x1B4, 'fsm', '{rt},{ra}'),
    (0, 0x1B5, 'fsmh', '{rt},{ra}'),
    (0, 0x1B6, 'fsmb', '{rt},{ra}'),
    (0, 0x1B8, 'frest', '{rt},{ra}'),
    (0, 0x1B9, 'frsqest', '{rt},{ra}'),
    (0, 0x1C4, 'lqx', '{rt},{ra},{rb}'),
    (0, 0x1CC, 'rotqbybi', '{rt},{ra},{rb}'),
    (0, 0x1CD, 'rotqmbybi', '{rt},{ra},{rb}'),
    (0, 0x1CF, 'shlqbybi', '{rt},{ra},{rb}'),
    (0, 0x1D4, 'cbx', '{rt},{ra},{rb}'),
    (0, 0x1D5, 'chx', '{rt},{ra},{rb}'),
    (0, 0x1D6, 'cwx', '{rt},{ra},{rb}'),
    (0, 0x1D7, 'cdx', '{rt},{ra},{rb}'),
    (0, 0x1D8, 'rotqbi', '{rt},{ra},{rb}'),
    (0, 0x1D9, 'rotqmbi', '{rt},{ra},{rb}'),
    (0, 0x1DB, 'shlqbi', '{rt},{ra},{rb}'),
    (0, 0x1DC, 'rotqby', '{rt},{ra},{rb}'),
    (0, 0x1DD, 'rotqmby', '{rt},{ra},{rb}'),
    (0, 0x1DF, 'shlqby', '{rt},{ra},{rb}'),
    (0, 0x1F0, 'orx', '{rt},{ra}'),
    (0, 0x1F4, 'cbd', '{rt},{ra},{si7}'),
    (0, 0x1F5, 'chd', '{rt},{ra},{si7}'),
    (0, 0x1F6, 'cwd', '{rt},{ra},{si7}'),
    (0, 0x1F7, 'cdd', '{rt},{ra},{si7}'),
    (0, 0x1F8, 'rotqbii', '{rt},{ra},{si7}'),
    (0, 0x1F9, 'rotqmbii', '{rt},{ra},{si7}'),
    (0, 0x1FB, 'shlqbii', '{rt},{ra},{si7}'),
    (0, 0x1FC, 'rotqbyi', '{rt},{ra},{si7}'),
    (0, 0x1FD, 'rotqmbyi', '{rt},{ra},{si7}'),
    (0, 0x1FF, 'shlqbyi', '{rt},{ra},{si7}'),
    (0, 0x201, 'nop', '{rt}'),
    (0, 0x240, 'cgt', '{rt},{ra},{rb}'),
    (0, 0x241, 'xor', '{rt},{ra},{rb}'),
    (0, 0x248, 'cgth', '{rt},{ra},{rb}'),
    (0, 0x249, 'eqv', '{rt},{ra},{rb}'),
    (0, 0x250, 'cgtb', '{rt},{ra},{rb}'),
    (0, 0x253, 'sumb', '{rt},{ra},{rb}'),
    (0, 0x258, 'hgt', '{rt},{ra},{rb}'),
    (0, 0x2A5, 'clz', '{rt},{ra}'),
    (0, 0x2A6, 'xswd', '{rt},{ra}'),
    (0, 0x2AE, 'xshw', '{rt},{ra}'),
    (0, 0x2B4, 'cntb', '{rt},{ra}'),
    (0, 0x2B6, 'xsbh', '{rt},{ra}'),
    (0, 0x2C0, 'clgt', '{rt},{ra},{rb}'),
    (0, 0x2C1, 'andc', '{rt},{ra},{rb}'),
    (0, 0x2C2, 'fcgt', '{rt},{ra},{rb}'),
    (0, 0x2C3, 'dfcgt', '{rt},{ra},{rb}'),
    (0, 0x2C4, 'fa', '{rt},{ra},{rb}'),
    (0, 0x2C5, 'fs', '{rt},{ra},{rb}'),
    (0, 0x2C6, 'fm', '{rt},{ra},{rb}'),
    (0, 0x2C8, 'clgth', '{rt},{ra},{rb}'),
    (0, 0x2C9, 'orc', '{rt},{ra},{rb}'),
    (0, 0x2CA, 'fcmgt', '{rt},{ra},{rb}'),
    (0, 0x2CB, 'dfcmgt', '{rt},{ra},{rb}'),
    (0, 0x2CC, 'dfa', '{rt},{ra},{rb}'),
    (0, 0x2CD, 'dfs', '{rt},{ra},{rb}'),
    (0, 0x2CE, 'dfm', '{rt},{ra},{rb}'),
    (0, 0x2D0, 'clgtb', '{rt},{ra},{rb}'),
    (0, 0x2D8, 'hlgt', '{rt},{ra},{rb}'),
    (0, 0x35C, 'dfma', '{rt},{ra},{rb}'),
    (0, 0x35D, 'dfms', '{rt},{ra},{rb}'),
    (0, 0x35E, 'dfnms', '{rt},{ra},{rb}'),
    (0, 0x35F, 'dfnma', '{rt},{ra},{rb}'),
    (0, 0x3C0, 'ceq', '{rt},{ra},{rb}'),
    (0, 0x3CE, 'mpyhhu', '{rt},{ra},{rb}'),
    (0, 0x340, 'addx', '{rt},{ra},{rb}'),
    (0, 0x341, 'sfx', '{rt},{ra},{rb}'),
    (0, 0x342, 'cgx', '{rt},{ra},{rb}'),
    (0, 0x343, 'bgx', '{rt},{ra},{rb}'),
    (0, 0x346, 'mpyhha', '{rt},{ra},{rb}'),
    (0, 0x34E, 'mpyhhau', '{rt},{ra},{rb}'),
    (0, 0x398, 'fscrrd', '{rt}'),
    (0, 0x3B8, 'fesd', '{rt},{ra}'),
    (0, 0x3B9, 'frds', '{rt},{ra}'),
    (0, 0x3BA, 'fscrwr', '{rt},{ra}'),
    (0, 0x3BF, 'dftsv', '{rt},{ra},{si7}'),
    (0, 0x3C2, 'fceq', '{rt},{ra},{rb}'),
    (0, 0x3C3, 'dfceq', '{rt},{ra},{rb}'),
    (0, 0x3C4, 'mpy', '{rt},{ra},{rb}'),
    (0, 0x3C5, 'mpyh', '{rt},{ra},{rb}'),
    (0, 0x3C6, 'mpyhh', '{rt},{ra},{rb}'),
    (0, 0x3C7, 'mpys', '{rt},{ra},{rb}'),
    (0, 0x3C8, 'ceqh', '{rt},{ra},{rb}'),
    (0, 0x3CA, 'fcmeq', '{rt},{ra},{rb}'),
    (0, 0x3CB, 'dfcmeq', '{rt},{ra},{rb}'),
    (0, 0x3CC, 'mpyu', '{rt},{ra},{rb}'),
    (0, 0x3D0, 'ceqb', '{rt},{ra},{rb}'),
    (0, 0x3D4, 'fi', '{rt},{ra},{rb}'),
    (0, 0x3D8, 'heq', '{rt},{ra},{rb}'),
    (1, 0x1D8, 'cflts', '{rt},{ra},{i8}'),
    (1, 0x1D9, 'cfltu', '{rt},{ra},{i8}'),
    (1, 0x1DA, 'csflt', '{rt},{ra},{i8}'),
    (1, 0x1DB, 'cuflt', '{rt},{ra},{i8}'),
    (2, 0x40, 'brz', '{rt},{relative}'),
    (2, 0x41, 'stqa', '{rt},{absolute}'),
    (2, 0x42, 'brnz', '{rt},{relative}'),
    (2, 0x44, 'brhz', '{rt},{relative}'),
    (2, 0x46, 'brhnz', '{rt},{relative}'),
    (2, 0x47, 'stqr', '{rt},{relative}'),
    (2, 0x60, 'bra', '{absolute}'),
    (2, 0x61, 'lqa', '{rt},{absolute}'),
    (2, 0x62, 'brasl', '{rt},{absolute}'),
    (2, 0x64, 'br', '{relative}'),
    (2, 0x65, 'fsmbi', '{rt},{i16}'),
    (2, 0x66, 'brsl', '{rt},{relative}'),
    (2, 0x67, 'lqr', '{rt},{relative}'),
    (2, 0x81, 'il', '{rt},{si16}'),
    (2, 0x82, 'ilhu', '{rt},{i16}'),
    (2, 0x83, 'ilh', '{rt},{i16}'),
    (2, 0xC1, 'iohl', '{rt},{i16}'),
    (3, 0x4, 'ori', '{rt},{ra},{si10}'),
    (3, 0x5, 'orhi', '{rt},{ra},{si10}'),
    (3, 0x6, 'orbi', '{rt},{ra},{u8}'),
    (3, 0xC, 'sfi', '{rt},{ra},{si10}'),
    (3, 0xD, 'sfhi', '{rt},{ra},{si10}'),
    (3, 0x14, 'andi', '{rt},{ra},{si10}'),
    (3, 0x15, 'andhi', '{rt},{ra},{si10}'),
    (3, 0x16, 'andbi', '{rt},{ra},{u8}'),
    (3, 0x1C, 'ai', '{rt},{ra},{si10}'),
    (3, 0x1D, 'ahi', '{rt},{ra},{si10}'),
    (3, 0x24, 'stqd', '{rt},{disp}({ra})'),
    (3, 0x34, 'lqd', '{rt},{disp}({ra})'),
    (3, 0x44, 'xori', '{rt},{ra},{si10}'),
    (3, 0x45, 'xorhi', '{rt},{ra},{si10}'),
    (3, 0x46, 'xorbi', '{rt},{ra},{u8}'),
    (3, 0x4C, 'cgti', '{rt},{ra},{si10}'),
    (3, 0x4D, 'cgthi', '{rt},{ra},{si10}'),
    (3, 0x4E, 'cgtbi', '{rt},{ra},{si10}'),
    (3, 0x4F, 'hgti', '{rt},{ra},{si10}'),
    (3, 0x5C, 'clgti', '{rt},{ra},{si10}'),
    (3, 0x5D, 'clgthi', '{rt},{ra},{si10}'),
    (3, 0x5E, 'clgtbi', '{rt},{ra},{si10}'),
    (3, 0x5F, 'hlgti', '{rt},{ra},{si10}'),
    (3, 0x74, 'mpyi', '{rt},{ra},{si10}'),
    (3, 0x75, 'mpyui', '{rt},{ra},{si10}'),
    (3, 0x7C, 'ceqi', '{rt},{ra},{si10}'),
    (3, 0x7D, 'ceqhi', '{rt},{ra},{si10}'),
    (3, 0x7E, 'ceqbi', '{rt},{ra},{si10}'),
    (3, 0x7F, 'heqi', '{rt},{ra},{si10}'),
    (4, 0x8, 'hbra', '{hint},{absolute}'),
    (4, 0x9, 'hbrr', '{hint},{relative}'),
    (4, 0x21, 'ila', '{rt},{i18}'),
    (7, 0x8, 'selb', '{rt4},{ra},{rb},{rc}'),
    (7, 0xB, 'shufb', '{rt4},{ra},{rb},{rc}'),
    (7, 0xC, 'mpya', '{rt4},{ra},{rb},{rc}'),
    (7, 0xD, 'fnms', '{rt4},{ra},{rb},{rc}'),
    (7, 0xE, 'fma', '{rt4},{ra},{rb},{rc}'),
    (7, 0xF, 'fms', '{rt4},{ra},{rb},{rc}'),
)


CHANNELS = {
    0: 'SPU_RdEventStat',
    1: 'SPU_WrEventMask',
    2: 'SPU_WrEventAck',
    3: 'SPU_RdSigNotify1',
    4: 'SPU_RdSigNotify2',
    7: 'SPU_WrDec',
    8: 'SPU_RdDec',
    9: 'MFC_WrMSSyncReq',
    11: 'SPU_RdEventMask',
    12: 'MFC_RdTagMask',
    13: 'SPU_RdMachStat',
    14: 'SPU_WrSRR0',
    15: 'SPU_RdSRR0',
    16: 'MFC_LSA',
    17: 'MFC_EAH',
    18: 'MFC_EAL',
    19: 'MFC_Size',
    20: 'MFC_TagID',
    21: 'MFC_Cmd',
    22: 'MFC_WrTagMask',
    23: 'MFC_WrTagUpdate',
    24: 'MFC_RdTagStat',
    25: 'MFC_RdListStallStat',
    26: 'MFC_WrListStallAck',
    27: 'MFC_RdAtomicStat',
    28: 'SPU_WrOutMbox',
    29: 'SPU_RdInMbox',
    30: 'SPU_WrOutIntrMbox',
    69: 'SPU_Set_Bkmk_Tag',
    70: 'SPU_PM_Start_Ev',
    71: 'SPU_PM_Stop_Ev',
}


def _build_dispatch():
    table = [None] * 2048
    for operand_bits, opcode, mnemonic, operands in OPCODES:
        first = opcode << operand_bits
        for slot in range(first, first + (1 << operand_bits)):
            table[slot] = mnemonic, operands
    return table


DISPATCH = _build_dispatch()


def signed(value, width):
    sign = 1 << (width - 1)
    return (value ^ sign) - sign


def decode_spu(word, pc):
    """Render one big-endian instruction word at its local-store PC."""
    entry = DISPATCH[word >> 21]
    unknown = f'.word 0x{word:08x}'
    if entry is None:
        return unknown
    mnemonic, operands = entry
    t = word & 127
    a = (word >> 7) & 127
    b = (word >> 14) & 127
    if mnemonic == 'stop' and b:
        return unknown
    if mnemonic in ('bi', 'bisl', 'bisled', 'iret', 'biz', 'binz', 'bihz', 'bihnz'):
        interrupt = (word >> 18) & 3
        if interrupt == 3:
            return unknown
        mnemonic += ('', 'e', 'd')[interrupt]
    if word & (1 << 20):
        mnemonic = {'sync': 'syncc', 'hbr': 'hbrp'}.get(mnemonic, mnemonic)
    immediate = (word >> 7) & 0xFFFF
    absolute = (immediate << 2) & 0x3FFFC
    relative = (pc + absolute) & 0x3FFFC
    # HBR has a different location for the high two bits of the signed hint offset.
    hint_shift = 14 if mnemonic in ('hbr', 'hbrp') else 23
    hint_offset = signed((((word >> hint_shift) & 3) << 7) | t, 9)
    si10 = signed((word >> 14) & 1023, 10)
    args = operands.format(
        rt=f'r{t}',
        rc=f'r{t}',
        ra=f'r{a}',
        rb=f'r{b}',
        rt4=f'r{(word >> 21) & 127}',
        stop=word & 0x3FFF,
        channel=CHANNELS.get(a, f'ch{a}'),
        a=a,
        absolute=hex(absolute),
        relative=hex(relative),
        hint=hex((pc + 4 * hint_offset) & 0x3FFFC),
        si7=signed(b, 7),
        i8=(word >> 14) & 255,
        u8=si10 & 255,
        si10=si10,
        disp=16 * si10,
        i16=immediate,
        si16=signed(immediate, 16),
        i18=(word >> 7) & 0x3FFFF,
    )
    text = f'{mnemonic} {args}'.rstrip()
    if mnemonic in ('lqr', 'stqr', 'lqa', 'stqa'):
        address = relative if mnemonic.endswith('r') else absolute
        text += f'  # LS {address & 0x3FFF0:#x}'
    return text

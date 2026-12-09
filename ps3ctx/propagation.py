# SPDX-License-Identifier: GPL-2.0-only
"""Conservative basic-block propagation of PPU address constants."""

import struct


def signed16(w):
    return ((w & 65535) ^ 32768) - 32768


def displacements(im, start, end, toc):
    offset = im.offset(start, end - start)
    code = memoryview(im.data)[offset : offset + end - start]
    # Drop competing incoming register states at direct branch destinations.
    joins = set()
    for i, (w,) in enumerate(struct.iter_unpack('>I', code)):
        op = w >> 26
        if op in (16, 18) and not w & 1:
            bits = 26 if op == 18 else 16
            sign = 1 << (bits - 1)
            delta = ((w & ((1 << bits) - 4)) ^ sign) - sign
            joins.add(delta if w & 2 else start + 4 * i + delta)

    regs = {}
    for i, (w,) in enumerate(struct.iter_unpack('>I', code)):
        pc = start + 4 * i
        if pc in joins:
            regs.clear()
        op, rt, ra, rb = w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31
        xo = w >> 1 & 1023
        if op in (16, 18) or (op == 19 and xo in (16, 528)):
            if w & 1:
                for reg in (0, *range(3, 13)):
                    regs.pop(reg, None)
            else:
                regs.clear()
            continue
        if op == 15 and ra == 0:
            regs[rt] = ((w & 65535) << 16, 'pair')
        elif op == 14 and ra and ra in regs:
            val, kind = regs[ra]
            regs[rt] = ((val + signed16(w)) & 0xFFFFFFFF, kind)
        elif op == 24 and rt in regs:
            val, kind = regs[rt]
            regs[ra] = (val | (w & 65535), kind)
        elif op == 31 and xo == 444 and rt == rb:
            if rt in regs:
                regs[ra] = regs[rt]
            else:
                regs.pop(ra, None)
        elif op == 31 and xo in (19, 339, 371):
            # mfcr/mfocrf, mfspr (mflr, mfctr) and mftb write only rt. Prologues put mflr between
            # a TOC load and its use, so clearing every register here lost those reads.
            regs.pop(rt, None)
        elif op == 31 and xo in (0, 32, 144, 467):
            pass  # cmp, cmpl, mtcrf and mtspr (mtlr, mtctr) write no general register
        elif 32 <= op <= 55 or op in (58, 62):
            ds = op in (58, 62)
            if ds and (w & 3) > (2 if op == 58 else 1):
                regs.clear()
                continue
            disp = signed16(w & ~3 if ds else w)
            updated = (w & 3) == 1 if ds else op % 2 and op not in (46, 47)
            field = None
            if ra and ra in regs:
                val, kind = regs[ra]
                field = (val + disp) & 0xFFFFFFFF
                yield pc, field, kind + '+disp', start
            if op == 46:
                for reg in range(rt, 32):
                    regs.pop(reg, None)
            elif op in (32, 33, 34, 35, 40, 41, 42, 43, 58):
                regs.pop(rt, None)
            if updated:
                if field is not None:
                    regs[ra] = (field, kind)
                else:
                    regs.pop(ra, None)
            if ra == 2 and toc is not None and (op == 32 or (op == 58 and w & 3 == 0)):
                width = 4 if op == 32 else 8
                slot = (toc + disp) & 0xFFFFFFFF
                region = im.locate(slot, width)
                if region:
                    (val,) = im.unpack('I' if width == 4 else 'Q', region.offset + slot - region.va)
                    if im.mapped(val):
                        regs[rt] = (val, 'toc')
        elif op in (7, 8, 12, 13, 14, 15):
            regs.pop(rt, None)
        elif op in (20, 21, 23, 24, 25, 26, 27, 28, 29, 30):
            regs.pop(ra, None)
        elif op not in (10, 11, 59, 63):
            # Unknown write set. Discard constants instead of inventing a use.
            regs.clear()

# Roadmap

## Open gaps

None known. The gaps from the case 6 rerun (8.5/10) are closed: `--thread` takes a thread id, long lines keep their end, and SPU recompiler notes are marked. Next: a third run of case 6.

### Closed in this round (from the case 6 rerun)

- **A thread by its id.** Seven threads are called CThread; `timeline` with thread `PPU 0x1000010` found nothing, because the filter matches names only.
- **The end of long lines.** Event and search rows are cut at 180–200 characters, so the trophy error lost its "(error=Not found)"; the session read the line from the log.
- **SPU compiler messages.** `SPU block is a loop`, `GETLLAR pattern` and `PUTLLC pattern breakage` are notes from compiling SPU code, not signs the code is running or stuck, but nothing says so; the session took them as a lead and advised SPU settings.

### Closed in the previous round (from the first run of case 6, 9/10)

- **Free-text search of the log.** The session grepped the log for module and call names (`cellPad`, `cellGameDataCheck`, `sys_ppu_thread_yield`, "Possible deadlock"); no tool searches line text.
- **A call's rate before the first usage list.** RPCS3's first list came at 0:40.8 and holds each call's whole total so far, so `calls` gives no rate for it; the session read the list to see that `sys_ppu_thread_yield` had run about 5 million a second since boot.
- **The controller setup.** The header has the audio and microphone settings but not the pad handler or whether a pad was connected; the session grepped the input lines.

## Next steps

- **Live check (L1).** Run ps3ctx against a log while RPCS3 is still writing it.
- **More games.** Each new game so far exposed something Blitz never did. Keep blind-testing until a run needs no raw reads.
- **Stack dumps on official builds.** `stuck` needs symbols; official RPCS3 builds ship without a PDB, so silent hangs there can only be read from the log.
- **Other emulators.** The design (an event index with sources, a quiet-thread view, signatures, sealed blind tests) could serve as a reference for tools for other emulators.

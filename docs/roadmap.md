# Roadmap

## Open gaps

None known in frame counting. Next: the negative control (case 8, Armored Core 4 with a file missing from the game copy), so a run that links any failure to a known issue loses points.

### Closed in this round (found while preparing case 8)

- **False zero frames from load bursts.** Armored Core 4 does not present through `sys_rsx_context_attribute`; it calls it only while loading. The case 8 log read `0,0,0,363,0` with two zero flags while RPCS3 showed about 30 FPS: logs under six intervals skipped the check, and one burst over 30 made the whole counter trusted. The counter is now trusted only when it is steady (three or more intervals of 30 or more, in at least half the intervals from the first to the last of them); short logs are checked too.

### Closed in this round (from the third run of case 7, 9/10, no raw-log reads)

- **Whose state a context event is.** The event read `main_thread at the fatal error (RSX): … in sys_semaphore_wait`, where `(RSX)` named the thread that failed; the session reported main_thread as waiting on RSX. It now reads "main_thread's state when RSX hit the fatal error", and for any thread but the one that failed it adds that the log does not say what the thread waits on.

### Closed before it (from the case 7 rerun, 8.5/10, no raw-log reads)

- **Matching the issue by evidence.** Issue 19465's reports say the game "goes black and stops responding"; the log says RSX stopped on a fatal error in `VKGSRender::bind_texture_env`. The session read these as different failures and ruled the issue out, though the three logs attached to it end in the same fatal error. `known_issues` now reads the open issues' attached logs and marks those that fail in the same function, and `fatal=` says how a fatal error looks to a player.

### Closed after the first run of case 7 (8/10, two raw-log reads)

- **The fatal error's place.** RPCS3 writes where a fatal error happened (`VKDraw.cpp:806`, `VKGSRender::bind_texture_env`, the OS's last error code) on the line after the `·F` line, without a log prefix. No tool showed it and `search` could not find it, so the session read the log.
- **The summary's reach.** The summary lists events from the start of the log, so on a 24-minute run its list ended at 7:13, long before the fatal error at 23:28.
- **The issue's text and comments.** `known_issues` cut the issue's opening text mid-sentence and read no comments, so the session could not confirm the match (the reporter's builds and the bisect are in the comments).
- **The title search.** `in:title "[PROTOTYPE]™"` finds nothing on GitHub; only the serial search found issue 19465.
- **GPU driver and VRAM limit.** The header named the GPU but not its driver or the VRAM limit setting; the session grepped for them.

### Closed after the third run of case 6 (8/10, no raw-log reads)

- **Reading the known issues.** `known_issues` names the game's issue search, compatibility entry and wiki page, but no tool reads them, and a blind session works from the tools alone. All three runs of case 6 left the known bug unconfirmed; the third took the stalled load for a finished one and suggested the game was waiting for input. Issue 12465's title ("crash during first screen when input is detected") would have settled it. A tool could fetch the open RPCS3 issues whose title names the game (the GitHub search API, sending only the game's title).

### Closed before it (from the case 6 rerun, 8.5/10)

`--thread` takes a thread id, long lines keep their end, and SPU recompiler notes are marked.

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

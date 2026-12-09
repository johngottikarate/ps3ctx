# Roadmap

## Release

Version 1.0.1 (2026-12-09; 1.0.0 the same day): GPL-2.0-only, installable with `pip install .` (the `ps3ctx` command), and its unit tests
run on GitHub for Windows, Linux and macOS at every push. The repository's history was checked for logs, EBOOTs, keys,
user names, passwords, IPs and the Blitz EBOOT's hidden strings before any thought of going public; none were found.
Jonny made the repository public on 2026-12-08 with 0.9.0 as a pre-release; 1.0 waited on blind runs on new games that
score 9 or more, and runs 29–31 (FIFA 15, Plants vs. Zombies: Garden Warfare, Fight Night Round 4: 10, 9.5, 9.5) met
it. 1.0.1 reads other players' logs correctly (several boots, laptop GPUs, device losses, older builds). Release
notes: `docs/releases/`.

## Open gaps

Case 1's lookup-off rerun, the last of them, scored 9; what sent it to the raw dump is closed below. Next: an issue-search token (needs Jonny's OK, it changes the network behaviour), the live L1 check, and more negative controls and failure kinds. `kernel` has no real dump with a deadlock among the game's locks yet; when a game freezes that way, its Log All dump becomes a check.

Case 12's fourth run (run 35) scored 9 with no raw-log reads and showed no new gap: the half point it missed needs evidence the log does not hold (which side waited on which).

### Closed in this round (case 12, third run, run 34, 8.75/10, no raw reads)

- **The RSX hint left room to pick a side.** It ended "the log alone does not say which side waited on which", and the session concluded RSX only went quiet because the game stopped sending frames. It now says both readings fit, neither is ruled out, and a Kernel Explorer dump taken while frozen, or an issue about an RSX hang, tells them apart.
- **RSX's slow end at the stop read as clearing it.** `rsx::thread is too sleepy` while stopping shows in normal stops too (FIFA 15, nothing wrong, has one); the note says so. It was also cut in the middle by the timeline's line limit, so `gpu` events now arrive whole (P2.39).

### Closed before it (the RSX link both case 12 runs missed)

- **RSX going silent at a freeze.** Portal 2's real cause was an RSX deadlock (RPCS3 PR 20100). In boot 1 RSX logged a warning every frame, 30 a second, and logged nothing after 2:06.173, the moment the game's threads blocked; `quiet` listed it among the others, and both runs blamed the game's own threads. A stop whose frames fell now says when RSX went silent if it had logged steadily, and whether with the blocked threads, before them or after; the `known_issues` hint then points to RSX or graphics hangs first. Boot 2 has no RSX lines near its freeze and gets nothing; of 41 real logs only Portal 2's boot 1 gets it (P2.44).

### Closed before it (case 12 rerun, run 33, 7.5/10, 3 raw reads)

Run 32's gaps held: the thread states were read through the tools and boot 1's freeze was found.

- **The waits RPCS3 cuts short at a stop.** RPCS3 logs each one with its length (`'sys_semaphore_wait' aborted (34.557083s)`), so threads that blocked at the same moment give the time the game stopped making progress; nothing summarized them, and the session read both boots' stop lines raw. When the frames had fallen before a stop, `boots=` and `ended=` now name the threads that blocked within a second of each other (Portal 2: seven at 2:06.14, nine at 3:46.03–3:46.46) and the game threads not waiting long then, with their place. Threads idle since before the last normal interval, and stops after RPCS3 froze emulation on an error, are left out: of 41 real logs only Portal 2's two freezes get it (P2.44).
- Left open: the session also read one thread's registers, which the `context` event keeps in its fields but the MCP timeline does not print. The loop and call stack it does print were enough for the diagnosis.

### Closed before it (case 12, Portal 2 on macOS, run 32, 7/10, 5 raw reads)

The first blind case from another player's machine (RPCS3 issue 20048: macOS, Apple M4 Pro, two boots that both froze while loading, no fatal error).

- **Thread states written with no fatal error.** RPCS3 wrote 18 during the run; ps3ctx read them only at a fatal error and said so, which sent the session to the raw log five times for main_thread's state at the freeze. They are now `context` events marked as not a crash state, with the call stack and the instructions from the thread's CTR or CIA (main_thread's polling loop: `mftb`, compare, branch back), and `thread_states=` lists them (P2.44).
- **A boot that froze before the player stopped it.** `boots=` said only that the game did not quit in time, which alone does not show a hang, so the session called boot 1 fine. Each stop now says whether the frames fell in the last interval before it (boot 1: to 65 per 10 s from about 299; boot 2: to 0) or held.

### Closed before it (other players' logs, after 1.0)

Every real log before this came from one Windows PC with one NVIDIA card on one RPCS3 build. 24 logs attached to 21 RPCS3 issues with a known outcome (builds 0.0.5 to 0.0.44; Windows, Linux on x86 and ARM, macOS on Apple silicon; NVIDIA, AMD, Intel, Apple and Mali GPUs) were read with `log summary` and compared with what each issue found. They stay in the lab, uncommitted; the shapes they showed are in one synthetic test.

- **Older builds' start time** (`2022-06- 7T18:57:36`) stopped the summary with an error. It is read now; a time that still does not read is left out.
- **Several boots in one log.** RPCS3 keeps one log until it is closed, and 11 of the 24 held more than one boot (Ridge Racer 7: four); `ended=` described the first. `boots=` lists each and how it ended, and `ended=` is the last boot of the game.
- **A firmware boot first.** RPCS3 booting its own `dev_flash` folder made Skate 2's title `sys`. That boot is marked as not the game, and the title is the game's.
- **The GPU on a laptop.** RPCS3 lists every Vulkan device, and the summary took the last listed: the integrated Intel GPU on four NVIDIA laptops, and `llvmpipe` (a software renderer) on two. It is now the config's Adapter, and the others are in `gpu_others`.
- **A fatal error written on the next lines** (`SYS: ` then `Segfault reading location …`, a crash in RPCS3's own code) showed as empty, and one with no thread showed a blank name. The message is read from those lines; the thread reads 'an RPCS3 thread'.
- **Older builds' unquoted function** (`in function poke_query`) was not read as a place in RPCS3's code, so a Vulkan device loss was called a fatal error with no place in it.
- **Builds before 2020 log the boot on `LDR:`**, so Bioshock's title and serial were missing.
- **A log with no boot** (1 KB, RPCS3 starting only) was read as RPCS3 closed while the game ran. It now says no game was booted: the log of the run was replaced when RPCS3 opened again.
- **No frame counts.** Older builds write no syscall stats, and one macOS log has a single one; the frames field was empty. It now says none were counted and why.
- **A device loss RPCS3 goes on after.** Newer builds replace the renderer when the graphics driver loses the GPU and log only an error line; UFC Undisputed 3's frame count even rose after it while the player saw a frozen picture, and the hint would have said the log shows no fault. `gpu_lost=` names it, says the frames after it are not pictures on screen, and the hint counts it as the fault.

### Closed before it (case 11, Fight Night Round 4, run 31, 9.5/10, no raw-log reads)

- **What the game was loading when it failed** (before the run). The crash came right after the game opened the file its RPCS3 issue names, and the summary did not show it. `fatal=` now names the last game files opened in the 60 seconds before the first fatal error, open or closed again (P2.42, P2.43).
- **Settings are not the evidence-backed step** (from the run). With an intact dump and a fatal error in the game's own code, the session added a guess to change accuracy settings. The `known_issues` hint now says the log names no setting tied to it, so a setting change is an experiment; a newer build and the issue tracker come first (P2.43).

Runs 29, 30 and 31 are three new-game runs of 9 or more, the bar 1.0 waited on; each gap they exposed is closed.

### Closed before it (case 10, Plants vs. Zombies: Garden Warfare, run 30, 9.5/10, no raw-log reads)

- **A game that needs PSN with the network off** (before the run). The game ran at 30 fps and opened the network-start dialog six times; the summary showed a normal first boot and a player stop, and `known_issues` called the log fault-free. RPCS3's `Internet enabled` and `PSN status` are now read, and two or more dialogs with the network off make a `network` note and `network=` (P2.41).
- **What the log cannot show** (from the run). The session stated "each press start asked to go online" as fact. The note now says the log shows the requests, not what the player pressed or saw.

### Closed before it (planted errors on a throwaway RPCS3 copy)

On Jonny's OK, errors were planted on a copy of the clean RPCS3 made for it (the real copies untouched), with FIFA 15, to give the offline checks real logs.

- **A game that never starts.** With the firmware folder hidden, `checks=` named the firmware, but `ended=` only said RPCS3 stopped emulation. It now says the game never started and gives RPCS3's reason.
- **A save the game survives.** With the save's `PARAM.SFO` scrambled, FIFA said "Personal Settings 1 failed to load" and played on; the save check only looked at fatal errors, so nothing was noted and `known_issues` called the log fault-free. A save whose `PARAM.SFO` RPCS3 cannot read is now a `note` naming the save.
- **A rebuilt SPU cache.** With the SPU cache emptied, `compiles=` said "not a first boot" beside 20,958 SPU blocks compiled. It now says the SPU cache was missing or empty and rebuilt, or the game ran much new SPU code.
- **Empty cache files do not crash.** An emptied PPU module or SPU cache is rebuilt with no error on 20691, so the "file is null" note cannot be planted that way; it stays covered by a synthetic test.

### Closed before it (from case 9, run 29, 10/10, no raw-log reads)

- **A first boot or not.** The run searched the log four times (`cache`, `spu.dat`, `SPU: Loaded`, `Found 0`) to prove the cache had been empty. `compiles=` now counts the PPU modules RPCS3 loaded from its cache and says whether the run was a first boot. RPCS3 also precompiles SPU code on `SPU Worker N` threads, which `quiet` now leaves out with the other compiler pools.

### Closed before it (a run with nothing wrong: FIFA 15)

Found while preparing case 9, the first case whose right answer is that nothing went wrong: FIFA 15 on its first boot on the official build, stuttering at first and smooth later, closed by its player after 24 minutes.

- **Why a first boot stutters.** No tool counted what RPCS3 compiled. `compiles=` now does (PPU modules, SPU blocks, shaders, each with when 90% were done and how many came late), and says a first boot looks like that.
- **How the run ended.** Nothing said the player closed the game and it quit by itself. `ended=` now says how every run ended, and an RSX wait while RPCS3 stops emulation is marked as part of stopping.
- **Frames that cannot be counted.** `frames=` said such a game may never have rendered, even after 24 minutes of play. It now gives the shaders RSX compiled and the last one's time.
- **Compiler workers as quiet threads.** `quiet` listed 17 of RPCS3's PPU compiler workers as threads that went quiet through the end of the log. Compiler pools are left out now.
- **A hint written for failures.** With no cause in the log, `known_issues` said that if the game froze, an RPCS3 bug was the likely cause. When the game quit by itself at the player's request, it now says the log shows no fault.

### Closed before it (a damaged file of the right size)

- **Damaged bytes.** The size check could not see a file of the right size with other bytes. The IRD lists every disc file's MD5; `disc --contents` now reads the dump (folder copy or decrypted ISO) and compares them, for the files the game opened or every file. A test dump with 4 KB zeroed in one sound file is named with both MD5s; the real Armored Core 4 folder copy (all 9,900 files), its 73 opened files and Saints Row 2's ISO match, and an encrypted ISO is left alone with a reason instead of reported as damaged.

### Closed before it (other signs of a damaged game copy)

- **A disc file cut short.** `missing` caught only a missing part of a split file. A file cut short leaves nothing in the log: RPCS3 returns what is there and the game fails later (Armored Core 4 with half of `bind/app.001` crashed 0.7 s after reading it, ten files later). `disc` now compares the size RPCS3 logged for every disc file the game opened with the disc's own size from its IRD, and the summary points there when a fatal error has no place in RPCS3's code and no other cause shows. Every opened disc file in seven games' saved logs matches, so the check stays quiet on good dumps.
- **A look-up that differs only in case.** From an ISO, RPCS3 matches names by their exact case, so Split/Second's look-up of `Deferred` (the disc has `DEFERRED`) was called a missing folder. It is now listed apart, not as missing.
- **IRD names ending in a dot.** Saints Row 2's IRD lists `bitmaps_ps3.` in its long names; the dot is now dropped, so the file is found.

### Closed before it (a Kernel Explorer dump from a frozen game)

- **The frozen dump's own evidence.** A dump taken during the Blitz SPU0 freeze showed Raw SPU 0 with the `STOP` flag, the freeze itself, which `kernel` listed on its SPU line without saying what it meant. It now names stopped SPU threads first and points to their stop code. The same dump had a `Zombie` thread and main_thread at `sys_timer_usleep (0 s)`, a sleep loop, which the status legend did not explain; it now does.

### Closed before it (Kernel Explorer, on Jonny's request)

- **What each thread waits on, and who holds it.** The log showed which threads went quiet and the stack dump where the host threads stopped, but nothing listed the game's own kernel objects. RPCS3's Kernel Explorer can write them all into the log (Log All). `kernel` reads that dump: each PPU thread's call and how long it has been in it, the object it waits on and that object's holder, and any circle of waits. The format was taken from a real dump, which differed from RPCS3's source in four places (`Owner: 00`, the state flags, no comma before `Joiner`, a blank line as its end).
- **A missing list item stopped the check run.** An expected value at a list index the output did not have raised an error and ended the acceptance run instead of failing that check. It now fails the check.

### Closed before it (from case 1 with known issues off, run 28, 9/10, seven raw reads of the stack dump)

- **What a state means.** `stuck` named main_thread `parked` and `_cellsurMixerMain` `lock-wait`, but not what those mean, so the run read the dump's frames to see that `parked` is `ppu_thread::cpu_wait` from `check_state` (waiting for the PPU scheduler) and `lock-wait` a `shared_mutex` wait. `stuck` now prints the states in words, with the run's `PPU Threads`.
- **Where the frames are.** `stuck` did not give its snapshot's id or say how to see a thread's frames, and `snapshots` shown whole listed about 110 host threads in dump order, so the PPU threads fell past the answer's end. `stuck` now names the snapshot and the call that shows a thread's frames, and `snapshots` lists the stopped PPU threads first.

### Closed before it (from case 2 with known issues off, run 27, 9.5/10, no raw-log reads)

- **Whose RAM.** The run saw the PC's RAM reach 100% at 2:39 and could not tell whether that was RPCS3's memory, so it named the RAM as a possible second cause of the freeze (run 26 also left whose RAM it was open). RPCS3's Performance Sensor reads the whole PC's memory in use from the OS (`GlobalMemoryStatusEx`, `/proc/meminfo`). `ram-high` and the `perf` header now say so, and the header carries `ram_total_mb` and `ram_peak_mb` as the MCP text already claimed.
- **Whose calls.** It saw `sys_timer_usleep` jump to 90,000 a second and said the log does not name the thread. That is right: RPCS3's usage lists add up every PPU thread. `calls` now says so, so no run reads a rate as one thread's.

### Closed before it (from case 3 with known issues off, run 26, 10/10, no raw-log reads)

- **A source nobody has.** The Blitz label cited `handoffs/freeze-handoff-2026-12-06.md`, which the session looked for and could not read: it is a note of the Blitz revival project, not part of ps3ctx or the case. Labels now print it as a source and say so.

### Closed before it (from case 8 with known issues off, run 25, 9.5/10, no raw-log reads)

- **One switch read as all.** The session never called `disc_files` and said the disc check needed network use "which is off": the only network message it saw was `known_issues` refusing, and nothing named the disc check where the missing file was shown. A refused feature now names the ones that are on, and the missing part names `disc_files` and whether it is on here.

### Closed before it (from case 4 with known issues off, run 24, 9/10, one raw-log read)

- **A blank line before a fatal error.** `timeline` raw showed the fatal's first line (`VM: ` at 109416) empty, with nothing saying the 1,176 lines up to the `·F` line were the thread-context dump that `context` events read, so the session read them from the file. That line now names the dump's threads, its lines and the tool that reads it; dumps written without a fatal error, and RPCS3's TTY copy at exit, say what they are too.

### Closed before it (from case 5 with known issues off, run 23, 9/10, no raw-log reads)

- **Whether a last line means anything.** `threads` gave each thread's final and longest silences, and the session read RSX's last shader compile as "a new scene was about to be drawn"; RSX had been quiet longer before. Each final silence now says whether it is the longest (where the thread stopped) or usual for that thread (its last line marks nothing).
- **Background loops.** `loops` gave the headset loop's span, and the session still advised unplugging the headset "to rule it out". A loop that ran 60 s or more before the game's calls stopped, at the same pace after, is now marked as background: it is not what stopped the game.

### Closed before it (from the case 8 rerun, 9.5/10, no raw-log reads)

- **Other split files read fine.** The session said `m710_world.001` was the only `.001` part the game asked for; the game had read `app.001` and `app.002` at boot. The `missing` event now names the later parts of other split files read in the same run, so the game is shown to read split files normally.

### Closed before it (from the first run of case 8, the negative control, 3/10)

- **A missing game file buried among probes.** The failed lookup of `m710_world.001` was in the session's own `timeline` output among about 20 failed lookups of optional files, and it passed over it. ps3ctx now finds a numbered part of a split game file the game could not find after reading the part before (`missing`), and `fatal` names it when it comes within 60 s before the error.
- **Wording that pushed toward a known issue.** The summary said "Before blaming settings or the game, check whether this is a known RPCS3 bug", and `known_issues` that an open issue describing the symptoms makes it a known bug. Both now say an issue matches only on shared evidence, that many reports for one game look alike, and that no match is an answer.
- **The fault's registers and printed code only in the raw log.** The session read the log twice to find the instruction that faulted. The failing thread's `context` now names the likely instruction, its base register and the text registers point at.
- **Access violations not compared in `known_issues`.** They have no place in RPCS3's source, so attached logs got no verdict. They are now compared by guest PC (#19858's look-alike log is another PC).
- **A cryptic error from `fn`/`at` without an EBOOT** ("No such file … current"): it now says no EBOOT is indexed and where the fault's context is.
- **Self-fatal wording.** "main_thread's state when main_thread hit the fatal error" now reads "main_thread's state at its own fatal error".

### Closed before it (found while preparing case 8)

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

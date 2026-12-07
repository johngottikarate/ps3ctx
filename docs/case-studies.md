# What ps3ctx found

Short write-ups of the failures ps3ctx was built on and tested against. The logs, EBOOTs and dumps behind them stay on the machine that made them; the [acceptance checks](../ps3ctx/tests/ACCEPTANCE.md) pin each finding by file name, SHA-1, count and time. Full detail is in the [build log](build-log.md).

## Blitz: The League II

ps3ctx started as a way to answer one question: why does Blitz freeze online in RPCS3? Four different failures turned up, and each one became a labelled signature in `ps3ctx/signatures.json`.

**#1, SPU race.** Two SPU threads race on shared state and SPU0 stops with `STOP 0x1300` inside its loop at 0xaba4. The frames stop with it. A local patch for SPU0 fixes it; `patches.json` notes it as "keep it on". ps3ctx found the stop in the log, disassembled the embedded SPU program (`spu`) and matched it across every saved freeze.

**#2, Vulkan device lost.** With the shader interpreter on, the frames drain and `Vulkan device lost` follows; a RAM high-water mark (`ram-high`) comes 11 to 13 s before it in both logs. Switching the shader mode to the asynchronous recompiler works around it. Blind case 3 showed the same drain with no device-lost line at all, which led to a second label for that shape (`blitz-gpu-drain-no-device-lost`). RAM is a correlation, not a proven cause.

**Lobby and room freeze, cellAudio deadlock.** main_thread loops on `cellAudioPortOpen` and then goes silent while the audio thread waits on it: a deadlock between cellAudio and RPCS3's PPU scheduler. A stack dump read with `stuck` showed both sides. Setting `PPU Threads` to 3 mostly fixes it. From a log alone ps3ctx cannot prove the lock, so its label says so and asks for a dump.

**Long-session hang (blind case 3).** Frames 448 → 111 → 0, RAM climbing to about 95% of the PC's, and Raw SPUs restarting at 0x75c4 hundreds of times. The restarts turned out to be a local restart patch firing while SPUs wait, not a new fault. This case exposed `xrefs` gaps (`.bss` globals and `mflr` in prologues) and led to patch notes and the `files` command.

## Split/Second (BLUS30300), blind case 4

Froze in the tutorial's intro cutscene on an official RPCS3 build with defaults, as RPCS3 issue 19793 describes. RPCS3 hit a fatal RSX access violation at `0x727af000`. `mem` traced the address: it was in a 1 MB shared-memory block that the game's Loading Thread unmapped 49.5 s earlier, so RPCS3's surface cache still held a stale surface over freed memory and its cache trim read it. That matches the regression from RPCS3 PR 19013. The crash-state dump RPCS3 writes before the fatal line (`context` events) showed RSX idle with GET == PUT and main_thread asleep. Diagnosis: an RPCS3 bug; update and report it with the log.

## Saints Row 2 (BLUS30201), blind case 5

Froze right after the first mission started, matching open RPCS3 issue 19586. There is no fatal line: main_thread, RSX and the SPU threads stop at about 6:05 while RPCS3 keeps running on about three cores. A `usage` event shows the shape: between 6:01 and 6:11 the per-frame calls (`sys_gpio_set`, 30/s) and `_sys_lwcond_signal` stopped for good, while `sys_mutex_lock`, SPU mailbox writes and network polling kept their pace, and `perf` shows two cores pinned. Some threads still spinning means a livelock or a wait that never ends, not every thread asleep. The voice-chat thread's headset retry loop, running since 1:40, is noise. The log cannot show what the stuck thread waits on; a stack dump would, but official builds ship without a PDB.

## Need for Speed: ProStreet

Did not crash (the known bug now needs a specific race), but it showed a false zero: ps3ctx counted frames from `sys_rsx_context_attribute`, which ProStreet and Saints Row 2 rarely call, and reported 0 frames for 14 minutes of normal play. Frames are now reported as unknown when that counter never reaches 30 calls in 10 s.

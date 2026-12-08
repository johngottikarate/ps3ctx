# ps3ctx reference

Use Python 3.10 or newer. Install with `python -m pip install -r ps3ctx/requirements.txt`.
Run the portable reader with `python -m ps3ctx FILE`. In the private repo where it started, the older `tools/ps3_disasm.py` entry point accepts the same options.

The opcode descriptions, channel names and SPU instruction formatting in spu.py derive from RPCS3 revision ee50b804 and are distributed under GPL-2.0. See RPCS3-LICENSE.txt.

## Image queries

Run `python -m ps3ctx index <EBOOT>` to index a decrypted PPC64 executable. The database lives under `%LOCALAPPDATA%\ps3ctx\<sha1>.sqlite`. Queries use the most recently selected image. Pass `--sha1 HASH` to select a different cache. Instruction windows reopen the original file and verify its hash.

| Command after `python -m ps3ctx` | Result |
|---|---|
| `at VA` | Segment, containing function, annotated instruction window and callers |
| `fn VA` | Approximate function bounds, calls, referenced strings and callers |
| `xrefs TARGET` | References to a hexadecimal address, exact string or import name |
| `imports [LIBRARY]` | Named imports, stub addresses, NIDs and direct call counts |
| `strings TEXT` | Case-insensitive substring search |
| `spu list` | Embedded SPU images |
| `spu at OFFSET LS` | SPU instruction window and channel names |

Use `--full` for all results and `--json` for structured records. Addresses and file offsets are hexadecimal. Call counts represent static direct call sites. The index detects direct TOC-relative pointer loads, including pointers into the middle of strings. For field references, `target` is the address accessed by the instruction and `function` is its containing function. The index uses the TOC from the function descriptor when available; `index` lists any TOCs besides the entry one as `other_tocs`. Pointers into `.bss` (segment memory past the file bytes) count as mapped. Register propagation stays within basic blocks, with nonvolatile registers preserved across calls and across `mflr`, `mfcr`, `mtlr`, `mtctr` and compares. Function ends are approximate.

Text output leaves ELF provenance implicit. Indexed queries hide six-character, non-whitespace strings with at least four distinct characters when adjacent data words reference strings. This heuristic can hide ordinary labels and miss credentials. Use `--show-secrets` for local inspection. The legacy reader preserves its original output.

Run `python -m unittest discover -s ps3ctx/tests` for synthetic fixtures and see [local acceptance](../ps3ctx/tests/ACCEPTANCE.md) for real-image results. Regenerate the symbol table with `python ps3ctx/generate_nids.py <RPCS3-checkout>` using a clone containing commit ee50b804. The generator reads Git objects at that revision.

## RPCS3 logs

Run `python -m ps3ctx log index <file>` to stream a UTF-8 log into the local cache. Use `log summary` for the selected log or `log summary <file>` to select a different file. Cached queries also accept `--log-sha1 HASH`.

- `timeline --from 31:00 --to 32:10` shows derived events and fatal source lines. Use `--type raw` for parsed source lines and `--thread NAME` to filter by thread (any part of the name, case ignored, or its id such as `0x1000010` or `PPU[0x1000010]`, which picks one of several threads that share a name; with both, both must match). Long lines are shortened in the middle, so their end (often the error) stays. SPU recompiler notes (`SPU block is a loop`, `GETLLAR pattern`, `PUTLLC pattern breakage`, `Building function` and the like) are marked as notes about code being compiled, not code running or stuck, here, in `threads` and in `search`; `threads` also lists the ids of threads that share a name. Together, with a short window, they show a thread's own lines before a hang.
- `timeline --around gpu 5s` selects five seconds on either side of the first GPU event. Use `--anchor 1:12.794=19:19:55` to align a game time to a known wall time.
- `quiet`, `loops`, `net`, `rate`, `perf`, `files` and `mem` select individual event groups (`threads`, below, is a view of the raw lines rather than events). The first usage block establishes a baseline. A subsequent usage block without the frame counter records zero frames. The quiet detector looks for at least 20 lines in the final 30 seconds of activity across at least three five-second slices, followed by silence for at least 10 seconds while another thread logs. The quiet event names the thread's last logged call. A thread that is quiet through the end of the log only stopped logging: in Blitz, main_thread's only lines are menu reads of a setting, so it goes quiet whenever the game leaves the menu. Only a stack dump shows whether it hung. Use `--full` for all results or `--json` for structured records.
- `perf` lists CPU and RAM samples from RPCS3's Performance Sensor (`PERF:` lines), one per 10 seconds, and a `ram-high` event when RAM in use reaches 95% of the PC's RAM. It fires again only after RAM falls below 90%. The log header gives `ram_total_mb` (from the CPU line) and `ram_peak_mb`. The log does not say whether the sensor counts RPCS3 alone or the whole PC. Without `--full`, a long log shows about 30 evenly spaced samples plus every `ram-high` and the peak. `rate` lists frame rows only.
- `files` lists what the game read and saved, from RPCS3's own logging, so it works for any game: `file` events (one per opened file, at the open, with its size, bytes read or written and how long it stayed open, or `still open at the end of the log`), `movie` events for video files (`.sfd`, `.usm`, `.pam`, `.pamf`, `.bik`, `.mp4`, `.m2v`, `.avi`), `save` events for `cellSaveData` calls with the save directory, and `reads` events for bursts of 20 or more `sys_fs_read` calls per 10 s, taken from the syscall stats because single reads are not logged. Use `--from`/`--to` to see what the game was doing at a given time, for example while RAM climbed.
- `mem` traces memory faults, from RPCS3's own syscall logging, so it works for any game. Each `Access violation` (the first 20 in a log) gets a `mem` event naming the shared memory (`sys_mmapper`) and RSX I/O mapping (`sys_rsx_context_iomap`) that held the address, who mapped it, and whether and when it was unmapped before the access. The size of a shared block comes from its allocation, which the map on the same thread uses. A `frozen` event marks RPCS3's `Emulation has been frozen!` notice, with the fatal error that came just before it: RPCS3 stopped the game itself. `mem --addr 0x727af000` lists every map and unmap that covered that guest address.
- The `log summary` header names the game (`title`, `serial`, `version`), says when RPCS3 applied its own database config for it (`database_config`), and lists the settings that most often decide graphics and SPU timing problems as they were in effect: Renderer, Resolution and Resolution Scale, Frame limit, Write/Read Color and Depth Buffers, Handle RSX Memory Tiling, Strict Rendering Mode, Strict Texture Flushing, Multithreaded RSX, Force CPU Blit, Disable Blit Engine Upscaling, Asynchronous Texture Streaming, Disable ZCull Occlusion Queries, Accurate SPU DMA, Accurate RSX reservation access, Accurate Cache Line Stores, RSX FIFO Fetch Accuracy, SPU Block Size, SPU XFloat Accuracy and Preferred SPU Threads, besides the PPU, SPU, shader and scheduler settings. It also lists the audio and microphone settings (Audio Renderer, Provider, Format, Device, Buffering, Buffer Duration and Time Stretching; Microphone Type and Devices). Device names can name a person, so a device shows only as `default`, `set (name not shown)`, `none` or a count.
- When the log names the game, the summary's `known_issues` line gives the game's RPCS3 issue search, compatibility entry and wiki search. Check them before blaming settings: a freeze that an open issue describes is a known RPCS3 bug for that game, to report there with the log and retest on the newest build.
- `threads` lists every thread with its first and last line, its line count and its last time, newest last line first, and names the threads still logging in the last 12 s of the log. Worker pools (`SPUW.*`, `RSX.W*`) and threads that share a name are one row with a count and the latest member; `--full` lists each thread. With `--from` (and `--to`) it shows only the threads that logged in that window and then the ones that had logged before it and went silent, with their last line: after a freeze, `threads --from <time>` shows which threads still run. `--thread` keeps names containing the text. Each row also gives the thread's longest silence between two of its lines (with where it began; for a pool, the longest of any one member), the silence after its last line when that runs to the end of the log or window, and its last message. A final silence longer than any earlier one marks the hang; a thread that is often quiet that long (RSX only logs shader compiles, for example) is not evidence.
- `issues` (MCP `known_issues`) reads the RPCS3 issues on GitHub whose title names the log's game or that mention its serial, open first and newest first, each with its state, when it was opened and updated, its comments and labels, the start of its text and its link. It sends only the title and serial (no token, no log content) and keeps each answer for a day in the cache folder. Offline, it says to open the `known_issues` links instead.
- `search TEXT` (MCP `log_search`) lists every timestamped log line containing the text, case ignored, with identical lines from one thread collapsed into one row (count, first and last time, line numbers); `--from`, `--to` and `--thread` narrow it. `calls` also prints where RPCS3's first usage list is: `calls --at` with that time lists each call's total since the game started, and a window that opens with it shows those totals. The log summary's `Pads` value gives each connected controller's handler and USB IDs (device names hidden) and how many ports are empty.
- `calls` lists every syscall's rate from the PPU syscall usage lists. `calls --at 6:21` takes the interval that ends at or after that time against the one before it, marking calls that `stopped` (listed first) or `started`. Without `--at`, it averages each call over the intervals in `--from`/`--to` (or the whole log), with the first and last interval's rate and how many intervals called it. A call's first listing holds its total so far, so it has no rate in that interval.
- Every event in the text output ends with its source line in the log, as `grep -n` counts it: `[line 110593]`, or `[lines 30837–31517]` for a run of repeats collapsed into one event. The `mem` text also gives the line of each map and unmap it names. A report can cite the log without reading it. Usage-count events (`reads`) point at the usage line, and `context` events at the thread-context header.
- `usage` events (shown by `quiet`, `rate`, the summary and the timeline) read RPCS3's PPU syscall stats, which list only the calls made since the last list. They name the interval in which calls that ran steadily stopped and never came back, with the rate each had before, the calls that fell, the ones that kept their pace and the ones that rose. The summary shows six of each list and says how many more there are; `quiet`, `rate` and the timeline show every call. Some calls keeping their pace while the game's own stop means a livelock or a wait that never ends, not every thread asleep.
- Frames come from `sys_rsx_context_attribute` in those stats. Some games (Saints Row 2, Need for Speed ProStreet) present frames another way and call it only now and then. When it never reaches 30 calls in 10 s in a run, the frame counts are reported as unknown (`frames_per_interval` in the header says why), not as zero.
- `tty` events are the game's own console output (`sys_tty_write`), one event per burst of the same message from one thread, with its count and end; up to 500 per log. Games report their own problems there (for example frame-time warnings). The summary shows the six most repeated.
- `perf` samples name the cores at 90% or more (or the busiest core).
- `context` events (shown by `mem`, the summary and the timeline) are the crash state RPCS3 writes, without a log prefix, just before a fatal (`·F`) line: for each thread it dumps, its state, the function it was in and its call stack (PPU), or the FIFO position and the last commands up to the one it was executing (RSX). RPCS3 also writes main_thread's context at boot; with no fatal error right after it, that one is ignored.
- `warn` events are RPCS3's own warnings about the emulator (channels RSX, SYS, VK, GL and sys_rsx, not syscall traces), one per kind with a count, such as `[PERFORMANCE WARNING] Invalidated resource pool has exceeded the desired limit`, `Replacing the renderer` or `RSX is not idle while mapping io`. Two noisy kinds are left out (`ROP reads from`, `NOPed out due to empty regions`). They show in the summary and timeline; use `--type warn` for all of them.
- `patch` events mark each applied game patch (`PAT: Applied patch` lines) with what it is for and whether to keep it, from `patches.json` (keyed by name and PPU hash). A patch it does not know says so.
- `spu-stop` events record SPU stops RPCS3 could not handle itself (`stop_and_signal(code=...)`, logged as a warning), with the code, the SPU address and a count. `match` events name a known problem recognised from the log alone: `signatures.json` entries with a `log` rule (event type, field values and the game's PPU hash; optionally whether a named game patch was applied, from the log's `PAT: Applied patch` lines, a call the event must follow within some seconds, header settings such as `Shader Mode`, another event that must, or must not, have been going on in the seconds before (a loop counts until it ends; `not_after_event` may be a list), the thread, an event that must follow on the same thread within seconds of the event's end, an event that must not appear anywhere in the log (`not_in_log`), and an event type whose every later event must keep the same fields to the end of the log (`stays_to_end`)). An entry's `show_settings` appends header settings to the match text, for example `[PPU Threads: 3]`. Match text is never shortened; other summaries are cut at 180 characters. `gpu` events carry `what`: `device-lost` or `rsx-sleepy`. Entries are tried in file order and each event takes the first that fits, so a specific explanation listed earlier wins over a general one. Both appear in `log summary` and `timeline`. Logs indexed by an earlier version are re-indexed automatically.
- `--eboot HASH` links guest addresses to an indexed executable and records the mapping locally when the log has a PPU hash.

Create a local `roles.json` under the cache directory to label IP addresses. Unmapped IPs get consistent numbered labels within each command. Put account identifiers or other literals to redact in the local `redact.txt`, one per line. The cache retains parsed source messages locally so commands can redact them at query time.

Run `log index <file>` again to rebuild a cache created before Review 3.

## Freeze snapshots

Use `python -m ps3ctx stuck --stacks <saved-dump> --log <log> --eboot <sha1> --at 18:38` for offline inspection. The report classifies host stacks, looks for known freeze signatures and joins PPU threads to the log and image index. A timestamp in the dump supplies the wall time when available. Without one, `--at` sets the time or the command labels the dump's modification time as file time. Offline dumps may lack the executable hash.

`snap list` lists saved snapshots. `snap show <id> --thread <name-or-id>` expands a thread's frames. Use `timeline --type snapshot` to see snapshots associated with the selected log. Use `--json` for structured output and `--full` to expand the report.

For a live check, set `pdb_dir` in the local `snapshot-config.json` in the cache directory. `stuck --pid auto` requires exactly one RPCS3 process and verifies the executable and PDB GUID and age before attaching. `--gdb` reads PPU registers via the local stub. Connecting pauses RPCS3, which may need to be resumed from its menu. Symbols, live dump bytes and snapshots stay in the local cache.

## Packet captures

`net` without a subcommand reports DNS, connections and teardown from the selected RPCS3 log. Use `net index <capture>` for packet data. It reads pcapng and classic pcap, and can convert ETL using local pktmon. The private index keeps transport fields, up to six header bytes, a payload digest and detected counter values. The original capture stays in place.

- `net summary` shows directional flows, sizes, per-second counts, the largest steady gaps and end-of-flow events. `--from` and `--to` take elapsed seconds or a Central wall time such as `19:46:44.000`.
- `net gaps --min 0.5`, `net seq` and `net changes` select individual event groups. Sequence offsets are candidates inferred from adjacent packets.
- `timeline --net <capture>` joins capture events to the selected log and its snapshots. With no capture argument, the timeline uses the most recently indexed capture if its wall times overlap the log. Use `--anchor` for an external clock reference.
- Assign peer roles in the local `roles.json`. Run `net index <capture>` again after changing roles. Output shows role labels or numbered placeholders. Use `--json` for structured output and `--full` for all rows.

## MCP server (Claude Code, Codex)

`python -m ps3ctx mcp` serves the same questions over MCP on stdin/stdout. It needs nothing beyond the CLI's own requirements. Each tool runs the matching CLI command and returns its text answer, at most 40 lines unless the call sets `max_lines` (up to 400).

Start with `case_open` on a case: a folder, or a `case.json` such as

    {"eboot": "%USERPROFILE%\\games\\BLUS30203\\EBOOT.elf", "logs": ["RPCS3.log"], "captures": ["match.pcapng"], "stacks": ["freeze-stacks.txt"]}

Relative paths are read from the case.json folder. A folder without case.json is read by extension: `.elf` is the EBOOT, `.log` files are logs (the newest becomes current), `.pcapng`, `.pcap` and `.etl` are captures, and `.txt` files with "stack" in the name are cdb dumps. Opening a case also links its logs to its EBOOT, so log answers name functions. Case files hold local paths: keep them out of the repo.

Tools: `case_open`, `index`, `at`, `fn`, `xrefs`, `strings`, `imports`, `log_summary`, `timeline`, `quiet`, `threads`, `calls`, `loops`, `rate`, `perf`, `files`, `mem`, `log_net`, `stuck`, `snapshots`, `net_summary`, `net_changes`, `net_gaps`, `net_seq`. `stuck` reads a saved dump (by default the open case's newest) or attaches cdb read-only by process ID. The GDB stub stays CLI-only, because connecting to it pauses RPCS3.

To register the server, run `python -m ps3ctx mcp` with `PYTHONPATH` set to the repo folder. For Claude Code, in a `.mcp.json`:

    {"mcpServers": {"ps3ctx": {"command": "python", "args": ["-m", "ps3ctx", "mcp"], "env": {"PYTHONPATH": "<repo folder>"}}}}

For Codex, in `config.toml`:

    [mcp_servers.ps3ctx]
    command = "python"
    args = ["-m", "ps3ctx", "mcp"]
    env = { PYTHONPATH = "<repo folder>" }

## Re-checking everything on real files

`python -m ps3ctx.tests.acceptance_local` re-runs every real-file acceptance check in one command, using a fresh temporary cache. Expected values are in `tests/acceptance_expected.json` (file names, SHA-1s, counts and times only). The files themselves never leave the machine. List the folders to search in a local, uncommitted `%LOCALAPPDATA%\ps3ctx\acceptance-paths.json`, for example `{"dirs": ["%USERPROFILE%\\blitz-captures"]}`, or pass `--dir`. Use `--phase N` or `--check P4.2` to run part of it. A file that is missing, or whose SHA-1 differs, is reported as skipped rather than failed. Not covered: the legacy wrapper comparisons and the live L1 check.

## Formatting

The code is formatted with ruff (`python -m pip install ruff`, a development tool only; ps3ctx does not need it to run). Settings are in `ruff.toml`. Run `python -m ruff format ps3ctx` before committing, and keep formatting in its own commit so behavior changes stay easy to review.

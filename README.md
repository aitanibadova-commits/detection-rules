<div align="center">

# detection-rules

**YARA and Sigma rules for malware and attacker techniques, each one tested on samples, near misses and benign files.**

[![CI](https://github.com/aitanibadova-commits/detection-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/aitanibadova-commits/detection-rules/actions/workflows/ci.yml)
![YARA](https://img.shields.io/badge/YARA-17%20rules-b31b1b)
![Sigma](https://img.shields.io/badge/Sigma-10%20rules-1f6feb)
![ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20tagged-e34f26)
![license](https://img.shields.io/badge/license-MIT-blue)

</div>

---

Detection rules lose value quickly when nobody checks what they match. In this repository every
rule ships with tests, and CI runs them on each push.

**YARA rules** are checked against three kinds of input:

- **Positive samples**, which the rule must match.
- **Near misses**, which share part of the pattern and must not match. For example, a PEB access
  without export parsing, or an encoded PowerShell command that only lists files.
- **About 1,500 benign files** from the runner (system binaries, shared libraries, the Python
  standard library), where any match counts as a false positive.

**Sigma rules** are checked in four ways:

- Each rule is evaluated against sample process-creation events that it must match and must not
  match. [`tests/sigma_eval.py`](tests/sigma_eval.py) implements the modifiers these rules use,
  including `windash` and `wide|base64offset`.
- pySigma parses every rule.
- `sigma check` runs every validator, including ATT&CK tag validity.
- The rules are converted to Splunk SPL and Elasticsearch Lucene. The queries are kept as a CI
  artifact.

The rules come from work on the analysis tools in this account:

- [x64emu](https://github.com/aitanibadova-commits/x64emu) emulates the shellcode patterns the
  YARA rules describe, and saves decoded layers that these rules can scan.
- [filescope](https://github.com/aitanibadova-commits/filescope) extracts the scripts and
  documents.

## YARA

| Rule | File | ATT&CK | Detects |
|---|---|---|---|
| `Document_PDF_JavaScript_On_Open` | [documents.yar](yara/documents.yar) | T1204.002 | PDF that runs JavaScript when opened (OpenAction or AA with a JavaScript action) |
| `Document_PDF_Launch_Action` | [documents.yar](yara/documents.yar) | T1204.002 | PDF with a /Launch action, which starts an external program |
| `Document_RTF_Equation_Editor_Object` | [documents.yar](yara/documents.yar) | T1203 | RTF embedding an Equation Editor 3.0 OLE object, the target of CVE-2017-11882 and CVE-2018-0802 |
| `PE_Persistence_Run_Key` | [pe.yar](yara/pe.yar) | T1547.001 | Writes to a Run / RunOnce registry key |
| `PE_Download_And_Execute` | [pe.yar](yara/pe.yar) | T1105, T1106 | Imports a URL download function together with a way to start a process |
| `PE_Classic_Process_Injection` | [pe.yar](yara/pe.yar) | T1055.002 | Allocates memory in another process, writes to it and starts a thread there |
| `PE_Keylogger_APIs` | [pe.yar](yara/pe.yar) | T1056.001 | Low-level keyboard hook or key-state polling combined with foreground window tracking |
| `PE_Shadow_Copy_Deletion_Strings` | [pe.yar](yara/pe.yar) | T1490 | Commands that delete Volume Shadow Copies or the backup catalog, typical of ransomware |
| `Script_PowerShell_Encoded_Download_Cradle` | [scripts.yar](yara/scripts.yar) | T1059.001, T1027 | PowerShell started with an encoded command whose UTF-16 payload downloads or evaluates code |
| `Script_PowerShell_Download_And_Execute` | [scripts.yar](yara/scripts.yar) | T1059.001, T1105 | Plain-text PowerShell that downloads a string or file and executes it |
| `Script_Hidden_Window_Office_Lolbin_Chain` | [scripts.yar](yara/scripts.yar) | T1218, T1564.003 | Command line that starts a script host or LOLBin hidden, as droppers do |
| `Script_PHP_Webshell` | [scripts.yar](yara/scripts.yar) | T1505.003 | PHP that evaluates decoded data or passes request input to a code or command execution function |
| `Shellcode_x64_PEB_Walk_Export_Parsing` | [shellcode.yar](yara/shellcode.yar) | T1106 | Reads the PEB through gs:[0x60] and parses a PE export directory: API resolution without imports |
| `Shellcode_API_Hashing_ROR13` | [shellcode.yar](yara/shellcode.yar) | T1027.007 | ROR-13 API name hashing with in-place lower-casing, as in Metasploit's block_api |
| `Shellcode_x64_Direct_Syscall_Stub` | [shellcode.yar](yara/shellcode.yar) | T1106 | Inline Windows system call stub (mov r10, rcx; mov eax, N; syscall): calls the kernel without ntdll, bypassing user-mode API hooks |
| `Shellcode_x64_XOR_Decoder_Loop` | [shellcode.yar](yara/shellcode.yar) | T1140 | Single-byte XOR decoding loop over a RIP-relative buffer, the first stage of an encoded payload |
| `Shellcode_Linux_x64_Reverse_Shell` | [shellcode.yar](yara/shellcode.yar) | T1059.004 | socket, connect, dup2 and execve system calls in one small blob: a Linux reverse shell payload |

```sh
yara -r yara/*.yar /path/to/samples                 # YARA 4.1+ accepts several rule files
yara -s yara/shellcode.yar dumped_layer.bin          # show which strings matched
x64emu --dump layers/ payload.bin && yara -r yara/shellcode.yar layers/
```

**False-positive guards.** Several rules exclude files that legitimately contain their
pattern:

- The direct-syscall rule skips `ntdll.dll` (which exports `NtAllocateVirtualMemory`), ELF
  files and static libraries. glibc uses the same `mov r10, rcx; mov eax, N; syscall` sequence
  for its own wrappers.
- The PE rules require a combination of APIs, never a single import.

## Sigma

| Rule | Platform | ATT&CK | Level |
|---|---|---|---|
| [Crontab Entry Added From the Command Line](sigma/linux/proc_creation_lnx_cron_persistence.yml) | linux | T1053.003 | medium |
| [Download Piped Directly Into a Shell](sigma/linux/proc_creation_lnx_download_pipe_shell.yml) | linux | T1059.004, T1105 | medium |
| [Linux Reverse Shell Command Line](sigma/linux/proc_creation_lnx_reverse_shell.yml) | linux | T1059.004, T1095 | high |
| [Certutil Used to Download a File](sigma/windows/proc_creation_win_certutil_download.yml) | windows | T1105, T1218 | high |
| [Mshta Runs Remote or Inline Script](sigma/windows/proc_creation_win_mshta_remote_or_inline.yml) | windows | T1218.005 | high |
| [Office Application Starts a Shell or Script Host](sigma/windows/proc_creation_win_office_spawns_shell.yml) | windows | T1204.002, T1059 | high |
| [PowerShell Encoded Command That Downloads or Evaluates Code](sigma/windows/proc_creation_win_powershell_encoded_download.yml) | windows | T1059.001, T1027.010 | high |
| [Run Key Added With reg.exe](sigma/windows/proc_creation_win_reg_run_key_add.yml) | windows | T1547.001 | medium |
| [Scheduled Task Created to Run From a User-Writable Folder](sigma/windows/proc_creation_win_schtasks_user_writable_path.yml) | windows | T1053.005 | medium |
| [Shadow Copies or Backup Catalog Deleted](sigma/windows/proc_creation_win_shadow_copy_deletion.yml) | windows | T1490 | high |

All rules use the `process_creation` log source. On Windows that is Sysmon event 1 or Security
4688 with command lines; on Linux it is auditd `EXECVE` or Sysmon for Linux.

```sh
pip install -r requirements.txt
sigma convert -t splunk -p sysmon sigma/windows
sigma convert -t lucene -p ecs_windows sigma/windows
```

**Tuning.** Each rule lists its known false positives. For example, `curl | sh` installers are
common in developer environments, and per-user updaters create scheduled tasks in `AppData`.
Allow-list those by parent process or URL before raising the level.

## Tests

```sh
pip install -r requirements.txt
pytest -v
```

[`tests/samples.py`](tests/samples.py) generates the positive samples in memory. They are
synthetic: each contains the byte or text pattern a rule describes, not a working payload.

- **Shellcode samples** are instruction sequences with placeholder arguments.
- **PE samples** are built with MinGW-w64 when it is installed. Their API calls sit behind a
  condition that is never true.
- **Sigma events** are written by hand in [`tests/events/`](tests/events). Each rule has one
  event file.

## Adding a rule

1. Write the rule. YARA rules need `description`, `author`, `date` and `mitre_attack` meta.
   Sigma rules need the full SigmaHQ header and an ATT&CK technique tag.
2. Add at least one positive sample and one near miss to `tests/samples.py`. For a Sigma rule,
   add `tests/events/<rule file name>.yml` with `match` and `no_match` events.
3. Run `pytest`. The benign-corpus test reports any system file the new rule matches.

## License

MIT

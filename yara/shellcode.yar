/*
    Position-independent x86-64 code patterns. These rules target payloads (shellcode files,
    memory dumps, code layers saved by x64emu --dump), not normal compiled programs.
*/
import "pe"

rule Shellcode_x64_PEB_Walk_Export_Parsing
{
    meta:
        description = "Reads the PEB through gs:[0x60] and parses a PE export directory: API resolution without imports"
        author = "Maga"
        date = "2026-12-13"
        reference = "https://github.com/aitanibadova-commits/x64emu"
        mitre_attack = "T1106"
    strings:
        // mov r64, gs:[0x60]
        $peb = { 65 4? 8B (04|0C|14|1C|24|2C|34|3C) 25 60 00 00 00 }
        // mov r32, [base + index + 0x88]: export directory RVA in the optional header
        $export_dir = { 8B (84|8C|94|9C|A4|AC|B4|BC) ?? 88 00 00 00 }
        // AddressOfNames / AddressOfNameOrdinals / AddressOfFunctions loads
        $names = { 8B ?? 20 }
        $ordinals = { 8B ?? 24 }
    condition:
        filesize < 2MB and $peb and $export_dir and $names and $ordinals
}

rule Shellcode_API_Hashing_ROR13
{
    meta:
        description = "ROR-13 API name hashing with in-place lower-casing, as in Metasploit's block_api"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1027.007"
    strings:
        $ror13 = { C1 C? 0D }                 // ror r32, 13
        $to_upper = { 3C 61 7C 02 2C 20 }     // cmp al, 'a'; jl +2; sub al, 0x20
    condition:
        filesize < 2MB and $ror13 and $to_upper
}

rule Shellcode_x64_Direct_Syscall_Stub
{
    meta:
        description = "Inline Windows system call stub (mov r10, rcx; mov eax, N; syscall): calls the kernel without ntdll, bypassing user-mode API hooks"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1106"
    strings:
        $stub = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 }
        $stub_mov = { 49 89 CA B8 ?? ?? 00 00 0F 05 }
    condition:
        filesize < 8MB and any of them
        // ntdll is the legitimate home of Windows syscall stubs, and Linux C libraries use the
        // same instruction sequence for their own system call wrappers
        and (not pe.is_pe or not pe.exports("NtAllocateVirtualMemory"))
        and uint32(0) != 0x464C457F   // ELF
        and uint32(0) != 0x72613C21   // ar archive (static libraries)
}

rule Shellcode_x64_XOR_Decoder_Loop
{
    meta:
        description = "Single-byte XOR decoding loop over a RIP-relative buffer, the first stage of an encoded payload"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1140"
    strings:
        $rip_lea = { 48 8D (05|0D|15|1D|35|3D) ?? ?? ?? ?? }
        // xor byte [reg], imm8; inc reg; dec ecx/rcx; jnz back
        $loop1 = { 80 (30|31|32|33|36|37) ?? 48 FF (C0|C1|C2|C3|C6|C7) FF C9 75 ?? }
        $loop2 = { 80 (30|31|32|33|36|37) ?? 48 FF (C0|C1|C2|C3|C6|C7) 48 FF C9 75 ?? }
        // xor byte [reg + rcx], imm8; loop back
        $loop3 = { 80 34 (01|08|09|0A|0B|0E|0F|31|39) ?? E2 ?? }
    condition:
        filesize < 1MB and $rip_lea and any of ($loop*)
}

rule Shellcode_Linux_x64_Reverse_Shell
{
    meta:
        description = "socket, connect, dup2 and execve system calls in one small blob: a Linux reverse shell payload"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1059.004"
    strings:
        // push N; pop rax  or  mov eax/al, N
        $socket = { (6A 29 58 | B8 29 00 00 00 | B0 29) }
        $connect = { (6A 2A 58 | B8 2A 00 00 00 | B0 2A) }
        $dup2 = { (6A 21 58 | B8 21 00 00 00 | B0 21) }
        $execve = { (6A 3B 58 | B8 3B 00 00 00 | B0 3B) }
        $syscall = { 0F 05 }
    condition:
        filesize < 64KB and $socket and $connect and $execve and $dup2 and #syscall >= 3
}

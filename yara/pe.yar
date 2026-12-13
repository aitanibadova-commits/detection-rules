/*
    Windows PE executables, by imports and strings. Each rule needs a combination that benign
    software rarely has; any single API alone would be useless.
*/
import "pe"

rule PE_Persistence_Run_Key
{
    meta:
        description = "Writes to a Run / RunOnce registry key"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1547.001"
    strings:
        $run = /Software\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?\b/ nocase ascii wide
    condition:
        pe.is_pe and $run and (pe.imports(/advapi32\.dll/i, /^RegSetValueEx[AW]$/) or pe.imports(/advapi32\.dll/i, /^RegSetKeyValue[AW]$/))
}

rule PE_Download_And_Execute
{
    meta:
        description = "Imports a URL download function together with a way to start a process"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1105, T1106"
    condition:
        pe.is_pe
        and (pe.imports(/urlmon\.dll/i, /^URLDownloadToFile[AW]$/) or pe.imports(/urlmon\.dll/i, /^URLDownloadToCacheFile[AW]$/))
        and (pe.imports("kernel32.dll", "WinExec") or pe.imports(/kernel32\.dll/i, /^CreateProcess[AW]$/) or pe.imports(/shell32\.dll/i, /^ShellExecute(Ex)?[AW]$/))
}

rule PE_Classic_Process_Injection
{
    meta:
        description = "Allocates memory in another process, writes to it and starts a thread there"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1055.002"
    strings:
        $s1 = "VirtualAllocEx" ascii wide
        $s2 = "WriteProcessMemory" ascii wide
        $s3 = "CreateRemoteThread" ascii wide
        $s4 = "NtCreateThreadEx" ascii wide
        $s5 = "RtlCreateUserThread" ascii wide
    condition:
        pe.is_pe
        and (pe.imports("kernel32.dll", "VirtualAllocEx") or $s1)
        and (pe.imports("kernel32.dll", "WriteProcessMemory") or $s2)
        and (pe.imports("kernel32.dll", "CreateRemoteThread") or $s3 or $s4 or $s5)
}

rule PE_Keylogger_APIs
{
    meta:
        description = "Low-level keyboard hook or key-state polling combined with foreground window tracking"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1056.001"
    condition:
        pe.is_pe
        and (pe.imports(/user32\.dll/i, /^SetWindowsHookEx[AW]$/) or pe.imports("user32.dll", "GetAsyncKeyState"))
        and pe.imports("user32.dll", "GetForegroundWindow")
        and pe.imports(/user32\.dll/i, /^GetWindowText[AW]$/)
}

rule PE_Shadow_Copy_Deletion_Strings
{
    meta:
        description = "Commands that delete Volume Shadow Copies or the backup catalog, typical of ransomware"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1490"
    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/ nocase ascii wide
        $v2 = /wmic(\.exe)?\s+shadowcopy\s+delete/ nocase ascii wide
        $v3 = /wbadmin(\.exe)?\s+delete\s+catalog/ nocase ascii wide
        $v4 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ nocase ascii wide
    condition:
        any of them
}

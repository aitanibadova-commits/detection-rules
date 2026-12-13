/*
    Script and command-line droppers: batch, PowerShell, VBScript, HTA and PHP.
*/

rule Script_PowerShell_Encoded_Download_Cradle
{
    meta:
        description = "PowerShell started with an encoded command whose UTF-16 payload downloads or evaluates code"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1059.001, T1027"
    strings:
        $ps = "powershell" nocase ascii wide
        $pwsh = "pwsh" nocase ascii wide
        $enc = /\s[-\/]e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+\/]{40,}={0,2}/ nocase ascii wide
        // the same words, UTF-16 little-endian then base64 (the -EncodedCommand format)
        $b1 = "DownloadString" wide base64
        $b2 = "DownloadFile" wide base64
        $b3 = "Net.WebClient" wide base64
        $b4 = "Invoke-WebRequest" wide base64
        $b5 = "IEX" wide base64
        $b6 = "Invoke-Expression" wide base64
        $b7 = "FromBase64String" wide base64
    condition:
        filesize < 5MB and ($ps or $pwsh) and $enc and any of ($b*)
}

rule Script_PowerShell_Download_And_Execute
{
    meta:
        description = "Plain-text PowerShell that downloads a string or file and executes it"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1059.001, T1105"
    strings:
        $dl1 = "DownloadString(" nocase ascii wide
        $dl2 = "DownloadFile(" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = /\biwr\s+https?:/ nocase ascii wide
        $dl5 = "Start-BitsTransfer" nocase ascii wide
        $ex1 = /\b(IEX|Invoke-Expression)\b/ nocase ascii wide
        $ex2 = "Start-Process" nocase ascii wide
        $ex3 = /\|\s*iex\b/ nocase ascii wide
    condition:
        filesize < 5MB and any of ($dl*) and any of ($ex*)
}

rule Script_Hidden_Window_Office_Lolbin_Chain
{
    meta:
        description = "Command line that starts a script host or LOLBin hidden, as droppers do"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1218, T1564.003"
    strings:
        $hidden1 = /-w(indowstyle)?\s+h(idden)?\b/ nocase ascii wide
        $hidden2 = "vbHide" nocase ascii wide
        $hidden3 = /\.Run\s*\(?[^,\r\n]{1,300},\s*0\b/ nocase ascii wide
        $bin1 = "mshta" nocase ascii wide
        $bin2 = "rundll32" nocase ascii wide
        $bin3 = "regsvr32" nocase ascii wide
        $bin4 = "certutil" nocase ascii wide
        $bin5 = "bitsadmin" nocase ascii wide
        $bin6 = "powershell" nocase ascii wide
        $bin7 = "wscript" nocase ascii wide
        $http = /https?:\/\/[A-Za-z0-9.\-]{3,253}/ ascii wide
    condition:
        filesize < 2MB and any of ($hidden*) and any of ($bin*) and $http
}

rule Script_PHP_Webshell
{
    meta:
        description = "PHP that evaluates decoded data or passes request input to a code or command execution function"
        author = "Maga"
        date = "2026-12-13"
        mitre_attack = "T1505.003"
    strings:
        $php = "<?php" nocase
        $short = "<?="
        $eval_decoded = /\b(eval|assert)\s*\(\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(/ nocase
        $exec_input = /\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/ nocase
        $create_function = /create_function\s*\(\s*['"]{2}\s*,\s*\$_(GET|POST|REQUEST)/ nocase
    condition:
        filesize < 1MB and ($php or $short) and ($eval_decoded or $exec_input or $create_function)
}

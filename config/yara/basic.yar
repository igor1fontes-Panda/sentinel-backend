/*
 * Sentinel Atlas bundled YARA rules.
 * License: MIT (rules written for this project; no third-party code).
 */

rule Suspicious_PowerShell_Command
{
    meta:
        description = "Common PowerShell download or execution patterns"
        author = "Sentinel Atlas"
    strings:
        $a = "powershell" nocase
        $b = "-enc" nocase
        $c = "DownloadString" nocase
        $d = "IEX" nocase
    condition:
        2 of them
}

rule Suspicious_Windows_APIs
{
    meta:
        description = "Common Windows API calls used by malware loaders"
        author = "Sentinel Atlas"
    strings:
        $a = "VirtualAlloc"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
        $d = "LoadLibraryA"
    condition:
        2 of them
}

rule ELF_Suspicious_Shell
{
    meta:
        description = "Shell-related strings in ELF binaries"
        author = "Sentinel Atlas"
    strings:
        $a = "/bin/sh"
        $b = "/bin/bash"
        $c = "execve"
    condition:
        2 of them
}

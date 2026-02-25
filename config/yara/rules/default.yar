/*
   OpenSandbox - Sample YARA Rules
   Add your own rules to this directory.
   All .yar and .yara files are automatically loaded.
*/

rule Suspicious_PE_Indicators
{
    meta:
        description = "Detects suspicious PE file characteristics"
        author = "OpenSandbox"
        severity = "medium"

    strings:
        $mz = "MZ" at 0
        $s1 = "VirtualAlloc" ascii
        $s2 = "VirtualProtect" ascii
        $s3 = "WriteProcessMemory" ascii
        $s4 = "CreateRemoteThread" ascii
        $s5 = "NtUnmapViewOfSection" ascii

    condition:
        $mz and 3 of ($s*)
}

rule Suspicious_PowerShell
{
    meta:
        description = "Detects suspicious PowerShell patterns"
        author = "OpenSandbox"
        severity = "high"

    strings:
        $ps1 = "powershell" ascii nocase
        $enc = "-EncodedCommand" ascii nocase
        $bypass = "-ExecutionPolicy Bypass" ascii nocase
        $hidden = "-WindowStyle Hidden" ascii nocase
        $download = "DownloadString" ascii nocase
        $iex = "IEX" ascii nocase
        $webclient = "Net.WebClient" ascii nocase
        $frombase = "FromBase64String" ascii nocase

    condition:
        $ps1 and 2 of ($enc, $bypass, $hidden, $download, $iex, $webclient, $frombase)
}

rule Packed_UPX
{
    meta:
        description = "Detects UPX packed executable"
        author = "OpenSandbox"
        severity = "low"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii

    condition:
        uint16(0) == 0x5A4D and 2 of ($upx*)
}

rule Suspicious_Network_Indicators
{
    meta:
        description = "Detects common C2 and exfiltration indicators"
        author = "OpenSandbox"
        severity = "medium"

    strings:
        $ua1 = "Mozilla/4.0" ascii
        $ua2 = "Mozilla/5.0" ascii
        $cmd1 = "cmd.exe /c" ascii nocase
        $cmd2 = "/bin/sh -c" ascii
        $cmd3 = "/bin/bash -c" ascii
        $b64 = { 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50 }
        $http_post = "POST " ascii
        $http_get = "GET " ascii

    condition:
        (1 of ($ua*)) and (1 of ($cmd*)) and (1 of ($http_post, $http_get))
}

rule Ransomware_Indicators
{
    meta:
        description = "Detects common ransomware behavior patterns"
        author = "OpenSandbox"
        severity = "critical"

    strings:
        $ransom1 = "Your files have been encrypted" ascii nocase
        $ransom2 = "decrypt" ascii nocase
        $ransom3 = "bitcoin" ascii nocase
        $ransom4 = ".onion" ascii nocase
        $crypto1 = "CryptEncrypt" ascii
        $crypto2 = "CryptGenKey" ascii
        $crypto3 = "CryptAcquireContext" ascii
        $ext1 = ".encrypted" ascii
        $ext2 = ".locked" ascii
        $ext3 = ".crypto" ascii

    condition:
        2 of ($ransom*) or (1 of ($crypto*) and 1 of ($ext*))
}

rule Document_Macro_Suspicious
{
    meta:
        description = "Detects suspicious macros in Office documents"
        author = "OpenSandbox"
        severity = "high"

    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $auto1 = "AutoOpen" ascii nocase
        $auto2 = "AutoExec" ascii nocase
        $auto3 = "Document_Open" ascii nocase
        $shell = "Shell" ascii
        $wscript = "WScript" ascii
        $createobj = "CreateObject" ascii

    condition:
        $ole at 0 and 1 of ($auto*) and 1 of ($shell, $wscript, $createobj)
}

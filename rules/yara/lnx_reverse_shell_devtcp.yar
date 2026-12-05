rule Linux_Dropper_ReverseShell_DevTcp {
    meta:
        description = "Detects Linux bash reverse shell dropper script using /dev/tcp redirection"
        author = "Daniel George Philip"
        mitre_attack = "T1059.004"
    strings:
        $shebang = "#!/bin/" ascii
        $dev_tcp = "/dev/tcp/" ascii
        $redir = "0>&1" ascii
    condition:
        $shebang and $dev_tcp and $redir
}

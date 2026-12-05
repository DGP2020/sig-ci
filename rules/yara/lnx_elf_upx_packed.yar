rule Linux_ELF_UPX_Packed_Payload {
    meta:
        description = "Detects UPX-packed Linux ELF binary or stager via ELF header and UPX section markers"
        author = "Daniel George Philip"
        mitre_attack = "T1027.002"
    strings:
        $elf_magic = { 7F 45 4C 46 }
        $elf_ident = "ELF" ascii
        $upx_magic = "UPX!" ascii
        $upx_sec0 = "UPX0" ascii
        $upx_sec1 = "UPX1" ascii
    condition:
        ($elf_magic at 0 or $elf_ident) and $upx_magic and ($upx_sec0 or $upx_sec1)
}

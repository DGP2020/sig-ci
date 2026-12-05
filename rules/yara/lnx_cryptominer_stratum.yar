rule Linux_Cryptominer_Stratum_Config {
    meta:
        description = "Detects Linux cryptocurrency miner payload containing Stratum pool protocol indicators"
        author = "Daniel George Philip"
        mitre_attack = "T1496"
    strings:
        $stratum1 = "stratum+tcp://" ascii
        $stratum2 = "stratum+ssl://" ascii
        $xmrig = "\"algo\": \"rx/0\"" ascii
    condition:
        ($stratum1 or $stratum2) and $xmrig
}

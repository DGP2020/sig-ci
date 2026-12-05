rule Linux_LD_Preload_Rootkit_Dropper {
    meta:
        description = "Detects LD_PRELOAD shared object hijacking and /etc/ld.so.preload tampering artifacts"
        author = "Daniel George Philip"
        mitre_attack = "T1574.006"
    strings:
        $preload_file = "/etc/ld.so.preload" ascii
        $preload_env = "LD_PRELOAD=" ascii
        $hook_sym = "dlsym(RTLD_NEXT" ascii
    condition:
        ($preload_file or $preload_env) and $hook_sym
}

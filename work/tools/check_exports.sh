#!/bin/sh
# Run inside xcc.sh on the stripped ARM library, before packaging.
set -eu
lib=$1
primary=$2
required=$3
shift 3
if [ "$primary" = cluster_dual.c ]; then
    required="$required
AES_CTR_Init
AirPlayCopyServerInfo
AirPlayReceiverSessionScreen_SetChaChaSecurityInfo
AirPlayReceiverSessionScreen_SetSecurityInfo
AirPlayReceiverSessionSendCommand
AirPlayReceiverSessionSetup
AirPlayReceiverSessionTearDown
CFBinaryPlistV0Create
CFBinaryPlistV0CreateWithData
HTTPClientInvalidate
_ZN6MEvent4typeEv
_ZN8HTimerEx10getTimerIdEv
_ZN8HTimerEx5startEi
iAP2LinkPacketForIndex
iAP2LinkQueueSendData
iAP2LinkRunLoopCreate
iAP2LinkRunLoopRunOnce
iAP2LinkSendWindowAvailable"
    # Use the same defaults and -D overrides as the compiled modules.
    cc "$@" -E -P -x c -o /tmp/diag-mode - <<'EOF'
#include "work/src/cluster.h"
#if CLUSTER_DIAG
diagnostic
#endif
EOF
    if grep -qx diagnostic /tmp/diag-mode; then
        required="$required _ZN12ReaderBuffer11appendDatasEPvi"
    fi
fi

readelf -W --dyn-syms "$lib" > /tmp/shim-symbols
awk -v required="$required" '
    $4 == "FUNC" && $5 == "GLOBAL" && $6 == "DEFAULT" && $7 != "UND" { exported[$8] = 1 }
    END {
        count = split(required, names, /[[:space:]]+/)
        for (i = 1; i <= count; ++i) {
            name = names[i]
            if (seen[name]++) continue
            if (!exported[name]) {
                print "!! Missing required export: " name > "/dev/stderr"
                missing = 1
            }
            ++checked
        }
        if (missing) exit 1
        print "   verified " checked " required exports"
    }
' /tmp/shim-symbols

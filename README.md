# HW301 CarPlay dongle

This project is a fork of the `dongle/hw301` directory from [kamgurgul/mib2q-carplay](https://github.com/kamgurgul/mib2q-carplay) by [kamgurgul](https://github.com/kamgurgul).

## Overview

This firmware lets the **HW301** wireless CarPlay adapter relay the main screen
(Stream 110) and a separate instrument cluster map (Stream 111). Use **v1184**
for everyday use or **v1185** for navigation diagnostics. Both build on upstream v1180.

## Compatibility

First verify that the map appears on the cluster with the iPhone connected directly by USB.
This repository contains dongle firmware only. The head unit must support the second display.

| Head unit | Setup | In-car verification |
|---|---|---|
| PSA NAC with Visteon cluster | Patch 06 with cluster video enabled | The cluster map was verified over paired USB with v1182. |
| Audi MHI2Q with Virtual Cockpit | [Upstream installation](https://github.com/kamgurgul/mib2q-carplay/blob/v1.7/docs/deploy/hw301-dongle.md) with Cluster video ON | Upstream reported success with v1180. This fork has not been tested on Audi. |

## Features

- Stream 111 selects the USB transport on each connection. Paired sessions use
  ChaCha20-Poly1305 and unpaired sessions use AES-CTR. If the pairing API is
  unavailable for a paired session, the dongle skips Stream 111.
- The adapter retains the current cluster view when the iPhone reconnects.
- The iAP2 bridge forwards navigation guidance, battery level and charging state
  to head units that support them.

## Firmware versions

The first four rows are builds of this fork. The other rows document
[upstream releases](https://github.com/kamgurgul/mib2q-carplay/releases).
Each rebuild gets a new timestamp in `/clbuild.txt`. The stock APP version stays at 129.

| image | marker | what |
|---|---|---|
| v1184 | `v1184-20261225134442` | Fixes frozen navigation hints and Bluetooth retry issues; includes a global refactor and optimizations. |
| v1185 | `v1185-20261224210552` | **same version as v1184** Route Guidance tracing (`build_dual.sh optA`). |
| v1182 | `v1182-20261224113837` | Automatic USB transport selection for Stream 111. Paired sessions (including PSA NAC) use ChaCha20-Poly1305. Unpaired sessions keep AES-CTR. |
| v1183 | `v1183-20261222182807` | **same version as v1182** with optional H.264 capture |
| v1180 | `v1180-20261129185611` | Upstream base, v1178 plus the battery bridge (iAP2 power 0xAE00-0xAE02, battery level and charging state only). Car-tested (reported 2026-12-03); first car pass 2026-11-29 as v1181. See FINDINGS "Battery bridge" |
| v1181 | `v1181-20261129185623` | **same version as v1180** with upstream logging |
| v1178 | `v1178-20261124092549` | v1176 plus the car's current view (`initialViewArea`, `adjacentViewAreas`) in `/info` for a phone that reconnects within a car session ([upstream #68](https://github.com/kamgurgul/mib2q-carplay/issues/68)). Car-tested (reported 2026-11-25) |
| v1179 | `v1179-20261124092559` | **same version as v1178** with logging |
| v1176 | `v1176-20261104084344` | v1172 plus the route guidance bridge (iAP2 0x5200-0x5204 between car and phone, so the HUD and cluster maneuvers work). First car pass 2026-10-28 with build `v1176-20261028100645` of the same source (never committed). See FINDINGS "Route guidance bridge" |
| v1177 | `v1177-20261104084350` | **same version as v1176** with logging |
| v1172 | `v1172-20261027093548` | native two-screen proxy; the car's cluster display, menu switches and layouts reach the phone. Made for mib2q-carplay 1.4 |
| v1173 | `v1173-20261027093537` | **same version as v1172** with logging (diagnostic kmsg lines) |
| v1167 | `v1167-20261025192423` | v1166 plus ETA, speed limit and compass on the wide cockpit layout; the classic and Sport small maps keep only the turn card |
| v1166 | `v1166-20261021090922` | v1164 plus no ETA on the cockpit (`showETA=no`), key frame requests from the head unit (`KEYF` back-channel) and a late key frame 3 s after the relay attaches, so the cockpit map starts after a cold start |
| v1164 | `v1164-20261021080230` | adds the Sport-skin ViewArea, 300 px small-map SafeAreas, initial URL without `maneuverLayout` |
| v1162 | `v1162-20261020152434` | older custom release |
| v1160 | `v1160-20261021065350` | **same version as v1162** (not v1164/v1166) with logging (diagnostic kmsg lines) |

To extract v1178 from a full clone of this fork, run
`git show 96974e7:fw/hw301_v1178.tar > hw301_v1178.tar`.

## Build

Run from the repository root with Docker running, Python 3 and squashfs-tools
(`brew install squashfs` on macOS or `apt install squashfs-tools` on Linux).

```bash
./work/tools/build_dual.sh release  # work/out/hw301_v1184.tar
./work/tools/build_dual.sh optA     # work/out/hw301_v1185.tar
```

The build uses `fw/v129/app.img` and checks the stock binaries with
[check_native_abi.py](work/tools/check_native_abi.py) before packaging
[cluster_dual.c](work/src/cluster_dual.c), [cluster_bt.c](work/src/cluster_bt.c),
[cluster_iap2.c](work/src/cluster_iap2.c), [cluster_diag.c](work/src/cluster_diag.c) and
[cluster_video.c](work/src/cluster_video.c)
as a single `libCoreUtils.so`. [cluster.h](work/src/cluster.h) contains their private shared
interfaces and build-time defaults. USB tracing is compiled only with `CLUSTER_DIAG` enabled.
[build.sh](work/tools/build.sh) defines the module list for all targets.
The build checks required exports before packaging and stops if a hook is missing.
Building does not flash the adapter.

## Flash

**Bench only.** Disconnect the dongle from the car, power it from a stable USB charger
and join its `smartBox-xxxx` Wi-Fi. Keep power connected throughout the write.

```bash
IP=192.168.5.1  # use 192.168.1.101 if your dongle serves the API there
curl -fsS --max-time 3 "http://$IP/getboxinfos"
```

Confirm the device name and `"hwtype":301`. In the same terminal, select the version
you built and check the upload plan.

```bash
VERSION=1184  # 1185 for diagnostics
python3 work/tools/flash_local.py "work/out/hw301_v$VERSION.tar" --host "$IP" --version "$VERSION" --dry-run
```

Repeat the last command without `--dry-run` to flash. Wait for `flash reported 100%.`
and reconnect to the dongle Wi-Fi. Verify the installed build with
`curl "http://$IP/clbuild.txt"`.

## Diagnostics

Both builds attempt USB iAP2 recovery on a Connected → Failed transition while
the USB worker is active and Route Guidance is enabled. The dongle calls the native
RST helper when available, rechecks USB activity and restarts detection up to twice.
The two attempts become available again after ACKs advance over at least 60 seconds
of continuous connection. A gap longer than 60 seconds starts a new observation
period. Idle navigation alone never triggers recovery.

The guidance and battery bridges require successful queuing of the phone Identify.
If the phone queue refuses a cached Route Guidance START, the USB loop retries
up to three times, on its first pass after delays of 1, 2 and 4 seconds.
STOP, session changes and successful queuing cancel pending retries.
Stream 111 closes the phone receiver after four seconds without progress on a
partial header or an announced body. Idle time between frames is unrestricted.
These recovery paths still need in-car validation.

Use `optA` (v1185) to trace iAP2 Route Guidance.

- `iap2.log` in the downloaded archive records state changes and recovery attempts.
  `deferred` counts early packet retries skipped during timeout scans. `blocked` counts
  send checks stopped by a full pending list or the experimental limit of two
  unacknowledged USB data packets. Neither counter measures packet loss.
  Compare `pending` with local `capacity` and `inflight` with `limit`.
  The peer's advertised `tx_window` stays unchanged.
- Compare `nav phone` and `nav usb` by message ID, length and checksum for the first
  24 Route Guidance updates or maneuvers per side. USB samples precede the write.
  Matching samples alone cannot confirm delivery to the car.
- `io` tracks successful USB reads before parsing, received packets, bytes written
  and failed or short writes. Check `app.log` for native USB read errors.
  On failure, `iap2.log` includes up to 48 packet headers with write results for TX.
  `rst_called=1` confirms the local call only. Save the archive before rebooting.
- `rgd iap2 state` shows USB state changes and ACK timer events. Look for
  `5->7` (failure), `recovery attempt`, then a transition back to 5 (connected).
  State 2 means detection has started. Check for fresh START and route updates afterwards.
- `rgd iap2 usb queue` records local USB enqueue results. An accepted message
  (`rc=1`) does not confirm that the car displayed it.
- `rgd car rx` and `rgd queue` show START/STOP and the local queue result (1 accepted, 0 failed).
- `rgd partial` shows fragments. `rgd rx` shows complete phone updates, maneuvers and lanes.
  A missing route state is logged as `-1` and a missing distance as `-`.
- `rgd usb return` means the USB forwarding function returned. It cannot confirm delivery to the cluster.

In diagnostic builds, H.264 recording is off unless
`/mnt/UDISK/cluster_dump.on` exists on the dongle. When enabled, the dongle
writes cluster frames to `/mnt/UDISK/c111.h264`.

Once parked, keep the dongle powered and save logs promptly. A reboot clears the kernel log.

On v1185 (`optA`), open the [dongle IP](#flash) in Safari and tap **Download logs**
above **Error report**. This saves the archive locally. The separate report form
sends logs to the vendor. Alternatively, use the terminal:

```bash
python3 work/tools/getlogs.py --host "$IP"
grep -a 'cluster_dual: rgd' work/logs/dmesg.log > work/logs/rgd.log
```

[.gitignore](.gitignore) excludes local builds, logs, personal flash backups
(`work/rollback/`), third-party tools and extracted firmware. Keep backups private.

## Rollback

### 1. Over Wi-Fi

If the API still responds, use the [same bench setup and IP](#flash) to restore stock v129.

```bash
python3 work/tools/flash_local.py fw/hw301_v129.tar --host "$IP" --version 129
curl "http://$IP/clbuild.txt"    # 404 = stock (only custom images carry the marker)
```

v1.26 (`fw/hw301_v126.tar --version 126`) also works.

### 2. Over FEL

These instructions apply to the RSY03 V1.0 board (V851S) documented in [fel_backup.sh](work/tools/fel_backup.sh). Verify your board revision and flash layout before proceeding. An unlit LED alone does not mean recovery is needed.

Only the `app` partition (0x7e0000, 0x6c0000 long) is written by an OTA, so a soft-brick
is fixed by writing stock `app.img` back there over USB. You do not need a programmer or
any soldering. Recovery takes about 5 minutes.

1. **Get xfel** v1.4.0 or newer ([github.com/xboot/xfel](https://github.com/xboot/xfel), `brew install libusb`,
   `make`). Put the binary at `work/third_party/xfel/xfel`, or set `XFEL=/path/to/xfel`.
2. **Enter FEL.**
   - Unplug the dongle and open it.
   - On the 8-pin flash chip above the SoC, short **pin 2** (DO, the second leg from the top
     on the left; pin 1 has the dot) to GND. The metal shell of the USB plug is GND.
   - Plug the dongle into the Mac and release the short after about 2 s.
   - `xfel version` should print `ID=0x00188600(V851/V853)`.
3. **Back up first** (read-only). This reads the whole 16 MiB twice and compares the reads:
   ```bash
   ./work/tools/fel_backup.sh            # -> work/rollback/flash-<ts>-1.bin, flash-latest.bin
   ```
   Keep this dump. It holds the dongle's own `env`/`private` partitions, which are not in the repo.
4. **Write the stock app partition.** The image is exactly 0x3f0000 bytes, 64 KiB aligned
   (xfel erases whole blocks):
   ```bash
   X=work/third_party/xfel/xfel
   $X spinor write 0x7e0000 fw/rollback/restore-app-v129-at-0x7e0000.bin
   ```
5. **Verify** by reading back and comparing. The first 4124672 bytes must match the stock md5:
   ```bash
   $X spinor read 0x7e0000 0x3f0000 /tmp/readback.bin
   cmp /tmp/readback.bin fw/rollback/restore-app-v129-at-0x7e0000.bin && echo OK
   head -c 4124672 /tmp/readback.bin | md5 ; cat fw/v129/appmd5sum.txt   # d5c46c2d363f97a1f274bd041aaea723
   ```
6. Unplug the dongle and power it from a USB charger. The LED and the `smartBox` AP come back on stock v1.29.

To make a restore image from a different stock `app.img`, pad it to the next 64 KiB boundary
with the bytes that follow it in your own dump at 0x7e0000+size. Write the result at 0x7e0000.

## Credits

Thanks to [kamgurgul](https://github.com/kamgurgul) for the original
[HW301 implementation](https://github.com/kamgurgul/mib2q-carplay/tree/v1.7/dongle/hw301).
See [FINDINGS.md](FINDINGS.md) for the upstream development notes and [LICENSE](LICENSE)
for the GPLv3 terms.

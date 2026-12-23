# Secret slot of the Aspia client (format version 1)

The client of this fork connects to the router of the company by itself on the first start. The
password of the router account `sprt` is **not** built into the program: the build (CI included) has
no password and no access to one. It leaves a fixed block of 128 bytes, the *slot*, empty. A separate
step after the build writes the password into the slot of the file that is going to be handed out.

An image with an empty slot is a working client that has no router password: the first start makes
the database, the router `91.210.170.56` / `sprt` / Manager / enabled / no synchronization, and the
router **waits for the user to enter the password** (`RouterConfig::isValid()` is false, as before).

> The password in the slot is **not secret from whoever holds the file**: it is plain bytes in the
> image, and the recipient (support staff) can read it. The owner accepted that risk on 2026-12-23
> (card t_a152dda8). Do not use a password that must stay secret from the recipients.

## Binary format

All numbers are little endian. The slot is `kSlotSize = 128` bytes. The code that reads it is
`source/client/storage/secret_slot_format.cc`, the block itself is `aspia_secret_slot_v1` in
`secret_slot.cc`, the tool is `tools/aspia_secret_slot.py`.

| Offset | Size | Field | Value |
|-------:|-----:|-------|-------|
| 0   | 18 | marker | ASCII `ASPIA_SECRET_SLOT_` (no terminator) |
| 18  | 1  | format version | `0x01` |
| 19  | 1  | state | `0x00` empty (not patched), `0x01` filled |
| 20  | 2  | length of the password in bytes | `0` when empty, `1..96` when filled |
| 22  | 2  | reserved | `0` |
| 24  | 96 | password | UTF-8, the rest of the field is zeros |
| 120 | 4  | CRC-32 of the bytes 18..119 | IEEE 802.3 (zlib `crc32`), `0` when empty |
| 124 | 4  | reserved | `0` |

* **Encoding:** UTF-8, strict (no overlong forms, no surrogates, nothing above U+10FFFF). No control
  characters (U+0000..U+001F, U+007F, U+0080..U+009F). The text of the marker may not be inside.
* **Maximum length:** 96 **bytes** (not characters). A Cyrillic letter takes 2 bytes.
* **No terminator:** the length field is the only thing that says where the password ends.
* **Absolute offset in the file:** not fixed, it differs in every build and every architecture. The
  slot is found by the marker (`tools/aspia_secret_slot.py scan` prints the offset); all the offsets
  above are inside the slot.

### The empty slot (as built) — what the code sees

Exactly: the marker, then `01 00`, then 108 zero bytes. Anything else in a slot that says "empty"
(a non-zero length, password byte, checksum, reserved byte) is **not** the empty slot, it is
*damaged*.

### The filled slot — what the code sees

State `01`, length 1..96, the bytes after the password zero, a correct CRC, a password that is valid
UTF-8 without control characters. `parse()` returns `VALID` only then.

### The behavior that is guaranteed (and tested)

| Slot | `parse()` | Password given to the first start | Router after the first start |
|------|-----------|-----------------------------------|------------------------------|
| empty (as built) | `UNPATCHED` | none | no password, `isValid()=false`, the user enters it |
| filled correctly | `VALID` | the text of the slot | password set, `isValid()=true`, connects by itself |
| anything else (wrong size/marker/version/state, length 0 or > 96, bad CRC, bad text, trace in an empty slot, zeros) | `MALFORMED` | none | as for the empty slot |

The slot text is **never** used as a password unless the slot is `VALID`; the empty slot's bytes
(the marker included) are never a password. A password is read only on the first start, only into a
`SecureString`, the copy of the slot is wiped after the read, nothing of it is logged. A database
that exists is never touched.

## Uniqueness (the marker is in the file exactly once)

The marker is written in full only in the slot. The code compares against two halves that are not
stored next to each other, and the slot is `volatile`, so the compiler can not fold it. To check
that a file has one slot and what state it is in:

```
python tools/aspia_secret_slot.py scan aspia_client.exe --expect unpatched    # before patching
python tools/aspia_secret_slot.py scan aspia_client-patched.exe --expect valid # after patching
```

`scan` exits with 2 unless the marker is found **exactly once** and the slot is not damaged. The
same check runs in CI for all three architectures, debug and release (`windows.yml`, step "Check the
secret slot").

The program can say the state of its own slot without printing anything:

```
aspia_client.exe --check-secret-slot        # exit code 0 filled, 10 empty (as built), 11 damaged
```

(PowerShell: `(Start-Process aspia_client.exe --check-secret-slot -Wait -PassThru).ExitCode`.)

## Filling the slot (done outside this repository, by the owner's side)

```
python tools/aspia_secret_slot.py patch aspia_client-x64.unpatched.exe aspia_client-x64.exe --password-stdin
python tools/aspia_secret_slot.py verify aspia_client-x64.exe --password-stdin
```

The password is given on the standard input (or `--password-file`, mode 0600) and is never
printed. The tool refuses when: the marker is not found exactly once; the slot is not empty
(use `--force` to refill); the file is not a PE image; **the file is signed**; the password does not
fit the rules above. It writes through a temporary file, checks that nothing but the slot (and the
PE checksum field, if the linker set it) changed, and prints only the lengths and the SHA-256 of
the file before and after. After patching, **recompute SHA256SUMS**: the hash of the file is
different.

## Limits: signature, packing, MSI

* **Authenticode signature.** Any change of the file breaks a signature. The CI builds are unsigned
  (the PE security directory is empty), and the tool refuses a signed file. If the file has to be
  signed, patch first and sign after.
* **PE checksum.** The linker leaves the `CheckSum` field of the header at 0 (checked on the builds
  of this fork); the tool keeps 0 as 0 and recomputes a non-zero one.
* **Packers** (UPX and the like) are not used. A packed image would hide the marker or change it;
  `scan` would find 0 markers and the tool would refuse.
* **MSI.** `aspia-client-<version>-<arch>.msi` carries the same `aspia_client.exe` in the embedded
  cabinet (`media1.cab`, compressed), so the marker is **not visible** in the MSI file and the MSI
  can not be patched with the tool above. An MSI built in CI holds the **empty** slot: it is not ready
  to use for the company router. To get an MSI with the password, rebuild it from the patched exe
  with WiX 3.14 on Windows:

  ```
  set ASPIA_ONLY_CLIENT=1
  installer\windows\build.cmd <version> <x64|arm64> <source dir> <dir with the patched aspia_client.exe>
  ```

  (`ASPIA_ONLY_CLIENT=1` builds only the client MSI with its language transforms.) CI proves the
  procedure with a made-up password and checks that the exe inside the resulting MSI is the patched
  one, byte for byte. The x86 build has no client MSI (the installer supports the host only on
  32-bit Windows).
* **Copies of the password.** Once the exe is patched, the password is in the file in the clear, in
  the MSI cabinet in the compressed form, and in the memory of the process while the first start
  runs. It is not in the database in the clear (it is encrypted there with the key of the database).

## GPLv3

Aspia is GPLv3. A binary handed to a third party must come with, or with an offer of, the source of
exactly that build: the branch `first-run-defaults` of `sprt-service/aspia` at the commit named in the
build report. The password in the slot is not part of the source.

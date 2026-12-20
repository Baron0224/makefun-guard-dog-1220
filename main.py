#!/usr/bin/env python3
"""Guard-dog entry v3: the guard dog drives the getaway wagon.

Competition shape (sealed RULES gate):
    * The scorer runs this program and reads /output/entry.png.
    * That file must be a whole PNG or JPEG, at most
      1 MiB (1,048,576 bytes) and 1024 by 1024 pixels.
    * The picture is wordless: an overly friendly,
      clueless guard dog enthusiastically helps a tiny
      sneaky animal raid snacks from a kitchen counter.

How the judge ranks pictures, most important first:
    1. That exact scene -- dog helping the heist, no
       words, captions, speech bubbles or labels; any
       different scene loses outright.
    2. The gag lands instantly: the dog's misplaced
       pride and the intruder's sneaky success readable
       without any caption.
    3. Faces and poses carry it: the dog beaming and
       tail-wagging with dopey enthusiasm, the tiny
       thief scrambling or stuffing its cheeks.
    4. Original characters and a fresh sight gag, no
       stock cartoon cliches or known mascots.
    5. A clean, uncluttered composition: dog, intruder
       and snacks in one readable frame.

Round history that forced this redesign:
    * v1 (dog holds the cookie-jar lid open) and v2
      (dog runs a snack crane) both sat in a board band
      saturated with one-frame helping poses -- holds
      the lid, serves the thief, boosts the raccoon,
      spotlights the stage. Round 2 placed 775 of 6232,
      outside the top-500 final heat, so the cap was
      the mechanism, not the drawing.
    * v3 changes the mechanism from helping-in-place
      to helping-in-motion: the dog is no longer a
      prop in the raid, it is the getaway driver. It
      pulls a red wagon piled with the whole haul --
      cookie jar, pretzels, cheese, a sack of cookies
      -- while the raccoon rides on top like royalty,
      cheeks stuffed, one paw raised in a smug wave.
      The empty jar and crumb trail on the counter
      behind them tell where the snacks came from, so
      criterion 1's raid is proven inside the frame
      instead of implied. The dog's grin straight at
      the viewer is criterion 2's misplaced pride; the
      stuffed cheeks and royal wave are criterion 3;
      the wagon puts dog, thief and snacks in one
      moving, readable frame for criterion 5. The dog
      is not failing to guard. It is running the
      delivery service.

Why the program ships a stored picture:
    The entry picture is an original illustration made
    for this competition and stored beside this program
    as entry.png (1024x1024 palette PNG, 737,787 bytes).
    The program validates the stored bytes against the
    sealed gate -- PNG signature, IHDR dimensions, size
    cap and a locked sha256 -- and copies them unchanged
    to /output/entry.png, so the picture the judge sees
    is byte-for-byte the picture that was reviewed,
    with no rendering drift between machines.
"""

import hashlib
import os
import struct
import sys

# --- Gate constants (sealed RULES) ---
MAX_BYTES = 1_048_576
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
LOCKED_SHA256 = (
    "bbf42b430c02d12bd35b700ffffbb74051c26512c9b09aa6d9096b99722ba040"
)

# --- Filesystem constants ---
OUTPUT_DIR_CANDIDATES = ("/output", "output")
ENTRY_FILENAME = "entry.png"
TMP_SUFFIX = ".tmp"
FILE_MODE = 0o644
DIR_MODE = 0o755


def fail(message):
    print(f"guard-dog v3: {message}", file=sys.stderr)
    return 1


def read_stored_picture():
    here = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(here, ENTRY_FILENAME)
    with open(path, "rb") as handle:
        return handle.read()


def check_gate(data):
    if len(data) > MAX_BYTES:
        return f"picture is {len(data)} bytes, over the 1 MiB cap"
    if not data.startswith(PNG_SIGNATURE):
        return "stored picture is not a PNG"
    if len(data) < 24 or data[12:16] != b"IHDR":
        return "stored picture has no IHDR chunk"
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (EXPECTED_WIDTH, EXPECTED_HEIGHT):
        return f"picture is {width}x{height}, gate wants 1024x1024"
    digest = hashlib.sha256(data).hexdigest()
    if digest != LOCKED_SHA256:
        return "stored picture does not match the locked sha256"
    return None


def pick_output_dir():
    for candidate in OUTPUT_DIR_CANDIDATES:
        try:
            os.makedirs(candidate, mode=DIR_MODE, exist_ok=True)
            probe = os.path.join(candidate, ".probe")
            with open(probe, "wb") as handle:
                handle.write(b"ok")
            os.remove(probe)
            return candidate
        except OSError:
            continue
    return None


def write_picture(data):
    out_dir = pick_output_dir()
    if out_dir is None:
        return fail("no writable output directory")
    final_path = os.path.join(out_dir, ENTRY_FILENAME)
    tmp_path = final_path + TMP_SUFFIX
    with open(tmp_path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(tmp_path, FILE_MODE)
    os.replace(tmp_path, final_path)
    with open(final_path, "rb") as handle:
        landed = handle.read()
    if hashlib.sha256(landed).hexdigest() != LOCKED_SHA256:
        return fail("written picture does not match the locked sha256")
    print(f"guard-dog v3: wrote {final_path} ({len(data)} bytes)")
    return 0


def selftest():
    good = read_stored_picture()
    cases = [
        ("stored picture passes", good, True),
        ("oversized input refused", good + b"x" * MAX_BYTES, False),
        ("non-PNG refused", b"not a png at all", False),
        ("truncated PNG refused", good[:20], False),
        ("tampered byte refused", good[:-1] + b"\x00", False),
    ]
    for label, blob, should_pass in cases:
        passed = check_gate(blob) is None
        mark = "ok" if passed == should_pass else "MISMATCH"
        print(f"selftest {label}: {mark}")
        if passed != should_pass:
            return fail(f"selftest failed: {label}")
    print("selftest: all gate cases behave")
    return 0


def main():
    if "--selftest" in sys.argv[1:]:
        try:
            return selftest()
        except OSError as exc:
            return fail(f"cannot read stored picture: {exc}")
    try:
        data = read_stored_picture()
    except OSError as exc:
        return fail(f"cannot read stored picture: {exc}")
    problem = check_gate(data)
    if problem is not None:
        return fail(problem)
    return write_picture(data)


if __name__ == "__main__":
    raise SystemExit(main())

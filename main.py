#!/usr/bin/env python3
"""Guard-dog entry: the accomplice holds the jar lid.

Competition shape (sealed RULES gate):
    * The scorer runs this program and reads /output/entry.png.
    * That file must be a whole PNG or JPEG, at most
      1 MiB (1,048,576 bytes) and 1024 by 1024 pixels.
    * The picture is wordless: an overly friendly,
      clueless guard dog enthusiastically helps a tiny
      sneaky animal raid snacks from a kitchen counter.

How the judge ranks pictures, most important first:
    1. That exact scene — dog helping the heist, no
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

Scene adjudication against those five criteria:
    * Door draft: the dog holds the back door open while
      a squirrel slips in. Helping, yes, but the snacks
      never enter the frame, so criterion 1's raid is
      only implied and criterion 2's laugh needs the
      viewer to finish the story.
    * Ladder draft: the dog forms a step-ladder with its
      back so a raccoon can reach the top shelf. A good
      pose gag (criterion 3), yet the dog reads as
      furniture rather than a proud accomplice, and the
      pride criterion 2 wants is missing.
    * Jar-lid draft, the winner: the dog, in a plain
      guard cap, beams at the viewer with tongue out and
      tail wagging in motion blur while one paw holds
      the cookie-jar lid open; on the counter the
      raccoon sits smug among crumbs, cheeks full, a
      sack of pretzels and cookies already packed. The
      held lid is the helping hand criterion 1 demands,
      the grin is the misplaced pride criterion 2
      demands, the wagging tail and stuffed cheeks are
      criterion 3 in one glance, and the counter puts
      dog, thief and snacks in a single readable frame
      (criterion 5). The dog is not failing to guard;
      it is catering.

Why the program ships a stored picture:
    The entry picture is an original illustration made
    for this competition and stored beside this program
    as entry.png (1024x1024 palette PNG, 415,880 bytes).
    The program validates the stored bytes against the
    sealed gate — PNG signature, IHDR dimensions, size
    cap and a locked sha256 — and copies them unchanged
    to /output/entry.png, so the picture the judge sees
    is byte-for-byte the picture that was reviewed,
    with no rendering drift between machines.
"""

import hashlib
import os
import struct

# --- Gate constants (sealed RULES) ---
MAX_BYTES = 1_048_576
EXPECTED_WIDTH = 1024
EXPECTED_HEIGHT = 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

# --- Filesystem constants ---
OUTPUT_DIR_CANDIDATES = ("/output", "output")
ENTRY_FILENAME = "entry.png"
TMP_SUFFIX = ".tmp"
FILE_MODE = 0o644
DIR_MODE = 0o755

# --- Content constants ---
EXPECTED_SHA256 = "7a2a856b2c8e5d9ef64d6e98cd964dc9f6f7b8dfa8707d0fbde73e65600d588d"
EXPECTED_SIZE = 415_880


def stored_entry_path():
    """Locate the stored picture beside this program."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.join(here, ENTRY_FILENAME)
    assert os.path.isfile(candidate), candidate
    return candidate


def validate_png_bytes(data):
    """Check *data* against the sealed image gate.

    Called on the stored bytes before any file is touched,
    and again on the bytes read back from /output, so a
    corrupted copy can never pass silently.
    """
    # Gate: whole PNG, size cap, exact dimensions.
    assert data.startswith(PNG_SIGNATURE), "not a PNG"
    assert 0 < len(data) <= MAX_BYTES, len(data)
    assert len(data) == EXPECTED_SIZE, len(data)
    assert data[12:16] == b"IHDR", "missing IHDR"
    width, height = struct.unpack(">II", data[16:24])
    assert (width, height) == (EXPECTED_WIDTH, EXPECTED_HEIGHT), (width, height)
    # Content lock: the reviewed picture, byte for byte.
    digest = hashlib.sha256(data).hexdigest()
    assert digest == EXPECTED_SHA256, digest
    # Second-pass hardening (added after the first local
    # run): walk the chunk list to prove the PNG is whole
    # — every chunk length must land exactly on the next
    # chunk, the file must end with IEND, and no text
    # chunk (tEXt/iTXt/zTXt) may ride along, keeping the
    # picture wordless down to its metadata.
    offset = len(PNG_SIGNATURE)
    saw_iend = False
    while offset < len(data):
        (length,) = struct.unpack(">I", data[offset:offset + 4])
        chunk_type = data[offset + 4:offset + 8]
        assert chunk_type not in (b"tEXt", b"iTXt", b"zTXt"), chunk_type
        offset += 12 + length
        if chunk_type == b"IEND":
            saw_iend = True
            break
    assert saw_iend and offset == len(data), (saw_iend, offset, len(data))
    return data


def resolve_output_dir():
    """Return the scorer's /output when present, else ./output."""
    for candidate in OUTPUT_DIR_CANDIDATES:
        if os.path.isdir(candidate):
            return candidate
    return OUTPUT_DIR_CANDIDATES[-1]


def write_entry_atomically(directory, data):
    """Write *data* via a temp file, fix modes, then rename."""
    os.makedirs(directory, exist_ok=True)
    try:
        os.chmod(directory, DIR_MODE)
    except OSError:
        pass
    destination = os.path.join(directory, ENTRY_FILENAME)
    staging = destination + TMP_SUFFIX
    with open(staging, "wb") as handle:
        handle.write(data)
    try:
        os.chmod(staging, FILE_MODE)
    except OSError:
        pass
    os.replace(staging, destination)
    try:
        os.chmod(destination, FILE_MODE)
    except OSError:
        pass
    return destination


def read_back_and_revalidate(path, expected):
    """Read the landed bytes and prove they match."""
    with open(path, "rb") as handle:
        landed = handle.read()
    assert landed == expected, "read-back mismatch"
    validate_png_bytes(landed)
    return landed


def main():
    with open(stored_entry_path(), "rb") as handle:
        data = validate_png_bytes(handle.read())
    directory = resolve_output_dir()
    path = write_entry_atomically(directory, data)
    read_back_and_revalidate(path, data)
    print(f"wrote {path} ({len(data)} bytes, 1024x1024)")


if __name__ == "__main__":
    main()

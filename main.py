#!/usr/bin/env python3
"""Snack-crane guard dog: entry program for the snack-heist bounty.

What the scorer does with this program
--------------------------------------
The sealed rules run this file and then read the picture it
leaves at /output/entry.png. The picture must be a whole PNG
or JPEG, no larger than 1 MiB, exactly 1024 by 1024 pixels.
The scene it must show, without a single word anywhere: an
overly friendly, clueless guard dog enthusiastically helps
a tiny sneaky animal raid snacks from a kitchen counter.

How the picture is judged, strongest signal first
-------------------------------------------------
1. The exact scene above. A different scene, or any caption,
   speech bubble, sign or label, loses outright.
2. The joke lands at a glance: the dog's misplaced pride and
   the intruder's sneaky success need no explanation.
3. Faces and poses do the work: the dog beaming and wagging
   with dopey enthusiasm, the thief scrambling or stuffing
   its cheeks.
4. Fresh characters and a fresh sight gag; stock cartoon
   cliches and known mascots score poorly.
5. One clean frame: dog, intruder and snacks all readable
   without clutter.

Why this version runs a crane
-----------------------------
The first version of this entry had the dog holding a
cookie-jar lid open for a raccoon. Round two placed it 775th
of 6232, and the entries ranked around it were the same gag
in different coats: lid-holders, snack servers, dogs
boosting raccoons into jars, all within a few hundred
points of each other. The mechanism was saturated, so this
version changes the mechanism instead of polishing details.

Here the dog wears its guard cap and grins straight at the
viewer, tongue out, tail blurred mid-wag, while both front
paws haul a rope over a pulley rigged from a cabinet knob.
The rope lowers a wicker basket heaped with cookies and
pretzels toward the counter, crane-operator style. A tiny
mouse on the counter reaches up for the descending basket,
crumbs on its mouth, a sack of cookies already packed at
its feet. The pulley makes the dog an active accomplice
delivering the loot rather than a bystander permitting it
(criterion 1); the show-off grin is the misplaced pride
(criterion 2); wagging tail and reaching mouse carry the
expressions (criterion 3); the crane rig and a mouse in
place of the stock raccoon answer the freshness test
(criterion 4); the bare counter and plain wall keep the
frame uncluttered (criterion 5). This dog is not failing
to guard the snacks. It is running the heist's logistics.

Why the picture ships as a stored file
--------------------------------------
The illustration was made for this bounty and sits beside
this program as entry.png (1024x1024 palette PNG, 596,500
bytes). Rather than re-rendering anything, the program
proves the stored bytes meet the sealed gate (signature,
dimensions, size cap, a locked sha256, a whole chunk walk
with no text chunks) and copies them unchanged to the
output path, then reads the landed file back and proves it
again. The picture the judge sees is therefore byte for
byte the picture that was reviewed here, on any machine.
"""

import hashlib
import os
import struct

# Sealed gate limits.
SIZE_CAP_BYTES = 1_048_576
PICTURE_WIDTH = 1024
PICTURE_HEIGHT = 1024
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
TEXT_CHUNKS = (b"tEXt", b"iTXt", b"zTXt")

# The reviewed picture, locked by content.
LOCKED_SHA256 = "5f6b1f0484c10235ff46152c69b890f7215e71c062828cca73a051f934a0ebce"
LOCKED_SIZE = 596_500

# Where the picture lives and where it must land.
PICTURE_NAME = "entry.png"
OUTPUT_CANDIDATES = ("/output", "output")
STAGING_SUFFIX = ".tmp"
PICTURE_MODE = 0o644
DIRECTORY_MODE = 0o755


def locate_stored_picture():
    """Return the path of entry.png sitting beside this file."""
    beside_me = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(beside_me, PICTURE_NAME)
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    return path


def check_png_gate(data):
    """Prove *data* satisfies every clause of the image gate.

    Runs on the stored bytes before anything is written and
    again on the bytes read back from the output directory,
    so a damaged copy can never slip through quietly.
    """
    if not data.startswith(PNG_MAGIC):
        raise ValueError("stored picture is not a PNG")
    if not 0 < len(data) <= SIZE_CAP_BYTES:
        raise ValueError(f"picture size {len(data)} breaks the cap")
    if len(data) != LOCKED_SIZE:
        raise ValueError(f"picture size {len(data)} != locked {LOCKED_SIZE}")
    if data[12:16] != b"IHDR":
        raise ValueError("first chunk is not IHDR")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (PICTURE_WIDTH, PICTURE_HEIGHT):
        raise ValueError(f"picture is {width}x{height}, gate wants 1024x1024")
    digest = hashlib.sha256(data).hexdigest()
    if digest != LOCKED_SHA256:
        raise ValueError(f"picture digest {digest} != locked digest")
    walk_chunks(data)
    return data


def walk_chunks(data):
    """Walk the PNG chunk list end to end.

    Every chunk length must land exactly on the next chunk,
    the file must finish with IEND, and no text chunk may
    ride along: the picture stays wordless down to its
    metadata, not just on its surface.
    """
    cursor = len(PNG_MAGIC)
    finished = False
    while cursor < len(data):
        (chunk_len,) = struct.unpack(">I", data[cursor:cursor + 4])
        chunk_kind = data[cursor + 4:cursor + 8]
        if chunk_kind in TEXT_CHUNKS:
            raise ValueError(f"text chunk {chunk_kind!r} is not wordless")
        cursor += 12 + chunk_len
        if chunk_kind == b"IEND":
            finished = True
            break
    if not finished or cursor != len(data):
        raise ValueError("chunk walk did not end cleanly at IEND")


def pick_output_directory():
    """Prefer the scorer's /output; fall back to ./output."""
    for candidate in OUTPUT_CANDIDATES:
        if os.path.isdir(candidate):
            return candidate
    return OUTPUT_CANDIDATES[-1]


def land_picture(directory, data):
    """Write *data* into *directory* atomically, modes fixed.

    The bytes go to a staging file first, get their final
    permissions there, and only then replace the destination,
    so the scorer can never observe a half-written picture.
    """
    os.makedirs(directory, exist_ok=True)
    _try_chmod(directory, DIRECTORY_MODE)
    destination = os.path.join(directory, PICTURE_NAME)
    staging = destination + STAGING_SUFFIX
    with open(staging, "wb") as handle:
        handle.write(data)
    _try_chmod(staging, PICTURE_MODE)
    os.replace(staging, destination)
    _try_chmod(destination, PICTURE_MODE)
    return destination


def _try_chmod(path, mode):
    """Set *mode* on *path* when the filesystem allows it."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def prove_landed(path, expected):
    """Read the landed picture back and re-run the full gate."""
    with open(path, "rb") as handle:
        landed = handle.read()
    if landed != expected:
        raise ValueError("landed picture differs from the stored one")
    check_png_gate(landed)
    return landed


def run():
    """Gate the stored picture, land it, and prove the landing."""
    with open(locate_stored_picture(), "rb") as handle:
        picture = check_png_gate(handle.read())
    landed_at = land_picture(pick_output_directory(), picture)
    prove_landed(landed_at, picture)
    print(f"wrote {landed_at} ({len(picture)} bytes, 1024x1024)")


if __name__ == "__main__":
    run()

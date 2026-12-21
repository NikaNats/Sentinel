"""Check the symbols, Source Link commit and package contents before release."""
from pathlib import Path
import struct
import subprocess
import sys
from zipfile import ZipFile


def verify_assembly(package, debug, assembly, source):
    pdb = debug.read(assembly[:-4] + ".pdb")
    if not pdb.startswith(b"BSJB") or source not in pdb:
        raise ValueError(f"Missing portable PDB or incorrect Source Link for {assembly}")
    # Portable PDB #Pdb starts with the CodeView GUID embedded in the PE.
    version_length, = struct.unpack_from("<I", pdb, 12)
    pos = 16 + version_length
    streams, = struct.unpack_from("<H", pdb, pos + 2)
    pos += 4
    for _ in range(streams):
        offset, = struct.unpack_from("<I", pdb, pos)
        end = pdb.index(b"\x00", pos + 8)
        if pdb[pos + 8:end] == b"#Pdb":
            guid = pdb[offset:offset + 16]
            if len(guid) == 16 and b"RSDS" + guid in package.read(assembly):
                break
        pos = (end + 4) & ~3
    else:
        raise ValueError(f"Mismatched PDB for {assembly}")


def verify(feed, commit):
    packages = sorted(feed.glob("*.nupkg"))
    symbols = set(feed.glob("*.snupkg"))
    if len(packages) != 15 or symbols != {p.with_suffix(".snupkg") for p in packages}:
        raise ValueError("Expected 15 matching package and symbol pairs")
    source = f"https://raw.githubusercontent.com/NikaNats/Sentinel/{commit}/*".encode()
    for path in packages:
        with ZipFile(path) as package, ZipFile(path.with_suffix(".snupkg")) as debug:
            for archive in package, debug:
                for entry in archive.namelist():
                    if entry.lower().endswith((".snk", ".key", ".pfx", ".pem", ".p12")):
                        raise ValueError(f"Unexpected key material in {path.name}")
            assemblies = sorted(name for name in package.namelist() if name.endswith(".dll"))
            if [name.split("/")[1] for name in assemblies] != ["net10.0", "net11.0"]:
                raise ValueError(f"Expected one assembly per target framework in {path.name}")
            for assembly in assemblies:
                verify_assembly(package, debug, assembly, source)


if __name__ == "__main__":
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    verify(Path(sys.argv[1]), revision)
    print(f"Verified the portable PDBs of all 15 packages and Source Link for {revision}")

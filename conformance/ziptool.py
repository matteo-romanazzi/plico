"""Small zip helpers for the conformance test (standard library only).

    ziptool.py list <zip>
    ziptool.py extract <zip> <entry> <out>
    ziptool.py replace <zip> <out> <entry>=<file> ...   (keeps entry order)
    ziptool.py asic <out> <name> <datafile> <tokenfile> (build an ASiC-S by hand)
    ziptool.py check-asic <zip> <name>                  (layout rules, exit 1 if broken)
    ziptool.py package <out> <name> <datafile> <saltfile>  (build a salted package)
"""
import sys
import zipfile

MIME = b"application/vnd.etsi.asic-s+zip"


def die(msg):
    sys.stderr.write("ziptool: " + msg + "\n")
    sys.exit(1)


def check_asic(path, name):
    raw = open(path, "rb").read()
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        names = [i.filename for i in infos]
        want = ["mimetype", name, "META-INF/timestamp.tst"]
        if names != want:
            die(f"entries are {names}, expected {want}")
        for i in infos:
            if i.compress_type != zipfile.ZIP_STORED:
                die(f"{i.filename} is compressed")
        first = infos[0]
        # ETSI EN 319 162: mimetype is the first entry, stored, with no extra
        # field, so its text sits at a fixed offset (30 + name length).
        if first.extra:
            die("mimetype has an extra field")
        if raw[:4] != b"PK\x03\x04" or raw[30:38] != b"mimetype" or raw[38:38 + len(MIME)] != MIME:
            die("mimetype text is not at byte 38")
        if z.read("mimetype") != MIME:
            die("wrong mimetype content")


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "list":
        with zipfile.ZipFile(args[0]) as z:
            for i in z.infolist():
                print(i.filename, i.file_size)
    elif cmd == "extract":
        with zipfile.ZipFile(args[0]) as z, open(args[2], "wb") as out:
            out.write(z.read(args[1]))
    elif cmd == "replace":
        src, dst, edits = args[0], args[1], dict(a.split("=", 1) for a in args[2:])
        with zipfile.ZipFile(src) as z, zipfile.ZipFile(dst, "w", zipfile.ZIP_STORED) as out:
            for i in z.infolist():
                data = open(edits.pop(i.filename), "rb").read() if i.filename in edits else z.read(i.filename)
                out.writestr(i.filename, data)
        if edits:
            die(f"no such entries: {sorted(edits)}")
    elif cmd == "asic":
        out, name, data, token = args
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            z.writestr("mimetype", MIME)
            z.writestr(name, open(data, "rb").read())
            z.writestr("META-INF/timestamp.tst", open(token, "rb").read())
    elif cmd == "package":
        out, name, data, salt = args
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
            z.writestr("data/" + name, open(data, "rb").read())
            z.writestr("timestamp-salt.txt", open(salt, "rb").read())
    elif cmd == "check-asic":
        check_asic(*args)
    else:
        die("unknown command " + cmd)


main()

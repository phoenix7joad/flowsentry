"""Downloads chosen packet recordings from the public CSE-CIC-IDS2018 dataset.

    python3 -m sentry.dataset --out data/cic2018

Each day of the dataset is one zip file of 40 to 60 GB that holds one recording per machine.
A web server can send just a part of a file when the request names a byte range, so this script
reads the zip's table of contents, finds the few machines we want, and downloads only those bytes.

Dataset: CSE-CIC-IDS2018, https://registry.opendata.aws/cse-cic-ids2018
"""
import argparse
import io
import os
import struct
import urllib.parse
import urllib.request
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor

BASE = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"

# (short name, day folder, file inside the zip)
FILES = [
    ("wed14-victim", "Wednesday-14-02-2018", "pcap/UCAP172.31.69.25"),
    ("wed14-server", "Wednesday-14-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.12"),
    ("wed14-pc", "Wednesday-14-02-2018", "pcap/capPC1-172.31.67.56"),
    ("thu15-victim", "Thursday-15-02-2018", "pcap/UCAP172.31.69.25"),
    ("thu15-server", "Thursday-15-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.14"),
    ("thu15-pc", "Thursday-15-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.66.75"),
    ("fri16-victim", "Friday-16-02-2018", "pcap/UCAP172.31.69.25-part1.pcap"),
    ("fri16-pc", "Friday-16-02-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.64.109"),
    ("thu22-victim", "Thursday-22-02-2018", "pcap/UCAP172.31.69.28"),
    ("fri23-victim", "Friday-23-02-2018", "pcap/UCAP172.31.69.28"),
    ("fri02-bot", "Friday-02-03-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.69.23"),
    ("fri02-pc", "Friday-02-03-2018", "pcap/capEC2AMAZ-O4EL3NG-172.31.65.36"),
]


def fetch(url, start, end):
    """Returns bytes start..end (both included) of the file at url."""
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}"})
    return urllib.request.urlopen(req, timeout=120)


class RemoteFile(io.RawIOBase):
    """Lets zipfile read a remote file as if it were on disk, one byte range at a time."""

    def __init__(self, url):
        self.url, self.pos = url, 0
        head = urllib.request.Request(url, method="HEAD")
        self.size = int(urllib.request.urlopen(head, timeout=60).headers["Content-Length"])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = {0: 0, 1: self.pos, 2: self.size}[whence] + off
        return self.pos

    def readinto(self, buf):
        if self.pos >= self.size:
            return 0
        end = min(self.pos + len(buf), self.size) - 1
        data = fetch(self.url, self.pos, end).read()
        buf[:len(data)] = data
        self.pos += len(data)
        return len(data)


def download(name, day, member, out):
    path = os.path.join(out, name + ".pcap")
    url = BASE + urllib.parse.quote(f"Original Network Traffic and Log data/{day}/pcap.zip")
    zf = zipfile.ZipFile(io.BufferedReader(RemoteFile(url), 1 << 20))
    info = zf.getinfo(member)
    if os.path.exists(path) and os.path.getsize(path) == info.file_size:
        return f"{name}: already here"
    # A member starts with a 30-byte header, then its name and extra field, then the data.
    head = fetch(url, info.header_offset, info.header_offset + 29).read()
    name_len, extra_len = struct.unpack("<HH", head[26:30])
    start = info.header_offset + 30 + name_len + extra_len
    stream = fetch(url, start, start + info.compress_size - 1)
    inflate, crc = zlib.decompressobj(-15), 0
    with open(path + ".part", "wb") as f:
        while chunk := stream.read(1 << 20):
            data = inflate.decompress(chunk)
            crc = zlib.crc32(data, crc)
            f.write(data)
        tail = inflate.flush()
        crc = zlib.crc32(tail, crc)
        f.write(tail)
    if crc != info.CRC:
        raise OSError(f"{name}: checksum mismatch, run the command again")
    os.rename(path + ".part", path)
    return f"{name}: {info.file_size / 1e6:.0f} MB"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", default="data/cic2018")
    p.add_argument("--only", nargs="*", help="short names to fetch, default all")
    a = p.parse_args()
    os.makedirs(a.out, exist_ok=True)
    todo = [f for f in FILES if not a.only or f[0] in a.only]
    with ThreadPoolExecutor(4) as pool:
        for line in pool.map(lambda f: download(*f, a.out), todo):
            print(line, flush=True)


if __name__ == "__main__":
    main()

"""The server that users visit and the attacker attacks. Runs inside the server namespace.

Port 80 is a small web server, 2222 a login service, 8080 a request-reply service, and UDP 5353
answers small queries. The web server handles at most SLOTS connections at once, as real web
servers do, so an attack that occupies all of them stops everybody else.
"""
import asyncio
import random
import socket

SLOTS = 150
PAGES = {"/": 2_000, "/page": 14_000, "/image": 120_000, "/video": 1_200_000, "/search": 6_000}
BODY = bytes(random.Random(1).randbytes(max(PAGES.values())))


async def web(reader, writer, slots):
    async with slots:
        try:
            while True:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
                path = head.split(b" ", 2)[1].decode().split("?")[0]
                length = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                if length:
                    await reader.readexactly(length)
                if path == "/search":                    # stands for a database query
                    await asyncio.sleep(0.03)
                size = PAGES.get(path, 500)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + BODY[:size])
                await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError, IndexError):
            pass
        finally:
            writer.close()


async def login(reader, writer):
    """Asks for a user name and a password, up to 3 times per connection."""
    try:
        writer.write(b"login service ready\r\n")
        for _ in range(3):
            line = await asyncio.wait_for(reader.readline(), 30)
            if not line:
                break
            await asyncio.sleep(0.05)
            good = line.strip() == b"alice correct-horse"
            writer.write(b"welcome\r\n" if good else b"wrong name or password\r\n")
            if good:
                while line := await asyncio.wait_for(reader.readline(), 30):
                    writer.write(b"output of " + line * random.randint(1, 20))
    except (TimeoutError, OSError):
        pass
    finally:
        writer.close()


async def rpc(reader, writer):
    try:
        while True:
            n = int.from_bytes(await reader.readexactly(4), "big")
            size = int.from_bytes(await reader.readexactly(4), "big")
            await reader.readexactly(size)
            writer.write(BODY[:n])
            await writer.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        writer.close()


class Echo(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.transport.sendto(data[:60] + b"answer" * random.randint(5, 40), addr)


async def main():
    slots = asyncio.Semaphore(SLOTS)
    await asyncio.start_server(lambda r, w: web(r, w, slots), "0.0.0.0", 80, backlog=4096)
    await asyncio.start_server(login, "0.0.0.0", 2222, backlog=1024)
    await asyncio.start_server(rpc, "0.0.0.0", 8080, backlog=1024)
    await asyncio.get_running_loop().create_datagram_endpoint(
        Echo, local_addr=("0.0.0.0", 5353), family=socket.AF_INET)
    print("server ready", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())

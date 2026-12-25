"""Twenty ordinary users. Runs inside the users namespace.

    python3 -m sentry.users --seconds 60 --seed 1 --log users.jsonl

Each web request is logged with its duration, so that an experiment can tell how the attack and
the defence change what users notice.
"""
import argparse
import asyncio
import json
import random
import time

SERVER = "10.3.0.1"


async def connect(ip, port):
    return await asyncio.wait_for(asyncio.open_connection(SERVER, port, local_addr=(ip, 0)), 5)


async def web_get(ip, paths, rnd, log):
    """Fetches the paths one after another over a single connection."""
    t0 = time.time()
    try:
        r, w = await connect(ip, 80)
        for path in paths:
            query = "?" + "q" * rnd.randint(0, 200) if path == "/search" else ""
            agent = "x" * rnd.randint(40, 500)          # browsers and cookies differ in length
            w.write(f"GET {path}{query} HTTP/1.1\r\nHost: shop\r\nUser-Agent: {agent}\r\n\r\n".encode())
            head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            size = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
            await asyncio.wait_for(r.readexactly(size), 5)
            log(t0, True)
            await asyncio.sleep(rnd.expovariate(1 / 0.15))
            t0 = time.time()
        w.close()
    except (OSError, TimeoutError, asyncio.IncompleteReadError):
        log(t0, False)


async def browser(ip, rnd, log, pause):
    """Opens a page, then its pictures over several connections at once, then reads for a while."""
    while True:
        await web_get(ip, [rnd.choice(["/", "/page", "/search"])], rnd, log)
        extra = [web_get(ip, rnd.choices(["/page", "/image", "/search", "/"], k=rnd.randint(1, 4)), rnd, log)
                 for _ in range(rnd.randint(0, 4))]
        await asyncio.gather(*extra)
        if rnd.random() < 0.03:
            await web_get(ip, ["/video"], rnd, log)
        await asyncio.sleep(rnd.expovariate(1 / pause))


async def monitor(ip, rnd, log):
    """A health check: one short request several times a second, on a new connection each time."""
    while True:
        await web_get(ip, ["/"], rnd, log)
        await asyncio.sleep(0.3)


async def api(ip, rnd, log):
    while True:
        try:
            r, w = await connect(ip, 8080)
            for _ in range(rnd.randint(1, 40)):
                n, size = rnd.randint(50, 5000), rnd.randint(20, 1500)
                w.write(n.to_bytes(4, "big") + size.to_bytes(4, "big") + b"q" * size)
                await asyncio.wait_for(r.readexactly(n), 5)
                await asyncio.sleep(rnd.expovariate(1 / 0.1))
            w.close()
        except (OSError, TimeoutError, asyncio.IncompleteReadError):
            pass
        await asyncio.sleep(rnd.expovariate(1 / 2))


async def terminal(ip, rnd, log):
    """Logs in, sometimes after a typing mistake, and types some commands."""
    while True:
        await asyncio.sleep(rnd.expovariate(1 / 6))
        try:
            r, w = await connect(ip, 2222)
            await r.readline()
            for attempt in range(3):
                await asyncio.sleep(rnd.uniform(0.3, 1.5))
                word = "correct-horse" if rnd.random() < 0.75 else "corect-horse"
                w.write(f"alice {word}\r\n".encode())
                if b"welcome" in await asyncio.wait_for(r.readline(), 5):
                    for _ in range(rnd.randint(2, 15)):
                        await asyncio.sleep(rnd.uniform(0.1, 0.8))
                        w.write(b"ls " + b"a" * rnd.randint(1, 60) + b"\r\n")
                    break
            w.close()
        except (OSError, TimeoutError):
            pass


async def lookups(ip, rnd, log):
    class Quiet(asyncio.DatagramProtocol):
        pass
    loop = asyncio.get_running_loop()
    while True:
        t, _ = await loop.create_datagram_endpoint(Quiet, local_addr=(ip, 0), remote_addr=(SERVER, 5353))
        for _ in range(rnd.choice([1, 1, 1, 2])):
            t.sendto(b"q" * rnd.randint(25, 90))
        await asyncio.sleep(0.3)
        t.close()
        await asyncio.sleep(rnd.expovariate(1 / 1.0))


async def run(seconds, seed, path):
    out = open(path, "w", buffering=1)

    def log(t0, ok):
        out.write(json.dumps({"t": t0, "ok": ok, "ms": round(1000 * (time.time() - t0), 1)}) + "\n")

    jobs = []
    for i in range(1, 21):
        ip, rnd = f"10.1.0.{i}", random.Random(seed * 1000 + i)
        jobs.append(browser(ip, rnd, log, pause=3))
        if i % 2:
            jobs.append(api(ip, rnd, log))
        if i % 3 == 0:
            jobs.append(terminal(ip, rnd, log))
        if i % 2 or i % 5 == 0:
            jobs.append(lookups(ip, rnd, log))
    # Addresses 2, 4, 8, 14 and 16 only visit the web server. An earlier version had no such users, and
    # the model learned that an address which contacts a single port is an attacker.
    # Address 20 is an office where many people share one address.
    jobs += [browser("10.1.0.20", random.Random(seed * 1000 + 50 + i), log, pause=1.5) for i in range(12)]
    jobs.append(monitor("10.1.0.19", random.Random(seed), log))
    tasks = [asyncio.create_task(j) for j in jobs]
    await asyncio.sleep(seconds)
    for t in tasks:
        t.cancel()
    out.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--seconds", type=float, default=60)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--log", default="/tmp/users.jsonl")
    a = p.parse_args()
    asyncio.run(run(a.seconds, a.seed, a.log))

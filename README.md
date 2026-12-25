# flowsentry

flowsentry detects and blocks network attacks inside the Linux kernel. A small random forest runs in an eBPF program at the XDP hook, where every packet arrives before the rest of the network code sees it. Flows that the forest is unsure about are judged by a larger model in user space, whose answer goes back into the kernel. The project measures the detector on public recordings, live on a test network with simulated users, and against an attacker who adapts.

![Requests of users answered per second. They fall to zero after the attack starts and return three seconds after flowsentry starts.](results/demo.png)

## How it works

```
             packets                                             packets
users ----+                                                  +----> server
          +--->  router: XDP program, once per packet   -----+
attacker -+        flow and address counters (eBPF maps)
                   forest of 16 trees at packets 1, 2, 4, 8, 16, ...
                      |  unsure flows              ^  blocked flows and addresses, new models
                      v  (ring buffer)             |  (eBPF maps)
                 controller: gradient-boosted trees, address rule, drift check
```

1. `kernel/flow.h` keeps the counters of each flow and each address and turns them into 21 whole-number features. The same file is compiled into the kernel program and into the tool that prepares training data, and a test checks that both give identical features and scores.
2. `kernel/sentry.bpf.c` walks the forest each time the packet count of a flow is a power of two. A high score blocks the flow. A score in the middle is a question to the larger model. A low score is never final.
3. When an open TCP connection is blocked, the packet that would be dropped is rewritten into a TCP reset for the server. Without this, the server kept the blocked connections open and ran out of places for users.
4. `sentry/controller.py` answers the questions, blocks an address for 30 seconds after 20 blocked flows within 10 seconds, compares live traffic with the training traffic, and loads new models. A new forest is written into an unused half of the node array, and one write to the settings map switches to it.

## Results

All numbers are from a 4-core cloud machine with Linux 6.18. The commands are in `run_all.sh`.

### Training on public recordings

The public data is CSE-CIC-IDS2018 (12 machine recordings from 6 days). The test network has 20 simulated users, one of which is a shared office address, and five attacks. The table shows the share of flows blocked on the test network when a score of 800 out of 1000 blocks a flow. Each forest was trained three times, and the range covers the three results (`python3 -m sentry.shortcuts`).

| Trained on | Benign | HTTP flood | Port scan | UDP flood |
|---|---|---|---|---|
| Public recordings, without the feature that counts ports | 78.3% to 79.9% | 99.6% to 99.8% | 95.9% to 96.1% | 0% |
| Public recordings, with that feature | 9.6% to 10.1% | 99.5% to 99.7% | 0% | 0% |
| Public recordings and the test network | 0.9% to 1.4% | 98.2% to 98.4% | 99.6% to 99.8% | 96.5% to 98.9% |

On public test data, the model trained on public recordings blocks 0.08% of the benign flows and at least 98.97% of each attack. In the sampled public flows, every attack on a server comes from an address that contacted a single port, while 76% of the benign flows come from addresses that contacted several. With the port counter, the model therefore takes port scanners for harmless users.

The final model, with limits chosen for 1 false alarm in 1,000 flows, blocks 0.46% of the benign flows in a separate recording of the test network, 90.3% of the UDP flood's flows and at least 99.5% of the flows of the other four attacks.

### Live attacks

Each attack ran for 10 seconds among the users (`python3 -m sentry.live defend`).

| Attack | Successful attacker requests per second, off and on | Failed user requests, off and on | Users' 99th percentile response time, off and on |
|---|---|---|---|
| HTTP flood | 413 and 0.2 | 0.0% and 0.1% | 32 ms and 33 ms |
| Password guessing | 176 and 0 | 0.0% and 0.0% | 32 ms and 32 ms |
| Slowloris | 55.7 and 2.6 | 25.2% and 0.4% | 4,714 ms and 33 ms |
| Port scan | 297 and 0.2 | 0.0% and 0.3% | 32 ms and 33 ms |
| UDP flood | 612 and 2.4 | 0.0% and 0.5% | 32 ms and 33 ms |

23 of 3,874 user flows were blocked (0.59%), and no user address was blocked.

### An attacker who adapts

The attacker searches for the HTTP flood settings with the most successful requests in 12 tries of 5 seconds each (rate, addresses, requests per connection, padding, jitter, pauses).

| Search against | Best result, successful requests per second |
|---|---|
| First design (larger model asked once per flow, no address rule) | 4,281 |
| Complete system | 2,859 |
| Complete system, retrained on six settings from the first two searches | 282 |

Single results vary a lot, so the best setting against the complete system (300 connections per second, 20 addresses, 20 requests on each connection) was run three more times for 20 seconds against each version.

| Version | Average successful requests per second, in each run |
|---|---|
| No detector | 4,525 |
| First design | 222, 967, 1,063 |
| First design, and the larger model is asked again | 252, 949, 2,431 |
| Complete system, which also blocks addresses | 903, 319, 1,113 |
| First design, retrained | 1,119, 795, 881 |
| Asking again, retrained | 938, 650, 712 |
| Complete system, retrained | 40.5, 294, 313 |

Only the combination of retraining and the address rule helps clearly. In its worst run the attack still succeeds for about 8 seconds until all 20 addresses are blocked.

### Cost

| Kind of packet | Time in the kernel program |
|---|---|
| Packet of a known flow | 84 ns |
| First packet of a flow, without the forest | 671 ns |
| First packet of a flow, with 16 trees | 1,116 ns |

A single TCP transfer over the virtual network reached 8.15 Gbit/s without an XDP program, 6.15 with an empty one and 6.29 with flowsentry. These are single runs of 4 seconds.

## Limitations

1. The network is virtual, the users are simulated, and training and test recordings of it come from the same programs.
2. When one kind of public attack is left out of training, between 20.8% (web attacks) and 100% of its flows are blocked.
3. Floods with forged sender addresses are not handled, because every packet then seems to come from a new address. Forged packets could also get the address of a user blocked.
4. An attacker with 20 addresses gets several seconds of successful requests before all addresses are blocked. The behaviour after a block ends (30 seconds) was not measured.
5. Users who only visit the web server are blocked more often than others (16 of their 380 flows in the test recording, compared with 4 of 3,938 flows of all other users).
6. Only IPv4 over Ethernet, TCP and UDP are parsed. Other packets pass.

## Running it

It needs Linux with root. On Ubuntu, `sudo bash setup.sh` installs the tools, compiles the program and runs the tests.

```
sudo -s
source .venv/bin/activate
./testbed.sh up
python3 -m sentry.demo              # users, then an attack, then flowsentry
python3 -m pytest -q tests
python3 -m sentry.check             # compares each part with a second version of it
```

`python3 -m sentry.dataset --out data/cic2018` downloads the public recordings (6 GB), and `./run_all.sh` repeats all measurements. The features extracted from them are already in `data/cic.npz`.

## Related work

Running a decision tree on flows in eBPF was shown by Bachl, Fabini and Zseby in [A flow-based IDS using Machine Learning in eBPF](https://arxiv.org/abs/2102.09980). [iGuard](https://praveenabt.github.io/publications/iGuard-CR.pdf) and [AdaFlow](https://praveenabt.github.io/publications/AdaFlow.pdf) run tree models in programmable switches. The evaluation follows points from [Dos and Don'ts of Machine Learning in Computer Security](https://arxiv.org/abs/2010.09470).

The dataset is [CSE-CIC-IDS2018](https://registry.opendata.aws/cse-cic-ids2018), described by Sharafaldin, Habibi Lashkari and Ghorbani in "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization" (ICISSP 2018).

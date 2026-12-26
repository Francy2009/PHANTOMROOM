Encryption hides what you write. It usually doesn't hide that you wrote it.

If I send you a message right now, whoever watches my connection sees a small burst of traffic leave at 21:14, and another one come back at 21:15. They can't read either of them. They still know that we are talking, who answers quickly, when the conversation dies, and that at 21:20 something bigger went through, probably a photo.

In [Ratchet-USB](https://github.com/Francy2009/Ratchet-USB) I had to leave this problem open: the channel always sees that a block was sent, when, and roughly how big it was. `phantom` starts from there. It is a chat for two people, in the terminal, written in Rust and only over Tor. While a conversation is open, each side sends cells of 4096 bytes at a fixed rhythm. If you write something, it goes inside a cell. If you write nothing, the cell carries noise.

There are no accounts and no servers of mine, and the app writes nothing to disk.

> **Before anything else.** phantom is a scientific project, provided as is, without any warranty. No professional has audited it. The automatic tests run on a private Tor network. On the public one I have only tried version 4.0.0 by hand: connecting, chatting and sending a picture worked. If being read would put you in danger, don't rely on it. And I'm against any illegal use of it.

## Ten words and nothing else

One person goes online and gets a code: a number and ten words. Nine words are random, the tenth is a check for typing mistakes. The number and the nine words make about 129 bits.

There is no address to exchange, because the address is already in the code. Both programs run it through Argon2id (64 MiB of memory, 3 passes) and derive separate keys with BLAKE3:

![Diagram: the same code goes through Argon2id and BLAKE3 on both computers and gives the onion address, the Tor access key and the handshake secret](https://cdn.hashnode.com/uploads/covers/6b27ae79244d8aa968ae4a54/548d0cdd-f7a3-4874-a6bc-6135fa594d20.png)

- the identity of a Tor **onion service**, so its address too;
- the key without which Tor doesn't let anybody find that service;
- the secret that authenticates the handshake.

The host opens the onion service on their own computer. The other person types the code, gets the same address and connects. Once they have proved to know the code, the service is stopped and its keys are deleted. The code expires after 15 minutes anyway.

The app shows the code in two parts, to send through two different channels. Someone who gets only one part still has to guess at least 52 bits, with an Argon2id at each attempt.

## Six animals against the man in the middle

Then come the real keys. The two programs do a fresh exchange with **X25519 and ML-KEM-768 together**, and both results go into the root key. To read the conversation you have to break both, so recording the traffic today and waiting for a quantum computer is not enough.

But what if somebody has the whole code? They could sit in the middle and do one handshake with each side. For this there is a check that only humans can do:

![The verification page of phantom on both sides of a test conversation: both show the same six animals and the same six digits](https://cdn.hashnode.com/uploads/covers/6b27ae79244d8aa968ae4a54/0bfcfdd9-61a0-4600-9530-497fca8d7fa9.png)

This is a test inside one computer, and the app is in Italian: these are a frog, a turtle, a panda, a dinosaur, a unicorn and a whale. Animals and digits come from the root key and from two random numbers, one for each side. With somebody in the middle the two root keys differ, and so do the animals. You read them to each other on the phone, or in person.

Animals and digits together are only about 42 bits, and that is a problem. A man in the middle could try many keys offline until the two screens match. So one of the two programs first sends a **commitment**, a hash of its random number, and reveals the number only after receiving the one from the other side. By then the attacker has already chosen their keys, and there is nothing left to search. Each attempt has a chance of about 1 in 2^42.

If you press "yes" without comparing, this check is worth nothing. The program can't fix that part.

## A metronome that sends noise

Now the conversation is open, and the problem from the beginning is back.

![Diagram: irregular messages and files become a steady line of 4096-byte cells, some with data and some with noise, and the layout of one cell](https://cdn.hashnode.com/uploads/covers/6b27ae79244d8aa968ae4a54/d5a44b8f-0157-41a0-8309-8efccefdb76d.png)

Every cell is 4096 bytes: nonce, encrypted header, up to 4049 bytes of data, padding, tag. At the default speed 32 of them leave every second. At each tick the sender takes the most urgent cell in the queue, and if the queue is empty it makes a noise one (shortened from `isochronous.rs`):

```rust
let cell = cells.pop().map_or_else(
    || RatchetCell::new(CELL_CHAFF, 0, Vec::new()),
    |prioritized| Ok(prioritized.cell),
)?;
let wires = ratchet.lock().await.encrypt(&cell)?;
```

Noise goes through the same encryption as everything else, and the other side finds out only after opening the cell. From outside, a message, a piece of a file and nothing at all look the same.

One detail is easy to get wrong. If the network stops for a moment, a `tokio` interval by default recovers the ticks it missed by firing them all at once. That is a burst, exactly what the metronome is there to avoid. One line changes it:

```rust
interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
```

This has a price. The default speed is 128 KiB per second in each direction, about 470 MB per hour, even if you only say hello. There is a slow mode at 16 KiB/s and a fast one at 512. Files follow the rhythm too: 8 MiB take a little more than a minute.

## A new key for every cell

Each cell is encrypted with XChaCha20-Poly1305 under its own key. Then the chain moves forward and the used key is wiped, so stealing the current keys doesn't open the cells that came before.

Every 256 cells, or every 60 seconds, the two programs also mix in fresh X25519 and ML-KEM-768 keys. In my [last post](https://fdellorto.hashnode.dev/spqr-healing-hand-carried-messages) the post-quantum side of Ratchet-USB needed 132 messages on average to heal, when the two people take turns. Here the noise helps: the keys change even if nobody is typing.

## What if there's a bug?

There probably is one, so the program tries to leave little to whoever finds it.

Before it holds any secret, `phantom` closes itself in a cage made with **Landlock** and **seccomp**. From then on the kernel refuses to let it write to the disk, start other programs, read the hidden folders in your home (where SSH keys usually are) or accept incoming connections. If the cage can't be closed, the program doesn't start.

Files get a second box. Pictures, PDF and DOCX are opened by a small **WebAssembly** module that has no files, no network and no clock, only limited memory and time. A picture is rebuilt from its pixels, without metadata. Of a PDF or a DOCX only the text leaves.

At the end, or when you press `F12`, the program overwrites its memory with zeros (it can't if the system kills it with `kill -9`). Plugging in or removing any USB device during a conversation does the same (tested only with a simulated USB bus so far).

## What it does not do

- **It doesn't hide that you use Tor**, unless you use bridges. Nor that a conversation is open, or that you change speed. It hides when you write and how much.
- **It doesn't stop someone who watches both ends of Tor** and compares the times.
- **It can't save a compromised computer**, or stop the other person from taking a photo of the screen.
- **It can't clean the swap.** If memory runs short, the system may copy some keys to the disk. The app warns you when this can happen.
- **You can't look at the pictures you receive.** The app can't show them in a terminal or save them, so for now you only see name and size.
- **The protocol is mine.** The primitives are known and come from public libraries (except the secret sharing of an optional mode), but nobody else has examined how they are put together. There is a Tamarin model, and it proves nothing yet.
- **Linux only**, 6.2 or newer, x86-64.

## Try it

`phantom --demo` opens a practice room with a simulated person and no network.

The code is on GitHub: [github.com/Francy2009/PHANTOMROOM](https://github.com/Francy2009/PHANTOMROOM)

The licence is AGPL-3.0-or-later. If you find a vulnerability, please report it privately, as explained in `SECURITY.md`.

If you know a better way to hide the rhythm of a conversation without sending 470 MB per hour, write it in the comments. I'd like to read it.

---

*Francesco Dell'Orto*

[github.com/Francy2009](https://github.com/Francy2009)

### USE OF AI

This article was created with the help of AI: Claude drafted the text and drew the figures. Claude also helped with the code, the tests and the reviews of phantom.

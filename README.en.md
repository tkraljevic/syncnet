# syncnet

> **Not usable yet. Under heavy development.**
> This is not a library you can build into your program today. The
> interfaces, the protocol and the repository layout change without
> notice, and there are no releases.

syncnet will be a library for exchanging data between computers without a
central server. Computers pair with a code that two people confirm. They
keep the same ledger of edits, and in a conversation each one gives the
other what it does not have yet. It is meant for applications that keep
their data in SQLite.

## Status

This is preparation, not a finished library. What to know before you take
anything from here:

- nothing is stable and nothing is released;
- no external security review has been done, so do not rely on this code
  for anything that must be secure;
- when the library is finished, it will be meant for small groups of
  computers whose owners trust each other.

## What is here

| Folder | What it holds |
|---|---|
| [docs](docs/PROTOCOL.md) | Draft protocol description: what travels between computers, in what order and in what form. |
| [vektori](vektori/README.en.md) | Test vectors. An implementation that gets the same bytes from the same input speaks the same wire. |
| [rust](rust/README.md) | Implementation in Rust. |
| [go](go/README.en.md) | Implementation in Go, extracted from goCOP. It is alpha, and the names in its public interface are not final. |

The implementations are separate: each one is in its own folder and builds
on its own. The protocol description and the vectors are common to all of
them.

Today the two implementations do not speak the same conversation. Their
foundations are the same (keys, pairing, membership, signal and heartbeat,
hole punching, capability tags, version signature, file transfer bundle
and remote admission). The Rust implementation can read and write the
conversation messages from the protocol description, but it does not run
the conversation itself yet. It also has its own conversation messages
(for example `hello`, `request` and `page`), different from those in the
protocol description. What of this gets unified is not decided yet.

## Origin

The protocol started in the program
[goCOP](https://github.com/tkraljevic/goCOP), where it still runs today.
syncnet extracts it into a library that any application can use. The
description and the vectors here show the wire as it is today in that
program. The Rust implementation started in the program
[List2Cart](https://github.com/tkraljevic/List2Cart).

## License

MIT. The text is in the file [LICENSE](LICENSE).

Parts of this project were developed with the help of AI tools.

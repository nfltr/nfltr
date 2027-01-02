# The manifest: no limit on the files

2026-11-30.

## The problem

Up to protocol version 5 the manifest (every entry's path, size, mode,
mtime and BLAKE3 root) is one control frame, at most 16 MiB: about 95,000
files at 30-character paths. A larger offer failed at both ends with
`protocol error: frame 'M' of N bytes`. The want (the receiver's runs it
holds, per file) is one frame too; a striped receive's want names every
file outside the session's set, so a receive of 1,000,000 files over 4
sessions fails there as well. `nfltr cat cp` uses this engine, so it had
the same limit; its earlier tar stream had none.

## The design: the manifest and the want go in as many frames as they take

Version 6 changes only how the manifest and the want are framed. Every
frame stays at most 16 MiB; nothing after the want changes (start, tree,
data, end, done, answer), and neither do the specs' actions (Resume,
Stripe, Commit, Offer, End model chunks, stages and commits, not frames).

- A manifest that fits one frame is one manifest frame.
- A larger manifest is a **head**: a manifest frame whose `more` is set
  and which has no entries. The receiver answers with a **go** frame
  (`G`, empty); the sender then sends **entries** frames (`N`), each up
  to 16 MiB of whole entries, every one but the last with `more` set. The
  go costs one round trip, only for a manifest larger than a frame.
- The offer's digest (its stage's name, its intent record's key) is the
  SHA-256 of the frames' payloads in order. The intent record keeps the
  frames (`frames`, or `offer` for one frame, which is still read).
- The want is as many want frames as its parts take, each but the last
  `more`; the sender joins their parts.

Prior art: this is chunked framing as in HTTP/1.1 chunked transfer coding
(RFC 9112 section 7.1) and HTTP/2 CONTINUATION frames (RFC 9113 section
6.10): a header too large for one frame continues in further frames, the
last one marked. Nothing new is invented.

No end truncates: a receiver commits only after every file of the
manifest it read whole is verified, and a sender of a head sends every
entry before it reads the want.

## Who sends, and for how many

Two optional fields of the first manifest frame, part of the offer's digest:

- `from`: the sender's name for itself, for a person to read. Nothing proves it.
  The receiver keeps one line of printable characters, 255 bytes at most.
- `once`: the offer is for one receiver. Its want carries `claim`, a secret of
  its own that is the same at each try; the sender keeps the first one's hash
  and refuses every other want before a byte goes. A receiver that reads the
  manifest and closes the session has claimed nothing.

A refusal (an answer in place of the manifest, or of the first file) may carry
`refused`, why in one word: send/spec/README.md has the words.

## Names

The manifest is JSON, so a name is UTF-8 (RFC 8259 section 8.1). A file
system that keeps names as bytes can hold one that is not. Go's encoder
replaces such bytes with U+FFFD, so the file arrived under another name,
two of them perhaps under the same one, and both ends said it worked.

- The sender refuses an offer with such a name before it reads a file:
  the message names the file and says to rename it (`nameSent`).
- The receiver checks the frames as they came: a name that its decoder
  had to replace part of is refused before a stage is opened
  (`namesReceived`). A name that has U+FFFD itself is taken. A sender
  that replaced the bytes itself cannot be told from such a name; every
  sender of protocol version 7 or earlier, which did, is refused by its
  version.

The alternative, the exact bytes in a field of their own, was not taken:
macOS and Windows file systems cannot hold such a name, so the receiver
would refuse it there, after the sender's code was already given out.

## Memory

The engine holds the manifest's entries in memory at both ends, as it
did; what this change removes is the 16 MiB frame limit, not that. A
frame is built and parsed one at a time; the receiver keeps the frames'
bytes for its intent record, as version 5 kept the one frame's. The
bound is per entry, measured (`bench/many`, below): at most about 1 KiB
of peak RSS per file at either end, 1,000,000 files in under 1 GiB a
side and 2,000,000 empty files in 1.5 GiB (send) and 1.0 GiB (receive).
A manifest held on disk rather than in memory would bound it by a
constant; it is not done here (see "Left").

## Limits

Each receive bounds what one offer may ask the receiver to hold
(`Receiving.MaxEntries`, `MaxBytes`, `MaxManifest`; 0 takes the
default):

| limit | default | what it bounds |
|---|---|---|
| entries | 1,048,576 | the entries held in memory (about 1 KiB each, below) |
| bytes | 1 TiB | the files' bytes written to disk |
| manifest | 256 MiB | the manifest's frames held in memory |

An offer over one is refused before a stage is opened, and the answer
names the limit. The entries are counted as they are read: two bytes of a
manifest can be an entry of 72 in memory, so a manifest within its limit
is not yet a bound (`TestOfferOverTheEntryLimitIsNotHeld`). A want is
bounded by the offer it answers: at most as many parts as the offer has
entries and runs as it has chunks, and a part in every frame but the last
(`TestSenderBoundsTheWant`). A manifest over its limit is read to its last frame and
dropped, frame by frame, before the answer, so the sender, which reads
nothing while it sends its entries, gets it (`TestReceiverBoundsTheOffer`,
`TestReceiverRefusesAnOfferOverTheDefaultBytes`).

## Measured

[`bench/many/README.md`](../bench/many/README.md): each end its own
process over a Unix socket, before (cc6462f) and after, 90,000,
1,000,000 and 2,000,000 files: before, 1,000,000 failed on the frame;
after, every run landed.

## Dogfood

`nfltr cat cp` is the first user: nfltr's `TestCatParity` gains a cell
that copies a tree of more entries than one frame holds.

## Left

- The manifest on disk (memory bounded by a constant at both ends).
- Every session is sent every file's start, tree and end, also of files
  in another session's set (stated in receive.go before this change).

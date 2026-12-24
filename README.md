<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Scam-Check: spot the scam signs in a message" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Scam-Check/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Scam-Check

Paste in a suspicious SMS or chat message and see which scam signs are in it: look-alike links, requests for a one-time code, "safe account" transfers, app downloads, fake government senders. Built around names Singapore scammers borrow. Python 3.10+, no other packages.

```
python3 -m scamcheck samples/parcel.txt
```

Add `--json` for `defence-alert/1` lines. Their `host` is the computer that ran the check (change it with `--host`).

It never opens a link and sends nothing anywhere. If you are unsure, call the ScamShield helpline on 1799.

## Test results
It gets all 15 messages in `tests/cases.json` right. Those messages were invented while the rules were being written, so this shows the rules do what was meant, not how well they catch real scams.

## Limits
- It has not been measured on real scam messages.
- The warning filter is a simple rule. A request worded to look like a warning can be missed, and an unusual warning can be flagged.
- A polite message with no link and no request yet, the usual start of a long con, passes.
- English only, and it knows only the brands listed in the code.
- It cannot read calls, and it does not watch your phone. You have to paste the message in.

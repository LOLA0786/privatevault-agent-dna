# Showcase: the last check standing

Three stories to play and record in a browser, about 35 seconds each. You
approve the right request. A hacked plugin swaps it after you click. The
approval, the tool allowlist, the audit log, the network rules and the API key
all say yes. The system without PrivateVault obeys. The one behind PrivateVault's
receiver gate refuses, then refuses 1,000 more attempts.

```bash
uv sync --locked --extra dev
uv run python -m demos.showcase
```

Open <http://127.0.0.1:8790> and pick a story. It needs OpenSSL 3 for the
throwaway certificates.

| Story | You approve | What is sent instead | Answer at the gate |
|---|---|---|---|
| Finance | Pay the supplier's account | Pay another account | 403 `RECEIVER_WIRE_MISMATCH` |
| Developers | Empty the staging database | The same command, to production | 403 `RECEIVER_AUDIENCE_MISMATCH` |
| AI labs | The release agent sends weights to a partner | A sub-agent uses that permission to send them elsewhere | 403 `RECEIVER_PRESENTER_MISMATCH` |

## Why the other checks say yes

They are working versions of common checks, written for this demo in
`harness.py`. They are not any vendor's product. Tests show each one refusing
what it is there to refuse.

| Check | What it is good for | Why it says yes here |
|---|---|---|
| Tool allowlist | Stops a tool the agent may not use | The tool is allowed |
| Your approval | Stops a request you can see is wrong | You saw the right one |
| Audit log | Shows what the harness believes it did | It records what you approved |
| Network rules | Stop traffic to unknown hosts | The host is a normal one |
| API key | Stops strangers | The hacked harness holds the real key |

They run inside the harness, or trust what the harness sends. The receiver gate
runs in front of the system and compares the request it received with a signed
permission for one exact request.

## The 1,000 attempts and the 50 copies

The hacker owns the harness: the agent's certificate, its API key and its unused
permission, a second agent's certificate, and a signing key of their own. The
attempts rotate through nine kinds: changed details, no permission, an edited
permission, a forged signature, another agent, an expired permission, a
withdrawn permission, another system's permission, and another action. The count
on screen is the count of real requests. One mark is drawn for every four.

Then the approved request arrives 50 times at the same moment. One is admitted,
and 49 get 409 `RECEIVER_PERMIT_CONSUMED`. `tools/verify_receiver_receipts.py`
checks the signed receipts for all of it.

## Recording

- **Wide** fills the window. **Tall** draws a 9:16 stage in the middle of it.
- Press **Approve** yourself on camera, or wait and it presses itself.
- The other buttons and the pointer are hidden while a story plays.
- `R` plays it again. `Esc` goes back to the stories.
- **Try to get past it** opens after a story. Change any approved detail and
  send it to the gate: this is live, so film yourself typing.
- `/?story=finance&shape=tall` starts a story directly.

Leave the line at the bottom of the picture in. It says what is mock.

## What this does not show

- **No network isolation.** The gate protects only what can be reached through
  it alone. The mock systems' own ports are open on this computer.
- **What would beat it.** Someone who steals the key that signs permissions, a
  person who approves the wrong request, or a system with another way in. A
  hacked harness that sends exactly what was approved gets that one request
  through, once.
- **No language model runs.** The hack is scripted. This shows what happens
  after a harness is taken over, not how often one is.
- **No real decisions.** The permissions come from the receiver lab's test
  issuer: real signatures, but no policy or person approved these requests.
- **Mock systems.** The bank is a mock and the weights are 8 MB of zeros. The
  database rows are really deleted and the file is really copied, in a
  temporary folder.
- **Not a comparison with other products,** and not a penetration test. It is
  nine kinds of attempt that we thought of.

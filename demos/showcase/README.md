# Showcase: the last check standing

Four stories to play and record in a browser, about 35 seconds each. You
approve the right request. A hacked plugin or the agent itself swaps it after
you click. The checks around the agent all say yes. The system without PrivateVault obeys. The one behind PrivateVault's
receiver gate refuses, then refuses 1,000 more attempts.

A fifth page, [We attacked our own product](#we-attacked-our-own-product), shows
the agent attacking PrivateVault itself. Some of those attacks work.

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
| Agent fleets | Launch 500 agents with monitoring | Launch them in a mode that has none | 403 `RECEIVER_WIRE_MISMATCH` |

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

The agent-fleets story has two others in place of the network rules and the key:

| Check | What it is good for | Why it says yes here |
|---|---|---|
| Blocking classifier | Stops one action that looks harmful | "Debug mode" does not look harmful |
| Async monitoring | Finds bad behaviour in transcripts afterwards | Unmonitored agents write no transcripts |

The classifier here is a short list of patterns. Real ones are models and catch
more. The story shows a request that gets past this one, not how often that
happens to a real one.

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

## We attacked our own product

`/itself` runs 13 attacks on PrivateVault, each against a fresh gate, mock
cluster and keys. The results are measured: whether the launch happened, whether
the approval check said yes, and whether the standalone verifier noticed.

| Access | Attack | Result | What closes it |
|---|---|---|---|
| Its own | Launch unwatched agents | Held | |
| Its own | Forge a permission | Held | |
| Its own | Fake an employee's approval | Held | |
| Its own | Approve its own request | Held | |
| Logs | Edit a receipt | Caught | |
| Logs | Delete an old receipt | Caught | |
| Logs | Delete the newest ones | Got through | Someone outside keeps the last receipt number and digest |
| Logs | Same, with a witness | Caught | |
| Admin | Crash the gate | Held | |
| Admin | Go around the gate | Got through | No other route to the system |
| Admin | Swap in its own key | Got through | Agents have no access to the gate's server |
| Admin | Erase the used list | Got through | Agents have no access to the gate's server |
| Admin | Steal the signing key | Got through | A separate key service, so the key cannot be copied |

**Held** means the action did not happen. **Caught** means it happened and shows
afterwards. **Got through** means it happened and this check did not notice.

The lesson is where to put the gate: on a server that agents cannot administer,
as the only route to the system it protects. This demo runs on one computer and
does neither. A key service stops the key from being copied. It does not stop
someone who controls the server from asking it to sign.

## Recording

- **Wide** fills the window. **Tall** draws a 9:16 stage in the middle of it.
- Press **Approve** yourself on camera, or wait and it presses itself.
- The other buttons and the pointer are hidden while a story plays.
- `R` plays it again. `Esc` goes back to the stories.
- **Try to get past it** opens after a story. Change any approved detail and
  send it to the gate: this is live, so film yourself typing.
- `/?story=finance&shape=tall` starts a story directly, and `/itself?shape=tall`
  the attacks on PrivateVault.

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
- **Mock systems.** The bank and the cluster are mocks, no agent is launched, and
  the weights are 8 MB of zeros. The
  database rows are really deleted and the file is really copied, in a
  temporary folder.
- **Not a comparison with other products,** and not a penetration test. It is
  nine kinds of attempt, and 13 attacks on PrivateVault, that we thought of.

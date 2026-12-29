# PrivateVault

An AI agent asks before it acts. PrivateVault answers yes, no, or "ask a person",
by fixed rules and without a model, and signs a record of every answer.

```bash
uv tool install privatevault    # the commands for yourself; brings a Python if needed
pip install privatevault        # or in a virtual environment, Python 3.12 or later
```

macOS or Linux.

The commands are `privatevault` and, shorter, `pv`. If your machine has Pipe Viewer,
which is called `pv` too, write `privatevault`: it is the same command. The Python
module is `agent_dna`. The PyPI project `agent-dna` is not ours.

## Claude Code and MCP servers

```bash
pv up            # a server on this machine only; it prints the two plugin commands
pv claude        # Claude Code, with its shell commands in the OS sandbox
pv verify        # check the signed log the way an auditor would
```

An MCP server behind PrivateVault, with its credentials out of the agent's reach:

```bash
pv secret set stripe STRIPE_SECRET_KEY
claude mcp add stripe -- uvx privatevault wrap --name stripe --pin -- npx -y @stripe/mcp
```

## A server for your company

```bash
pv init --org acme.example --grant treasury-agent=payments.pay_invoice
pv serve
```

`pv init` writes the keys, one API key and one TLS certificate per agent, and the
strict settings (`PV_SECURE_PROFILE=1`). `pv serve` listens on this machine; for
others it wants TLS. Several servers on PostgreSQL, or Kubernetes, are in the
[deployment guide](https://github.com/LOLA0786/privatevault-agent-dna/blob/master/docs/architecture/DEPLOYMENT.md).

Extras: `privatevault[postgres]` for PostgreSQL, `privatevault[kms-aws]` for signing
keys in AWS KMS, `privatevault[memory]` for agents' memory as MCP tools.

## Limits

PrivateVault controls what is routed through it. An agent with another way to act
goes around it. It has had no penetration test, holds no SOC 2 report, and should not
move production money unattended.
[Everything we do not claim](https://github.com/LOLA0786/privatevault-agent-dna/blob/master/docs/WHAT-WE-DO-NOT-CLAIM.md).

[Source](https://github.com/LOLA0786/privatevault-agent-dna) ·
[How a decision is made](https://github.com/LOLA0786/privatevault-agent-dna/blob/master/docs/architecture/DECISION-PATH.md) ·
[Report a vulnerability](https://github.com/LOLA0786/privatevault-agent-dna/blob/master/SECURITY.md)
· [Licence](https://github.com/LOLA0786/privatevault-agent-dna/blob/master/LICENSING.md):
up to 0.7.0 Apache-2.0, from 0.8.0 free to read and test, and paid in production

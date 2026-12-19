"""A2A through PrivateVault (ADR 0065).

``create_gateway`` serves the gateway agents speak A2A to instead of to
each other; ``A2AReceiver`` sits in front of each agent's A2A server and
refuses anything that did not come through it. ``python -m agent_dna.a2a``
runs the gateway and makes receiver keys.
"""

from .gateway import GatewayConfig, GatewayConfigError, create_gateway, load_config
from .receiver import A2AReceiver

__all__ = [
    "A2AReceiver",
    "GatewayConfig",
    "GatewayConfigError",
    "create_gateway",
    "load_config",
]

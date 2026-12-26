"""The old name of ``agent_dna.api.enterprise``, for a checkout and the image.

The Python package does not have it: a folder called ``api`` in site-packages
gets in the way of everybody's own.
"""

import sys

from agent_dna.api import enterprise

sys.modules[__name__] = enterprise

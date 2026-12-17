"""sinkhole - a small, dependency-free DNS sinkhole for home networks."""

import logging

__version__ = "0.5.0"

# Library code logs; the CLI decides where it goes.
logging.getLogger(__name__).addHandler(logging.NullHandler())

"""Allow ``python -m sinkhole``."""

import sys

from .cli import main

sys.exit(main())

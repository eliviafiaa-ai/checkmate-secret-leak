"""Demo configuration for the Checkmate best-save pull request.

The credential is loaded from the environment. An earlier revision of
this file hard-coded an invented API key on purpose so the Secret Leak
Check could catch it and fail this pull request; this revision is the
fix that lets the check pass.
"""

import os

DEMO_API_KEY = os.environ.get("DEMO_API_KEY", "")

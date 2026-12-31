"""Desktop platform boundaries; no network or private-state access."""
import sys

def allows_runtime(platform=None, smoke=False):
    """Non-Linux desktop builds are explicitly synthetic UI tests only."""
    current = sys.platform if platform is None else platform
    return current.startswith("linux") or bool(smoke)

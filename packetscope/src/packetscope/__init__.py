"""PacketScope: PCAP analyzer with explainable, rule-based detections."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("packetscope")
except PackageNotFoundError:  # running from a source tree without an install
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]

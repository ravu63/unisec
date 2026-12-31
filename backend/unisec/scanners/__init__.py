"""Each scanner is a context manager: (target, ports) -> {check name: function returning findings}.

Adding a detection means adding one entry to that dict.
"""
from . import cloud, code, network, web

SCANNERS = {"web": web.checks, "network": network.checks, "code": code.checks, "cloud": cloud.checks}

"""Outbound HTTP that does not inherit process/OS proxy settings.

``requests`` defaults to trust_env=True, so Session.merge_environment_settings
calls urllib.request.getproxies() and will tunnel through HTTP_PROXY / HTTPS_PROXY
/ ALL_PROXY even when the application never set proxies=. That process env is
injected by some host runtimes (not by Phishscan .env). A local CONNECT proxy
that returns 403 Forbidden produces:

    ProxyError: Unable to connect to proxy
    Tunnel connection failed: 403 Forbidden
"""

from __future__ import annotations

import requests
from requests.exceptions import RequestException, Timeout

http = requests.Session()
http.trust_env = False

__all__ = ["http", "RequestException", "Timeout"]

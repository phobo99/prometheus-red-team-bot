"""Outbound-only tunnel: reach an HTTP target inside a private network without opening an inbound port.

``promptheus tunnel agent`` runs inside the network and dials out to ``promptheus tunnel serve`` on the
scanner host over a WebSocket (TLS expected). Scans then use ``tunnel://NAME/path`` as the target URL.
The agent only ever forwards to its one configured target (scheme, host and port fixed at start).
"""

"""The smaller ClientHello for the single retry of a reset connection.

OpenSSL 3.5 and later offer a post-quantum key share by default, which makes the
ClientHello about 1.5 kB, too large for one packet. Some paths reset such connections.
The retry offers one classic group only; the first attempt is never changed.

One group, because that is what the public APIs allow: `set_tmp_ecdh` (pyOpenSSL) and
`set_ecdh_curve` (`ssl`, Python 3.12). P-256 is the group TLS 1.3 requires servers to have.
"""

# OpenSSL's name for P-256.
CLASSIC_GROUP = "prime256v1"

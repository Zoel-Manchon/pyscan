"""The sensor link's I/O: the console's CA, the sensor's spool and identity, and the TLS connection.

`pki` needs the `cryptography` package, which the `sensor` and `server`
extras install; nothing imports it until a sensor link is used.
"""

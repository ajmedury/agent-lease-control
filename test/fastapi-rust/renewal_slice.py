from cryptography.hazmat.primitives import hashes, serialization


def configure(directory, lifecycle, gateway, *, runtime_directory=None):
    key = serialization.load_pem_private_key((directory / "signing.key").read_bytes(), password=None)
    path = directory / "renewal.der"
    path.write_bytes(key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    path.chmod(0o600)
    lifecycle["renewal"] = {"issuer": gateway["issuer"], "kid": gateway["kid"], "key_file": str((runtime_directory or directory) / path.name),
                            "ttl_seconds": 152, "renew_before_seconds": 150}

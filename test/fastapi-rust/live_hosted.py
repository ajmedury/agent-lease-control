from base64 import urlsafe_b64encode


def public_jwk(key, kid):
    def encode(number):
        return urlsafe_b64encode(number.to_bytes((number.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()

    values = key.public_key().public_numbers()
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": encode(values.n), "e": encode(values.e)}

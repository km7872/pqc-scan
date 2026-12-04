import jwt


def issue(user, private_key):
    return jwt.encode({"sub": user}, private_key, algorithm="RS256")


def other(user, private_key):
    return jwt.encode({"sub": user}, private_key, algorithm="ES256")

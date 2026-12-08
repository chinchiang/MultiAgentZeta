"""JWTs for the secret-scanner tests: a token with given payload bytes, and payloads nested to a given depth.

Shared by test_rust_components (the scanners against each other), test_secrets (a run) and test_transport (the
environment of a child process), so each builds the same tokens.
"""
import base64
import json

HEADER = json.dumps({"alg": "HS256", "typ": "JWT"}).encode()


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


def with_payload(payload):
    """A JWT with these bytes as its payload. Its header encodes to `eyJ…`, as the JWT rule needs to see the token
    at all: with `{}` (`e30`) the rule never reaches the payload."""
    return f'{_b64(HEADER)}.{_b64(payload)}.{"s" * 43}'


def for_role(role):
    """A JWT whose payload is a Supabase token of this role."""
    return with_payload(json.dumps({"iss": "supabase", "role": role}).encode())


def nested(depth, open_=b'[', close=b']', core=b''):
    """A service-role payload with depth containers nested in it, under the payload object (itself one level)."""
    return b'{"role":"service_role","x":' + open_ * depth + (core or (b'1' if open_ != b'[' else b'')) + close * depth + b'}'

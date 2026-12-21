"""Fetch only published Crovia epoch anchors over direct TLS."""
import http.client
import re

MAX_BYTES = 1024 * 1024
_PREFIX = "https://croviatrust.com/registry/data/tacet/ots/"


def fetch_anchor(ref: object, user_agent: str) -> bytes:
    if not isinstance(ref, str) or not ref.startswith(_PREFIX):
        raise ValueError("unsupported anchor")
    name = ref[len(_PREFIX):]
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,18})\.ots", name):
        raise ValueError("invalid epoch")
    conn = http.client.HTTPSConnection("croviatrust.com", timeout=10)
    try:
        conn.request("GET", "/registry/data/tacet/ots/" + name,
                     headers={"User-Agent": user_agent})
        with conn.getresponse() as response:
            if response.status != 200:
                raise OSError("anchor unavailable")
            data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise ValueError("oversized anchor")
            return data
    except http.client.HTTPException as exc:
        raise OSError("anchor unavailable") from exc
    finally:
        conn.close()

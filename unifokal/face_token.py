"""The FACE TOKEN read.

The ``face_token`` module returns a stable identifier of the face inside YOUR organization (``fct_`` + 26
characters). Equal tokens are the same person; a new person gets a new token; the same face in another client gets
another token. The token only comes with the verification APPROVED: in review, denied or pending it is ``None``, and a
``None`` is never stored nor compared.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Optional

#: ``fct_`` and 26 base32 characters (ULID alphabet; the sandbox fixed token included).
FACE_TOKEN_PATTERN = re.compile(r"^fct_[0-9A-Z]{26}$")


def face_token_of(check_details: Optional[Iterable[Mapping[str, Any]]]) -> Optional[str]:
    """The face token of a verification, read from its ``check_details``, or None when the module is not in the
    flow, the verification is not approved, or the value is not a well-formed token."""
    for check in check_details or ():
        if check.get("module") != "face_token":
            continue
        data = check.get("data")
        token = data.get("face_token") if isinstance(data, Mapping) else None
        return token if isinstance(token, str) and FACE_TOKEN_PATTERN.match(token) else None
    return None

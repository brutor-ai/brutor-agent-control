# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The one exception the SDK raises."""

from __future__ import annotations


class WorkloadTokenError(Exception):
    """No valid token could be had.

    ``brutor_code`` is the gateway's code when the token exchange refused the
    request (for example ``subject_token_invalid``), ``error`` its OAuth error
    and ``status`` the HTTP status. The message never contains a token, a
    signed request or a credential.
    """

    def __init__(
        self,
        message: str,
        *,
        brutor_code: str | None = None,
        error: str | None = None,
        status: int | None = None,
    ) -> None:
        super().__init__(message)
        self.brutor_code = brutor_code
        self.error = error
        self.status = status

    def __repr__(self) -> str:
        return f"WorkloadTokenError({str(self)!r}, brutor_code={self.brutor_code!r}, status={self.status!r})"

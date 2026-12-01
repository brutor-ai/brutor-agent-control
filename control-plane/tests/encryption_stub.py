# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The row-bound surface of the encryption service, for a stand-in in a test
whose subject is not the row binding.

`EncryptionService` seals every stored secret for its row and place
(`seal_row`, `open_row`, `reseal_row`). A test of something else (an
export backend, a revocation, a digest) uses a stand-in with an `encrypt`
and a `decrypt` of its own; this mixin gives it the service's surface on
top of them, the row left out of the output. The binding itself is tested
on the service (`test_row_binding.py`, `test_keyring_vectors.py`) and with
a row-aware stand-in where a writer's places are the subject
(`test_guardrail_bedrock_entry.py`).
"""

from __future__ import annotations


class RowBoundSurface:
    def seal_row(self, row, value):
        return self.encrypt(value)

    def open_row(self, row, value):
        return self.decrypt(value)

    def reseal_row(self, source, destination, value):
        return self.encrypt(self.decrypt(value))

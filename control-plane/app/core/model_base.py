# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The base of every pydantic model of both editions.

JSON has no NaN and no infinity (RFC 8259, section 6), and the gateway reads
what the control plane stores as JSON. `NonFiniteNumberGuard`
(`app/core/validation_errors.py`) refuses the bare tokens (`NaN`,
`Infinity`, `1e999`) before a route runs; but a float field in lax mode also
reads the TEXT `"nan"`, `"inf"`, `"Infinity"`, `"-inf"`, `"+inf"` (in any
case) and `"1e999"` as a non-finite float, and a model validated in code
reads a non-finite Python float as it is. So every model is a `BrutorModel`:
`allow_inf_nan=False` refuses them in every float (and Decimal) field, of the
model and of every model under it, wherever the value comes from, as the
framework's `finite_number` error (answered as every 422 is: where, what,
never the value).

A model's own `model_config` adds to this one (pydantic merges a subclass's
configuration with its parents'), so a model never repeats it. A float query,
path, header or form parameter is not a model's field: it says
`allow_inf_nan=False` in its `Query(...)` (`Path`, `Header`, `Form`). An
annotation such as `pydantic.FiniteFloat` with a `Query(...)` default is not
enough: the framework rebuilds the parameter from its `Query` and the
annotation's constraint is lost.

`tests/test_non_finite_request_models.py` holds it for every route of both
editions and every model they load.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class BrutorModel(BaseModel):
    """A pydantic model that reads only finite numbers."""

    model_config = ConfigDict(allow_inf_nan=False)

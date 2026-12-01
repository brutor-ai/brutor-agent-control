// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! sqlx values for Postgres: [`UtcDateTime`] is a `timestamptz`,
//! [`CivilDateTime`] a `timestamp`, each encoded and decoded by jiff-sqlx
//! (binary: microseconds since the Postgres epoch, the fraction below a
//! microsecond truncated; text: ISO 8601).

use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef, Postgres};
use sqlx::{Decode, Encode, Type};

use crate::{CivilDateTime, UtcDateTime};

macro_rules! via_jiff_sqlx {
    ($ours:ty, $theirs:ty) => {
        impl Type<Postgres> for $ours {
            fn type_info() -> PgTypeInfo {
                <$theirs as Type<Postgres>>::type_info()
            }

            fn compatible(ty: &PgTypeInfo) -> bool {
                <$theirs as Type<Postgres>>::compatible(ty)
            }
        }

        impl PgHasArrayType for $ours {
            fn array_type_info() -> PgTypeInfo {
                <$theirs as PgHasArrayType>::array_type_info()
            }
        }

        impl Encode<'_, Postgres> for $ours {
            fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
                <$theirs as Encode<'_, Postgres>>::encode(<$theirs>::from(self.to_jiff()), buf)
            }
        }

        impl<'r> Decode<'r, Postgres> for $ours {
            fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
                <$theirs as Decode<'r, Postgres>>::decode(value)
                    .map(|v| Self::from_jiff(v.to_jiff()))
            }
        }
    };
}

via_jiff_sqlx!(UtcDateTime, jiff_sqlx::Timestamp);
via_jiff_sqlx!(CivilDateTime, jiff_sqlx::DateTime);

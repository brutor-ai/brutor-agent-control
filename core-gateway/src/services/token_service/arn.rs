// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The caller ARN that AWS STS `GetCallerIdentity` answers with, normalised to
//! the subject an agent identity of an `aws_iam` identity provider names.
//!
//! Only an assumed role authenticates:
//! `arn:<partition>:sts::<account>:assumed-role/<role>/<session>` becomes
//! `arn:<partition>:iam::<account>:role/<role>`. An IAM user, the root user and
//! a federated user are long-lived or person-bound credentials and are refused.
//! The partition is `aws`, `aws-us-gov` or `aws-cn`, and must be the partition
//! of the STS endpoint that answered ([`normalise_for`]); the subject names
//! it, so a role of one partition never matches an agent of another. The
//! assumed-role ARN carries no role path, so the subject names the role
//! without its path.

use serde_json::{Map, Value};

use super::aws_sts::Partition;
use super::exchange::Refusal;

/// A normalised caller: the subject the agent is resolved by, and the claims
/// its `required_claims` are checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsCaller {
    /// `arn:<partition>:iam::<account>:role/<role>`.
    pub subject: String,
    /// The ARN's partition.
    pub partition: Partition,
    /// `account`, `role_name`, `session_name`, `arn` (as STS answered it) and
    /// `user_id`.
    pub claims: Map<String, Value>,
}

/// Normalise the `Arn`, `Account` and `UserId` an STS endpoint of
/// `endpoint` answered with: [`normalise`], and the ARN must be of the
/// endpoint's partition.
pub fn normalise_for(
    endpoint: Partition,
    arn: &str,
    account: &str,
    user_id: &str,
) -> Result<AwsCaller, Refusal> {
    let caller = normalise(arn, account, user_id)?;
    if caller.partition != endpoint {
        return Err(Refusal::AwsPartitionNotSupported);
    }
    Ok(caller)
}

/// Normalise the `Arn`, `Account` and `UserId` STS answered with.
pub fn normalise(arn: &str, account: &str, user_id: &str) -> Result<AwsCaller, Refusal> {
    // arn:<partition>:<service>:<region>:<account>:<resource>
    let mut parts = arn.splitn(6, ':');
    let (
        Some("arn"),
        Some(partition),
        Some(service),
        Some(region),
        Some(arn_account),
        Some(resource),
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return Err(Refusal::AwsArnInvalid);
    };
    let Some(partition) = Partition::parse(partition) else {
        return Err(Refusal::AwsPartitionNotSupported);
    };
    let not_a_role = match service {
        "iam" => resource == "root" || resource.starts_with("user/"),
        "sts" => resource.starts_with("federated-user/"),
        _ => false,
    };
    if not_a_role {
        return Err(Refusal::AwsPrincipalNotRole);
    }
    if service != "sts" || !region.is_empty() || !is_account(arn_account) || arn_account != account
    {
        return Err(Refusal::AwsArnInvalid);
    }
    let segments: Vec<&str> = resource.split('/').collect();
    let ["assumed-role", role, session] = segments.as_slice() else {
        return Err(Refusal::AwsArnInvalid);
    };
    if role.is_empty() || session.is_empty() {
        return Err(Refusal::AwsArnInvalid);
    }
    let mut claims = Map::new();
    claims.insert("account".into(), Value::String(account.to_owned()));
    claims.insert("role_name".into(), Value::String((*role).to_owned()));
    claims.insert("session_name".into(), Value::String((*session).to_owned()));
    claims.insert("arn".into(), Value::String(arn.to_owned()));
    claims.insert("user_id".into(), Value::String(user_id.to_owned()));
    Ok(AwsCaller {
        subject: format!("arn:{}:iam::{account}:role/{role}", partition.name()),
        partition,
        claims,
    })
}

/// An AWS account id: exactly twelve ASCII digits.
fn is_account(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_assumed_role_names_its_role() {
        let caller = normalise(
            "arn:aws:sts::123456789012:assumed-role/screener/i-1",
            "123456789012",
            "AROA:i-1",
        )
        .expect("a role");
        assert_eq!(caller.subject, "arn:aws:iam::123456789012:role/screener");
        assert_eq!(caller.claims["session_name"], "i-1");
    }

    #[test]
    fn a_govcloud_or_china_role_names_its_partition() {
        for (partition, name) in [
            (Partition::AwsUsGov, "aws-us-gov"),
            (Partition::AwsCn, "aws-cn"),
        ] {
            let caller = normalise(
                &format!("arn:{name}:sts::123456789012:assumed-role/screener/i-1"),
                "123456789012",
                "AROA:i-1",
            )
            .expect("a role");
            assert_eq!(
                caller.subject,
                format!("arn:{name}:iam::123456789012:role/screener")
            );
            assert_eq!(caller.partition, partition);
            assert_eq!(
                caller.claims["arn"],
                format!("arn:{name}:sts::123456789012:assumed-role/screener/i-1")
            );
        }
    }

    /// An endpoint answers for its own partition only: an ARN of another one
    /// is refused, whichever way round.
    #[test]
    fn the_arn_must_be_of_the_endpoints_partition() {
        let gov = "arn:aws-us-gov:sts::123456789012:assumed-role/r/s";
        let commercial = "arn:aws:sts::123456789012:assumed-role/r/s";
        assert_eq!(
            normalise_for(Partition::Aws, gov, "123456789012", "x"),
            Err(Refusal::AwsPartitionNotSupported)
        );
        assert_eq!(
            normalise_for(Partition::AwsUsGov, commercial, "123456789012", "x"),
            Err(Refusal::AwsPartitionNotSupported)
        );
        assert!(normalise_for(Partition::AwsUsGov, gov, "123456789012", "x").is_ok());
        for unknown in ["aws-iso", "aws-iso-b", "AWS", ""] {
            assert_eq!(
                normalise(
                    &format!("arn:{unknown}:sts::123456789012:assumed-role/r/s"),
                    "123456789012",
                    "x"
                ),
                Err(Refusal::AwsPartitionNotSupported),
                "{unknown}"
            );
        }
    }

    #[test]
    fn the_account_sts_states_must_be_the_arns() {
        assert_eq!(
            normalise(
                "arn:aws:sts::123456789012:assumed-role/r/s",
                "210987654321",
                "AROA:s"
            ),
            Err(Refusal::AwsArnInvalid)
        );
    }

    #[test]
    fn a_region_or_another_service_is_not_an_assumed_role() {
        for arn in [
            "arn:aws:sts:eu-west-1:123456789012:assumed-role/r/s",
            "arn:aws:iam::123456789012:role/r",
            "arn:aws:s3:::bucket",
        ] {
            assert_eq!(
                normalise(arn, "123456789012", "x"),
                Err(Refusal::AwsArnInvalid),
                "{arn}"
            );
        }
    }
}

//! The scoped installation bearer is valid only for this single generated outbound-call row.
//! It is never stored in the general instance-token cache.

use super::{Error, EverPlatformClient, SiAppPerson, SiAppToken, guard, random_request_id};
use serde_json::json;

fn valid_id(id: &str) -> bool {
    (1..=160).contains(&id.len())
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn destination(url: &str) -> Result<(), Error> {
    if url.trim() != url || url.len() > 2048 {
        return Err(Error::InvalidOptions("invalid SI destination"));
    }
    guard::check_base_url(url)?;
    Ok(())
}

fn signed_token(token: &str) -> bool {
    token.len() <= 16_384
        && token.split('.').count() == 3
        && token.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
}

fn path(link: &str) -> Result<String, Error> {
    let bad = || Error::InvalidOptions("SI token operation unavailable");
    let rows = ever_connect_contracts::outbound_calls()["rows"]
        .as_array()
        .ok_or_else(bad)?;
    let op = rows
        .iter()
        .find(|row| row["row"] == 39)
        .and_then(|row| row["endpoints"].as_array())
        .and_then(|ops| {
            ops.iter().find(|op| {
                op["operation_id"] == "instanceIssueSiAppToken" && op["method"] == "POST"
            })
        })
        .and_then(|op| op["path"].as_str())
        .ok_or_else(bad)?;
    Ok(op.replace("{link}", link))
}

fn validate_request(link: &str, person: &SiAppPerson, instance_token: &str) -> Result<(), Error> {
    let valid = match person {
        SiAppPerson::Local { member_id } => valid_id(member_id),
        SiAppPerson::EverId { iss, sub } => destination(iss).is_ok() && valid_id(sub),
    };
    if !valid
        || !valid_id(link)
        || !(32..=4096).contains(&instance_token.len())
        || !instance_token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::Validation {
            code: "invalid_parameter",
            errors: Vec::new(),
        });
    }
    Ok(())
}

fn parse_reply(body: &[u8], api_url: &str, now: i64) -> Result<SiAppToken, Error> {
    let invalid = || Error::Transport("invalid SI token response".to_owned());
    let reply: SiAppToken = serde_json::from_slice(body).map_err(|_| invalid())?;
    if reply.api_url != api_url
        || reply.expires_at <= now
        || reply.expires_at > now.saturating_add(300)
        || !signed_token(&reply.token)
    {
        return Err(invalid());
    }
    Ok(reply)
}

impl EverPlatformClient {
    /// Issue only the `si:ask` scope. Supply the verified link, mapped person, dedicated
    /// installation bearer and approved SI audience from trusted server configuration.
    /// No retry, redirect or implicit call to the SI service follows.
    ///
    /// # Errors
    /// Refuses malformed inputs before sending. Rejects an unexpected audience, excessive lifetime,
    /// failed request or malformed response without including the response or credentials in errors.
    pub async fn si_app_token(
        &self,
        link: &str,
        person: &SiAppPerson,
        instance_token: &str,
        api_url: &str,
    ) -> Result<SiAppToken, Error> {
        destination(api_url)?;
        validate_request(link, person, instance_token)?;
        let url = guard::url_for(&self.base, &path(link)?, &[])?;
        let body = serde_json::to_vec(&json!({"person":person,"scopes":["si:ask"]}))
            .map_err(|_| Error::InvalidOptions("invalid SI person"))?;
        let headers = vec![
            (
                "authorization".to_owned(),
                format!("Bearer {instance_token}"),
            ),
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-request-id".to_owned(), random_request_id()),
        ];
        let response = guard::send(
            &self.http,
            "POST",
            url,
            headers,
            Some(body),
            self.options.write_timeout,
            32 * 1024,
        )
        .await?;
        if response.status != 200 {
            return Err(Error::Transport(format!(
                "SI token request failed ({})",
                response.status
            )));
        }
        parse_reply(&response.body, api_url, self.now())
    }
}

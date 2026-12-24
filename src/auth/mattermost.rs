/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Self-hosted Mattermost Bot DM sender (`GET /users/me` [cached] -> lookup target ->
//! `POST /channels/direct` -> `POST /posts`) backed by SSRF URL & post-DNS IP blocking
//! and bounded HTTP response decoding.

use crate::guard::ssrf::{build_ssrf_http_client, validate_http_url_ssrf};
use moka::future::Cache;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rmod::{Deserialize, Serialize, json};
use sha2::{Digest, Sha256};
use std::{sync::OnceLock, time::Duration};
use url::Url;

const MAX_MM_JSON_BYTES: usize = 256 * 1024;

/// RFC 3986 path-segment encoding preserving unreserved characters (`A-Za-z0-9 - . _ ~`)
/// so usernames like `john.doe` are not turned into `%2E` (which some WAFs block).
const PATH_SEGMENT_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\')
    .add(b';')
    .add(b':')
    .add(b'@')
    .add(b'&')
    .add(b'=')
    .add(b'+')
    .add(b'$')
    .add(b',')
    .add(b'[')
    .add(b']');

#[derive(Debug, Deserialize)]
#[serde(crate = "rmod::serde")]
struct MmIdObj {
    id: String,
}

#[derive(Debug, Serialize)]
#[serde(crate = "rmod::serde")]
struct MmPostBody {
    channel_id: String,
    message: String,
}

static MM_HTTP: OnceLock<reqwest::Client> = OnceLock::new();
static MM_BOT_ID_CACHE: OnceLock<Cache<(String, [u8; 32]), String>> = OnceLock::new();

fn http() -> &'static reqwest::Client {
    MM_HTTP.get_or_init(|| {
        build_ssrf_http_client(Duration::from_secs(5), Duration::from_secs(10)).expect("failed to build Mattermost HTTP client")
    })
}

fn bot_id_cache() -> &'static Cache<(String, [u8; 32]), String> {
    MM_BOT_ID_CACHE.get_or_init(|| Cache::builder().max_capacity(256).time_to_live(Duration::from_secs(300)).build())
}

async fn read_mm_id(mut resp: reqwest::Response, label: &str) -> Result<String, String> {
    if let Some(len) = resp.content_length()
        && len > MAX_MM_JSON_BYTES as u64
    {
        return Err(format!("Mattermost {} response exceeds {} bytes", label, MAX_MM_JSON_BYTES));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("Mattermost {} body error: {}", label, e))? {
        if buf.len().saturating_add(chunk.len()) > MAX_MM_JSON_BYTES {
            return Err(format!("Mattermost {} response exceeds {} bytes", label, MAX_MM_JSON_BYTES));
        }
        buf.extend_from_slice(&chunk);
    }
    let obj: MmIdObj = json::from_slice(&buf).map_err(|e| format!("invalid {} JSON: {}", label, e))?;
    let id = obj.id.trim().to_string();
    if id.is_empty() {
        return Err(format!("Mattermost {} returned empty id", label));
    }
    Ok(id)
}

fn encode_path_segment(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(format!("invalid Mattermost {}", label));
    }
    Ok(utf8_percent_encode(trimmed, PATH_SEGMENT_SET).to_string())
}

async fn resolve_bot_user_id(base: &str, token: &str) -> Result<String, String> {
    let tok_hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    let cache_key = (base.to_string(), tok_hash);
    if let Some(id) = bot_id_cache().get(&cache_key).await {
        return Ok(id);
    }
    let me_res = http()
        .get(format!("{}/api/v4/users/me", base))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Mattermost /users/me failed: {}", e))?;
    if !me_res.status().is_success() {
        return Err(format!("Mattermost /users/me returned HTTP {}", me_res.status().as_u16()));
    }
    let id = read_mm_id(me_res, "/users/me").await?;
    bot_id_cache().insert(cache_key, id.clone()).await;
    Ok(id)
}

/// Sends a direct message via a self-hosted Mattermost Bot.
/// Supports `@username`, `email@domain`, raw `username`, or a 26-character Mattermost user ID.
pub async fn send_mattermost_dm(raw_url: &str, bot_token: &str, recipient: &str, message: &str) -> Result<(), String> {
    let base = validate_http_url_ssrf(raw_url, "Mattermost url")?;
    if let Ok(parsed) = Url::parse(&base)
        && (parsed.query().is_some() || parsed.fragment().is_some())
    {
        return Err("Mattermost url must not include query parameters or fragments".to_string());
    }
    let token = bot_token.trim();
    if token.is_empty() {
        return Err("Mattermost bot_token is empty".to_string());
    }
    let rec = recipient.trim();
    if rec.is_empty() {
        return Err("Recipient is empty".to_string());
    }

    let bot_id = resolve_bot_user_id(&base, token).await?;

    let target_id = if let Some(uname) = rec.strip_prefix('@') {
        if uname.trim().is_empty() {
            return Err("Mattermost @username is empty".to_string());
        }
        lookup_mm_username(&base, token, uname).await?
    } else if rec.contains('@') {
        let enc = encode_path_segment(rec, "recipient email")?;
        let res = http()
            .get(format!("{}/api/v4/users/email/{}", base, enc))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("Mattermost email lookup error: {}", e))?;
        if !res.status().is_success() {
            return Err(format!("Mattermost email lookup returned HTTP {}", res.status().as_u16()));
        }
        read_mm_id(res, "email lookup").await?
    } else if rec.len() == 26 && rec.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        if let Ok(res) = http().get(format!("{}/api/v4/users/{}", base, rec)).bearer_auth(token).send().await
            && res.status().is_success()
            && let Ok(id) = read_mm_id(res, "user id lookup").await
        {
            id
        } else {
            lookup_mm_username(&base, token, rec).await?
        }
    } else {
        lookup_mm_username(&base, token, rec).await?
    };

    let ch_res = http()
        .post(format!("{}/api/v4/channels/direct", base))
        .bearer_auth(token)
        .json(&[bot_id.as_str(), target_id.as_str()])
        .send()
        .await
        .map_err(|e| format!("Mattermost /channels/direct error: {}", e))?;
    if !ch_res.status().is_success() {
        return Err(format!("Mattermost /channels/direct returned HTTP {}", ch_res.status().as_u16()));
    }
    let ch_id = read_mm_id(ch_res, "/channels/direct").await?;

    let post_res = http()
        .post(format!("{}/api/v4/posts", base))
        .bearer_auth(token)
        .json(&MmPostBody { channel_id: ch_id, message: message.to_string() })
        .send()
        .await
        .map_err(|e| format!("Mattermost /posts error: {}", e))?;
    if !post_res.status().is_success() {
        return Err(format!("Mattermost /posts returned HTTP {}", post_res.status().as_u16()));
    }

    Ok(())
}

async fn lookup_mm_username(base: &str, token: &str, username: &str) -> Result<String, String> {
    let enc = encode_path_segment(username, "username")?;
    let res = http()
        .get(format!("{}/api/v4/users/username/{}", base, enc))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Mattermost username lookup error: {}", e))?;
    if !res.status().is_success() {
        return Err(format!("Mattermost username lookup returned HTTP {}", res.status().as_u16()));
    }
    read_mm_id(res, "username lookup").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_path_segments_safely_without_mangling_dots() {
        assert_eq!(encode_path_segment("john.doe", "username").unwrap(), "john.doe");
        assert_eq!(encode_path_segment("ops-1_a", "username").unwrap(), "ops-1_a");
        assert_eq!(encode_path_segment("ops@treasury.id", "email").unwrap(), "ops%40treasury.id");
        assert!(encode_path_segment("", "username").is_err());
        assert!(encode_path_segment("..", "username").is_err());
        assert!(encode_path_segment("a/b", "username").is_err());
    }

    #[rmod::tokio::test(crate = "rmod::tokio")]
    async fn rejects_query_fragment_and_bare_at_recipient() {
        assert!(send_mattermost_dm("https://chat.internal/x?a=1", "tok", "alice", "hi").await.is_err());
        assert!(send_mattermost_dm("https://chat.internal#frag", "tok", "alice", "hi").await.is_err());
        assert!(send_mattermost_dm("https://chat.internal", "", "alice", "hi").await.is_err());
    }
}

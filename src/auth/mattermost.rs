/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Self-hosted Mattermost Bot DM sender (`GET /users/me` -> lookup target ->
//! `POST /channels/direct` -> `POST /posts`) backed by SSRF URL & post-DNS IP blocking.

use crate::guard::ssrf::{build_ssrf_http_client, validate_http_url_ssrf};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rmod::{Deserialize, Serialize};
use std::{sync::OnceLock, time::Duration};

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

fn http() -> &'static reqwest::Client {
    MM_HTTP.get_or_init(|| {
        build_ssrf_http_client(Duration::from_secs(5), Duration::from_secs(10)).expect("failed to build Mattermost HTTP client")
    })
}

/// Sends a direct message via a self-hosted Mattermost Bot.
/// Supports `@username`, `email@domain`, raw `username`, or a 26-character Mattermost user ID.
pub async fn send_mattermost_dm(raw_url: &str, bot_token: &str, recipient: &str, message: &str) -> Result<(), String> {
    let base = validate_http_url_ssrf(raw_url, "Mattermost url")?;
    let token = bot_token.trim();
    if token.is_empty() {
        return Err("Mattermost bot_token is empty".to_string());
    }
    let rec = recipient.trim();
    if rec.is_empty() {
        return Err("Recipient is empty".to_string());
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
    let me: MmIdObj = me_res.json().await.map_err(|e| format!("invalid /users/me JSON: {}", e))?;

    let target_id = if let Some(uname) = rec.strip_prefix('@') {
        lookup_mm_username(&base, token, uname).await?
    } else if rec.contains('@') {
        let enc = utf8_percent_encode(rec, NON_ALPHANUMERIC).to_string();
        let res = http()
            .get(format!("{}/api/v4/users/email/{}", base, enc))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| format!("Mattermost email lookup error: {}", e))?;
        if !res.status().is_success() {
            return Err(format!("Mattermost email lookup returned HTTP {}", res.status().as_u16()));
        }
        res.json::<MmIdObj>().await.map_err(|e| format!("invalid user JSON: {}", e))?.id
    } else if rec.len() == 26 && rec.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        if let Ok(res) = http().get(format!("{}/api/v4/users/{}", base, rec)).bearer_auth(token).send().await
            && res.status().is_success()
            && let Ok(u) = res.json::<MmIdObj>().await
            && !u.id.is_empty()
        {
            u.id
        } else {
            lookup_mm_username(&base, token, rec).await?
        }
    } else {
        lookup_mm_username(&base, token, rec).await?
    };

    let ch_res = http()
        .post(format!("{}/api/v4/channels/direct", base))
        .bearer_auth(token)
        .json(&[me.id.as_str(), target_id.as_str()])
        .send()
        .await
        .map_err(|e| format!("Mattermost /channels/direct error: {}", e))?;
    if !ch_res.status().is_success() {
        return Err(format!("Mattermost /channels/direct returned HTTP {}", ch_res.status().as_u16()));
    }
    let ch: MmIdObj = ch_res.json().await.map_err(|e| format!("invalid channel JSON: {}", e))?;

    let post_res = http()
        .post(format!("{}/api/v4/posts", base))
        .bearer_auth(token)
        .json(&MmPostBody { channel_id: ch.id, message: message.to_string() })
        .send()
        .await
        .map_err(|e| format!("Mattermost /posts error: {}", e))?;
    if !post_res.status().is_success() {
        return Err(format!("Mattermost /posts returned HTTP {}", post_res.status().as_u16()));
    }

    Ok(())
}

async fn lookup_mm_username(base: &str, token: &str, username: &str) -> Result<String, String> {
    let enc = utf8_percent_encode(username.trim(), NON_ALPHANUMERIC).to_string();
    let res = http()
        .get(format!("{}/api/v4/users/username/{}", base, enc))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("Mattermost username lookup error: {}", e))?;
    if !res.status().is_success() {
        return Err(format!("Mattermost username lookup returned HTTP {}", res.status().as_u16()));
    }
    Ok(res.json::<MmIdObj>().await.map_err(|e| format!("invalid user JSON: {}", e))?.id)
}

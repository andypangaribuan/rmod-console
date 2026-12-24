/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! Reusable Console authentication primitives: cookies, AES-256-GCM vault, HMAC-SHA256 OTP,
//! Google OAuth 2.0 PKCE + RS256 JWKS verification, and Mattermost Bot DM 2FA dispatch.

pub mod cookie;
#[cfg(feature = "twofa-mattermost")]
pub mod mattermost;
#[cfg(feature = "oauth-google")]
pub mod oauth_google;
pub mod otp;
#[cfg(feature = "totp")]
pub mod totp;
pub mod vault;

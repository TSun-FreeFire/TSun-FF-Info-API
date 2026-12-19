//! TSun FF Info — Rust rebuild (OB56).
//! Axum server: serves the Motion-animated frontend and implements
//! /get + /region by fetching a JWT (jwt.tsunstudio.me) and calling
//! Garena GetPlayerPersonalShow with the OB56 AES key/IV + ReleaseVersion.

use aes::Aes128;
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Json},
    routing::get,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use cbc::Encryptor;
use cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tower_http::cors::{Any, CorsLayer};

const INDEX_HTML: &str = include_str!("../static/index.html");
const STYLE_CSS: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/app.js");

#[derive(Clone)]
struct TokenInfo {
    bearer: String,
    server_url: String,
    fetched: Instant,
}

#[derive(Clone)]
struct AppState {
    client: reqwest::Client,
    tokens: Arc<Mutex<HashMap<String, TokenInfo>>>,
    cache: Arc<Mutex<HashMap<String, (Instant, Value)>>>,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn release_version() -> String {
    env_or("RELEASE_VERSION", "OB56")
}

fn aes_key_iv() -> (Vec<u8>, Vec<u8>) {
    // OB56 rotated key/IV; env-overridable for the next rotation.
    let key = STANDARD
        .decode(env_or("MAIN_KEY_B64", "ND4hP0RNRio0VSs6VCQuNA=="))
        .unwrap_or_default();
    let iv = STANDARD
        .decode(env_or("MAIN_IV_B64", "dHJ1MSplTiF0SUMuYn1qfg=="))
        .unwrap_or_default();
    (key, iv)
}

/// Account credentials per token region, from env ACCOUNT_<REGION>="uid:password".
fn account_for(region: &str) -> Option<(String, String)> {
    let raw = std::env::var(format!("ACCOUNT_{region}")).ok()?;
    let (uid, password) = raw.split_once(':')?;
    Some((uid.trim().to_string(), password.trim().to_string()))
}

fn token_region_for_group(group: &str) -> &'static str {
    match group.to_ascii_uppercase().as_str() {
        "IND" => "IND",
        "OTHER" | "BR" | "US" | "SAC" | "NA" => "US",
        _ => "PK",
    }
}

async fn get_token(state: &AppState, group: &str) -> Result<TokenInfo, String> {
    let region = token_region_for_group(group);
    {
        let tokens = state.tokens.lock().await;
        if let Some(info) = tokens.get(region) {
            if info.fetched.elapsed() < Duration::from_secs(6 * 3600) {
                return Ok(info.clone());
            }
        }
    }
    let (uid, password) = account_for(region)
        .ok_or_else(|| format!("ACCOUNT_{region} env is not set (uid:password)"))?;
    let token_api = env_or(
        "TOKEN_API_URL",
        "https://jwt.tsunstudio.me/v1/auth/saeed",
    );
    let resp = state
        .client
        .get(&token_api)
        .query(&[("uid", &uid), ("password", &password)])
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| format!("token API request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("token API returned HTTP {}", resp.status()));
    }
    let data: Value = resp
        .json()
        .await
        .map_err(|e| format!("token API returned invalid JSON: {e}"))?;
    let token = data
        .get("token")
        .and_then(Value::as_str)
        .ok_or("token API response has no token")?;
    let server_url = data
        .get("serverUrl")
        .and_then(Value::as_str)
        .ok_or("token API response has no serverUrl")?
        .trim_end_matches('/')
        .to_string();
    let info = TokenInfo {
        bearer: format!("Bearer {token}"),
        server_url,
        fetched: Instant::now(),
    };
    state
        .tokens
        .lock()
        .await
        .insert(region.to_string(), info.clone());
    Ok(info)
}

// ---------- minimal protobuf wire helpers ----------

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *data.get(*pos)?;
        *pos += 1;
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

#[derive(Debug, Clone)]
enum Field {
    Varint(u64),
    Bytes(Vec<u8>),
    Fixed64(u64),
    Fixed32(u32),
}

fn parse_fields(data: &[u8]) -> HashMap<u32, Vec<Field>> {
    let mut fields: HashMap<u32, Vec<Field>> = HashMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(data, &mut pos) else { break };
        let number = (tag >> 3) as u32;
        let wire = tag & 0x7;
        if number == 0 {
            break;
        }
        let field = match wire {
            0 => read_varint(data, &mut pos).map(Field::Varint),
            2 => {
                let len = match read_varint(data, &mut pos) {
                    Some(v) => v as usize,
                    None => break,
                };
                if pos + len > data.len() {
                    break;
                }
                let bytes = data[pos..pos + len].to_vec();
                pos += len;
                Some(Field::Bytes(bytes))
            }
            1 => {
                if pos + 8 > data.len() {
                    break;
                }
                let v = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
                Some(Field::Fixed64(v))
            }
            5 => {
                if pos + 4 > data.len() {
                    break;
                }
                let v = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
                Some(Field::Fixed32(v))
            }
            _ => break,
        };
        match field {
            Some(f) => fields.entry(number).or_default().push(f),
            None => break,
        }
    }
    fields
}

fn varint(fields: &HashMap<u32, Vec<Field>>, number: u32) -> Option<u64> {
    fields.get(&number)?.iter().find_map(|f| match f {
        Field::Varint(v) => Some(*v),
        _ => None,
    })
}

fn varints(fields: &HashMap<u32, Vec<Field>>, number: u32) -> Vec<u64> {
    let mut out = Vec::new();
    if let Some(list) = fields.get(&number) {
        for f in list {
            match f {
                Field::Varint(v) => out.push(*v),
                Field::Bytes(bytes) => {
                    // packed repeated varints
                    let mut pos = 0;
                    while pos < bytes.len() {
                        match read_varint(bytes, &mut pos) {
                            Some(v) => out.push(v),
                            None => break,
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn text(fields: &HashMap<u32, Vec<Field>>, number: u32) -> Option<String> {
    fields.get(&number)?.iter().find_map(|f| match f {
        Field::Bytes(bytes) => String::from_utf8(bytes.clone()).ok(),
        _ => None,
    })
}

fn nested(fields: &HashMap<u32, Vec<Field>>, number: u32) -> Option<HashMap<u32, Vec<Field>>> {
    fields.get(&number)?.iter().find_map(|f| match f {
        Field::Bytes(bytes) => Some(parse_fields(bytes)),
        _ => None,
    })
}

fn num(v: Option<u64>) -> Value {
    v.map(|n| json!(n)).unwrap_or(Value::Null)
}

fn txt(v: Option<String>) -> Value {
    v.map(|s| json!(s)).unwrap_or(Value::Null)
}

// ---------- Garena call ----------

fn build_request(uid: u64) -> Vec<u8> {
    // GetPlayerPersonalShow { a: uid, b: 7 }
    let mut payload = Vec::new();
    write_varint(&mut payload, (1 << 3) | 0);
    write_varint(&mut payload, uid);
    write_varint(&mut payload, (2 << 3) | 0);
    write_varint(&mut payload, 7);
    let (key, iv) = aes_key_iv();
    Encryptor::<Aes128>::new_from_slices(&key, &iv)
        .expect("MAIN_KEY_B64/MAIN_IV_B64 must decode to 16 bytes")
        .encrypt_padded_vec_mut::<Pkcs7>(&payload)
}

fn format_account(data: &[u8]) -> Option<Value> {
    let root = parse_fields(data);
    let basic = nested(&root, 1)?; // basic_info
    let profile = nested(&root, 2); // profile_info
    let clan = nested(&root, 6); // clan_basic_info
    let pet = nested(&root, 8); // pet_info
    let social = nested(&root, 9); // social_info
    let credit = nested(&root, 11); // credit_score_info

    let mut account = Map::new();
    account.insert("AccountId".into(), num(varint(&basic, 1)));
    account.insert("AccountName".into(), txt(text(&basic, 3)));
    account.insert("AccountRegion".into(), txt(text(&basic, 5)));
    account.insert("AccountLevel".into(), num(varint(&basic, 6)));
    account.insert("AccountEXP".into(), num(varint(&basic, 7)));
    account.insert("BannerId".into(), num(varint(&basic, 11)));
    account.insert("HeadPic".into(), num(varint(&basic, 12)));
    account.insert("ClanName".into(), txt(text(&basic, 13)));
    account.insert("BrRank".into(), num(varint(&basic, 14)));
    account.insert("BrRankPoint".into(), num(varint(&basic, 15)));
    account.insert("SeasonId".into(), num(varint(&basic, 20)));
    account.insert("AccountLikes".into(), num(varint(&basic, 21)));
    account.insert("LastLoginAt".into(), num(varint(&basic, 24)));
    account.insert("CsRank".into(), num(varint(&basic, 30)));
    account.insert("CsRankPoint".into(), num(varint(&basic, 31)));
    account.insert("BrMaxRank".into(), num(varint(&basic, 35)));
    account.insert("CsMaxRank".into(), num(varint(&basic, 36)));
    account.insert("CreateAt".into(), num(varint(&basic, 44)));
    account.insert("ReleaseVersion".into(), txt(text(&basic, 50)));

    let mut out = Map::new();
    out.insert("AccountInfo".into(), Value::Object(account));

    if let Some(p) = &profile {
        out.insert(
            "ProfileInfo".into(),
            json!({
                "AvatarId": num(varint(p, 1)),
                "SkinColor": num(varint(p, 3)),
                "Clothes": varints(p, 4),
                "EquipedSkills": varints(p, 5),
            }),
        );
    }
    if let Some(c) = &clan {
        out.insert(
            "ClanInfo".into(),
            json!({
                "ClanId": num(varint(c, 1)),
                "ClanName": txt(text(c, 2)),
                "CaptainId": num(varint(c, 3)),
                "ClanLevel": num(varint(c, 4)),
                "Capacity": num(varint(c, 5)),
                "MemberNum": num(varint(c, 6)),
            }),
        );
    }
    if let Some(p) = &pet {
        out.insert(
            "PetInfo".into(),
            json!({
                "Id": num(varint(p, 1)),
                "Name": txt(text(p, 2)),
                "Level": num(varint(p, 3)),
                "Exp": num(varint(p, 4)),
                "SkinId": num(varint(p, 6)),
            }),
        );
    }
    if let Some(s) = &social {
        out.insert(
            "SocialInfo".into(),
            json!({
                "AccountId": num(varint(s, 1)),
                "Gender": num(varint(s, 2)),
                "Language": num(varint(s, 3)),
                "Signature": txt(text(s, 9)),
            }),
        );
    }
    if let Some(c) = &credit {
        out.insert(
            "CreditScoreInfo".into(),
            json!({ "CreditScore": num(varint(c, 1)) }),
        );
    }
    Some(Value::Object(out))
}

async fn fetch_account(
    state: &AppState,
    uid: u64,
    group: &str,
) -> Result<Value, (StatusCode, String)> {
    let cache_key = format!("{uid}:{group}");
    {
        let cache = state.cache.lock().await;
        if let Some((at, value)) = cache.get(&cache_key) {
            if at.elapsed() < Duration::from_secs(300) {
                return Ok(value.clone());
            }
        }
    }
    let groups: Vec<&str> = match group.to_ascii_uppercase().as_str() {
        "IND" => vec!["IND", "GLOBAL", "OTHER"],
        "OTHER" => vec!["OTHER", "GLOBAL", "IND"],
        _ => vec!["GLOBAL", "IND", "OTHER"],
    };
    let mut last_error = String::new();
    for g in groups {
        let token = match get_token(state, g).await {
            Ok(t) => t,
            Err(e) => {
                if last_error.is_empty() {
                    last_error = e;
                }
                continue;
            }
        };
        let resp = state
            .client
            .post(format!("{}/GetPlayerPersonalShow", token.server_url))
            .header(header::AUTHORIZATION, &token.bearer)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("X-GA", "v1 1")
            .header("X-Unity-Version", "2018.4.11f1")
            .header("ReleaseVersion", release_version())
            .header(
                header::USER_AGENT,
                "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
            )
            .body(build_request(uid))
            .timeout(Duration::from_secs(30))
            .send()
            .await;
        let resp = match resp {
            Ok(r) => r,
            Err(e) => {
                last_error = format!("game server request failed: {e}");
                continue;
            }
        };
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err((StatusCode::TOO_MANY_REQUESTS, "Rate limited".into()));
        }
        if !resp.status().is_success() {
            last_error = format!("game server returned HTTP {}", resp.status());
            continue;
        }
        let bytes = resp.bytes().await.map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("reading game server response failed: {e}"),
            )
        })?;
        if let Some(value) = format_account(&bytes) {
            state
                .cache
                .lock()
                .await
                .insert(cache_key, (Instant::now(), value.clone()));
            return Ok(value);
        }
        last_error = "could not decode player data".into();
    }
    Err((
        StatusCode::NOT_FOUND,
        format!("Account not found ({last_error})"),
    ))
}

// ---------- HTTP routes ----------

#[derive(Deserialize)]
struct LookupQuery {
    uid: Option<String>,
    region_group: Option<String>,
    region: Option<String>,
}

fn parse_uid(q: &LookupQuery) -> Result<u64, (StatusCode, Json<Value>)> {
    q.uid
        .as_deref()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|uid| *uid > 0)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "Please provide a valid UID." })),
            )
        })
}

async fn get_handler(
    State(state): State<AppState>,
    Query(q): Query<LookupQuery>,
) -> impl IntoResponse {
    let uid = match parse_uid(&q) {
        Ok(uid) => uid,
        Err(e) => return e.into_response(),
    };
    let group = q
        .region_group
        .clone()
        .or_else(|| q.region.clone())
        .unwrap_or_else(|| "GLOBAL".into());
    match fetch_account(&state, uid, &group).await {
        Ok(value) => Json(value).into_response(),
        Err((code, message)) => (code, Json(json!({ "error": message }))).into_response(),
    }
}

async fn region_handler(
    State(state): State<AppState>,
    Query(q): Query<LookupQuery>,
) -> impl IntoResponse {
    let uid = match parse_uid(&q) {
        Ok(uid) => uid,
        Err(e) => return e.into_response(),
    };
    let group = q
        .region_group
        .clone()
        .unwrap_or_else(|| "GLOBAL".into());
    match fetch_account(&state, uid, &group).await {
        Ok(value) => {
            let info = value.get("AccountInfo").cloned().unwrap_or(Value::Null);
            Json(json!({
                "uid": uid.to_string(),
                "region": info.get("AccountRegion").cloned().unwrap_or(Value::Null),
                "nickname": info.get("AccountName").cloned().unwrap_or(Value::Null),
            }))
            .into_response()
        }
        Err((code, message)) => (code, Json(json!({ "error": message }))).into_response(),
    }
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "service": "TSun FF Info (Rust)",
        "releaseVersion": release_version(),
    }))
}

#[tokio::main]
async fn main() {
    let state = AppState {
        client: reqwest::Client::new(),
        tokens: Arc::new(Mutex::new(HashMap::new())),
        cache: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .route(
            "/style.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css")], STYLE_CSS) }),
        )
        .route(
            "/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript")],
                    APP_JS,
                )
            }),
        )
        .route("/health", get(health))
        .route("/get", get(get_handler))
        .route("/region", get(region_handler))
        .with_state(state)
        // The level tracker dashboard fetches /get from a separate browser
        // origin; this is a public read-only API, so allow cross-origin GET.
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([axum::http::Method::GET])
                .allow_headers(Any),
        );

    let port: u16 = env_or("PORT", "8080").parse().unwrap_or(8080);
    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind failed");
    println!("TSun FF Info (Rust, {}) listening on {addr}", release_version());
    axum::serve(listener, app).await.expect("server failed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ob56_defaults() {
        let (key, iv) = aes_key_iv();
        assert_eq!(key.len(), 16);
        assert_eq!(iv.len(), 16);
        assert_ne!(key, b"Yg&tc%DEuh6%Zc^8".to_vec());
        assert_eq!(release_version(), "OB56");
    }

    #[test]
    fn protobuf_roundtrip_fields() {
        let mut payload = Vec::new();
        write_varint(&mut payload, (1 << 3) | 0);
        write_varint(&mut payload, 123456789);
        write_varint(&mut payload, (3 << 3) | 2);
        write_varint(&mut payload, 4);
        payload.extend_from_slice(b"Test");
        let fields = parse_fields(&payload);
        assert_eq!(varint(&fields, 1), Some(123456789));
        assert_eq!(text(&fields, 3).as_deref(), Some("Test"));
    }

    #[test]
    fn request_is_aes_block_aligned() {
        assert_eq!(build_request(2398839028).len() % 16, 0);
    }
}

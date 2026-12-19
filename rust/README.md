# TSun FF Info — Rust rebuild (OB56)

Rust (Axum) rebuild of the TSun Free Fire Info site/API with a
Motion-animated frontend.

## Features
- **Dynamic Island** status pill (idle / fetching / success / error) with spring morphs
- **Motion (motion.dev)** animations: spring entrances, stagger, hover/press
  gestures, scroll-linked progress, inView reveals, cycling headline word
- **3D Cylinder Gallery** for player info cards (drag with momentum + snap)
- **Dia-style spectrum footer** that rises on scroll
- Tabs: Player Info, Full Response (JSON + copy), Region Check, API Docs
- Backend: JWT via jwt.tsunstudio.me, Garena `GetPlayerPersonalShow`
  with OB56 AES key/IV + `ReleaseVersion: OB56`, generic protobuf decoding,
  token cache (6h) + result cache (5m), region-group fallback

## Run
```bash
cp .env.example .env   # fill ACCOUNT_<REGION>=uid:password
cargo run --release
# http://localhost:8080
```

## Env
| Var | Default | Notes |
|---|---|---|
| `PORT` | `8080` | |
| `ACCOUNT_PK` / `ACCOUNT_IND` / `ACCOUNT_US` | — | guest `uid:password` per token region |
| `TOKEN_API_URL` | `https://jwt.tsunstudio.me/v1/auth/saeed` | |
| `RELEASE_VERSION` | `OB56` | |
| `MAIN_KEY_B64` / `MAIN_IV_B64` | OB56 values | rotate here next update |

## API
- `GET /get?uid=12345678&region_group=GLOBAL|IND|OTHER`
- `GET /region?uid=12345678&region_group=GLOBAL`
- `GET /health`

## Test
```bash
cargo test
```

use anyhow::Result;
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    http::header::AUTHORIZATION,
    middleware,
    middleware::Next,
    response::Response,
};
use std::{env, str::FromStr, sync::Arc};

#[derive(Clone)]
struct AppState {
    client: Option<Arc<openid::Client>>,
}

pub async fn protect_router(router: Router) -> Result<Router> {
    if is_auth_disabled() {
        return Ok(router);
    }

    let openid_issuer_url =
        env::var("OPENID_ISSUER_URL").expect("Missing the OPENID_ISSUER_URL environment variable.");
    let open_client_id =
        env::var("OPENID_CLIENT_ID").expect("Missing the OPENID_CLIENT_ID environment variable.");

    let client = openid::Client::discover(
        open_client_id,
        None::<String>,
        None,
        openid_issuer_url.parse()?,
    )
    .await?;

    let state = Arc::new(AppState {
        client: Some(Arc::new(client)),
    });

    let protected_router =
        router.layer(middleware::from_fn_with_state(state.clone(), authenticate));
    Ok(protected_router)
}

pub fn is_auth_disabled() -> bool {
    let auth_disabled =
        bool::from_str(&env::var("AUTH_DISABLED").unwrap_or(false.to_string())).unwrap_or(false);
    if auth_disabled {
        tracing::warn!("Auth disabled");
    }
    auth_disabled
}

async fn authenticate(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let client = match &state.client {
        Some(client) => client,
        None => return Err(StatusCode::UNAUTHORIZED),
    };

    let bearer = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|auth| auth.to_str().ok())
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    // IdToken<Empty> is used as a generic JWT wrapper — decode_token only
    // validates the signature via JWKS, so OAuth access tokens (which are
    // JWTs in Keycloak) are accepted alongside ID tokens.
    let mut token: openid::IdToken<openid::Empty> =
        openid::Jws::new_encoded(bearer);
    match client.decode_token(&mut token) {
        Ok(_) => Ok(next.run(request).await),
        Err(_) => Err(StatusCode::UNAUTHORIZED),
    }
}

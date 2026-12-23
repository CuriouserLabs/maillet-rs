mod admin;
mod emails;
mod inbox;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, MatchedPath, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
};
use serde_json::{Value, json};

use crate::AppState;

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn ready(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    let database = sqlx::query("SELECT 1").execute(&state.db).await.is_ok();
    let workers = state.workers_alive();
    let ok = database && workers;
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({ "ready": ok, "database": database, "workers": workers })),
    )
}

// Logs the route pattern only, never headers, bodies or raw URLs.
async fn log(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let route = request.extensions().get::<MatchedPath>().map(|m| m.as_str().to_owned());
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    if let Some(route) = route.filter(|r| r.starts_with("/api/")) {
        tracing::info!(%method, route, status = response.status().as_u16(), ms = started.elapsed().as_millis() as u64, "request");
    }
    response
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/api/v1/domains", post(admin::create_domain).get(admin::list_domains))
        .route("/api/v1/domains/{id}", delete(admin::delete_domain))
        .route("/api/v1/domains/{id}/dns", get(admin::domain_dns))
        .route(
            "/api/v1/addresses",
            post(admin::create_address).get(admin::list_addresses),
        )
        .route("/api/v1/addresses/{id}", delete(admin::delete_address))
        .route("/api/v1/keys", post(admin::create_key).get(admin::list_keys))
        .route("/api/v1/keys/{id}", delete(admin::revoke_key))
        .route(
            "/api/v1/templates",
            post(emails::put_template).get(emails::list_templates),
        )
        .route("/api/v1/templates/{name}", delete(emails::delete_template))
        .route("/api/v1/emails/send", post(emails::send))
        .route("/api/v1/emails/{id}/status", get(emails::status))
        .route("/api/v1/inboxes/{address}/messages", get(inbox::list))
        .route("/api/v1/messages/{id}", get(inbox::detail).delete(inbox::remove))
        .route("/api/v1/messages/{id}/raw", get(inbox::raw))
        .route_layer(middleware::from_fn(log))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .with_state(state)
}

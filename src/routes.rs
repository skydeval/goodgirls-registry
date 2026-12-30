//! Router composition. Keeps the mounting table in one place so the service's
//! surface area is obvious.

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use axum::routing::{get, post};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::handlers::{manage, public};
use crate::state::AppState;

pub fn build(state: AppState) -> Router {
    let decoy_path = state.decoy_path.clone();

    let router = Router::new()
        // apex pages
        .route("/", get(public::index_page))
        .route(
            "/manage",
            get(manage::manage_page).post(manage::manage_post),
        )
        .route("/admin", get(manage::admin_page))
        // public api
        .route("/register", post(public::register))
        .route("/delete", post(manage::delete_post))
        .route("/dns-status", get(public::dns_status))
        .route("/.well-known/atproto-did", get(public::well_known))
        // admin api
        .route("/api/admin/list", post(manage::admin_list))
        .route("/api/admin/wipe-did", post(manage::admin_wipe))
        .route("/api/admin/export", post(manage::admin_export))
        // decoy (D6)
        .route(&decoy_path, get(public::decoy_get).post(public::decoy_post))
        .with_state(state);
    security_headers(router)
}

/// Browser protections sent with every response: no framing by other
/// sites, no content-type guessing, no address leaked to other sites.
fn security_headers(router: Router) -> Router {
    let set = |name: &'static str, value: &'static str| {
        SetResponseHeaderLayer::overriding(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        )
    };
    router
        .layer(set("x-content-type-options", "nosniff"))
        .layer(set("x-frame-options", "DENY"))
        .layer(set("referrer-policy", "same-origin"))
        .layer(set(
            "content-security-policy",
            "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
        ))
}

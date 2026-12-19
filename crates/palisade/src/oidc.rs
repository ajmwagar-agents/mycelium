use hyper::{header, Request};

/// Logic for bypassing OIDC auth.
pub fn should_bypass_auth(path: &str, issuer: &str, passthrough_endpoints: &[String]) -> bool {
    passthrough_endpoints
        .iter()
        .any(|endpoint| path.starts_with(&format!("{}/{}", issuer, endpoint)))
}

// Function to check if the Authorization header exists
pub fn is_authed<B>(req: &Request<B>) -> bool {
    req.headers().contains_key(header::AUTHORIZATION)
}

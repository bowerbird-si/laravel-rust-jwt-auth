//! Issue, verify, and refresh a JWT with Laravel for Rust.
use laravel::{
    Application,
    auth::{Authenticatable, Authenticated, UserProvider},
    hash::PasswordHash,
};
use laravel_rust_jwt_auth::{
    JwtAuthServiceProvider, JwtAuthenticate, JwtConfig, JwtManager, JwtSubject, RefreshOptions,
    core::generate_secret,
};
use serde_json::{Map, Value};

#[derive(Clone)]
struct Member(u64);

impl Authenticatable for Member {
    type Id = u64;

    fn auth_id(&self) -> u64 {
        self.0
    }
    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

impl JwtSubject for Member {
    fn jwt_identifier(&self) -> String {
        self.0.to_string()
    }
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::new()
    }
    fn jwt_subject_model(&self) -> &'static str {
        "App\\Models\\Member"
    }
}

struct Members;

impl UserProvider for Members {
    type User = Member;

    async fn find(&self, id: &u64) -> laravel::Result<Option<Member>> {
        Ok((*id == 42).then_some(Member(*id)))
    }

    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<Member>> {
        Ok(None)
    }
    async fn update_password(&self, _: &Member, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }
    async fn update_remember_token(&self, _: &Member, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

async fn profile(Authenticated(member): Authenticated<Member>) -> String {
    member.auth_id().to_string()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut jwt = JwtConfig::default();
    // An ephemeral key keeps this example self-contained. In an app, configure JWT_SECRET.
    jwt.secret = Some(generate_secret(64)?);
    let app = Application::configure()
        .replace_env([("APP_ENV", "testing")].into_iter().collect())
        .with_providers(|providers| {
            providers.add(JwtAuthServiceProvider::<Members>::new().with_config(jwt));
        })
        .with_services(|services| {
            services.instance(Members);
        })
        .with_routing(|routing, _| {
            routing.routes(|routes| {
                routes
                    .get("/profile", profile)
                    .middleware(JwtAuthenticate::<Members>::new());
            });
        })
        .try_create()?;
    app.boot().await.map_err(std::io::Error::other)?;
    app.scope(async || -> Result<(), Box<dyn std::error::Error>> {
        let jwt = laravel::resolve::<JwtManager>()
            .await
            .map_err(std::io::Error::other)?;
        let token = jwt.from_subject(&Member(42), "https://example.test")?;
        assert!(jwt.check(&token).await);
        let replacement = jwt.refresh(&token, RefreshOptions::default()).await?;
        assert!(jwt.check(&replacement).await);
        assert!(!jwt.check(&token).await);
        Ok(())
    })
    .await
}

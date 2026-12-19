//! 유휴 상주 메모리 측정용. `plain`은 axum을 평문 HTTP로, `tls`는 mesh-edge(자체 서명)로 띄운다.
//!
//! ```text
//! cargo run --release -p mesh-edge --example edge_idle -- tls  /tmp/edge-data 127.0.0.1:8443
//! cargo run --release -p mesh-edge --example edge_idle -- plain /tmp/edge-data 127.0.0.1:8080
//! ps -o rss= -p <pid>
//! ```

use axum::routing::get;
use axum::Router;
use mesh_edge::{Edge, EdgeConfig, EdgeRouters};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "tls".into());
    let data_dir = PathBuf::from(args.next().unwrap_or_else(|| "edge-data".into()));
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:8443".into()).parse()?;
    let app = Router::new().route("/hello", get(|| async { "hi" }));
    eprintln!("pid {}", std::process::id());
    match mode.as_str() {
        "plain" => {
            let l = tokio::net::TcpListener::bind(bind).await?;
            axum::serve(l, app).await?;
        }
        _ => {
            let cfg = EdgeConfig { public_bind: bind, ..Default::default() };
            let edge = Edge::new(cfg, &data_dir).await?;
            let _h = edge.start(EdgeRouters { public: app, tailnet: None }).await?;
            std::future::pending::<()>().await;
        }
    }
    Ok(())
}

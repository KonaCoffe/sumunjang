//! 단독 실행 파일 `sumunjang-auth-server`. SSO 서버만 따로 돌릴 때 쓴다(통합 서버는 `apps/sumunjang-server`).

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mesh_identity::run_cli().await
}
